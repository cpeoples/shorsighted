"""Trust stores: bundled Mozilla roots (certifi), the OS store, or a custom bundle.

Chain verdicts default to the bundled snapshot so they don't depend on each
OS's root store.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
import ssl
import subprocess
import sys
import warnings
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import verification as xv

_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)

MACOS_KEYCHAINS = (
    "/System/Library/Keychains/SystemRootCertificates.keychain",
    "/Library/Keychains/System.keychain",
)


class TrustStoreError(Exception):
    pass


def _load_pem_blob(blob: bytes) -> list[x509.Certificate]:
    out: list[x509.Certificate] = []
    with warnings.catch_warnings():
        # some legacy roots have non-positive serials; we still want them
        warnings.simplefilter("ignore")
        for m in _PEM_RE.finditer(blob):
            try:
                out.append(x509.load_pem_x509_certificate(m.group(0)))
            except ValueError:
                continue
    return out


@dataclass
class TrustStore:
    name: str  # "bundled", "system", or "ca-bundle:<filename>"
    roots: list[x509.Certificate]
    by_subject: dict[bytes, list[x509.Certificate]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for r in self.roots:
            self.by_subject.setdefault(r.subject.public_bytes(), []).append(r)
        self._store = xv.Store(self.roots) if self.roots else None

    def find_issuer(self, cert: x509.Certificate) -> x509.Certificate | None:
        for cand in self.by_subject.get(cert.issuer.public_bytes(), []):
            try:
                cert.verify_directly_issued_by(cand)
                return cand
            except Exception:  # noqa: S112 - try the next candidate
                continue
        return None

    def verify(
        self, chain: Sequence[x509.Certificate], server_name: str, now: dt.datetime
    ) -> tuple[bool, str | None, x509.Certificate | None]:
        """Verify leaf + intermediates. Returns (ok, error, root)."""
        if not chain:
            return False, "empty chain", None
        if self._store is None:
            return False, f"trust store {self.name!r} is empty", None
        try:
            subject: xv.Subject
            try:
                subject = x509.IPAddress(ipaddress.ip_address(server_name.strip("[]")))
            except ValueError:
                subject = x509.DNSName(server_name)
            verifier = (
                xv.PolicyBuilder().store(self._store).time(now).build_server_verifier(subject)
            )
            built = verifier.verify(chain[0], list(chain[1:]))
            return True, None, built[-1] if built else None
        except xv.VerificationError as exc:
            return False, str(exc), self._root_for(chain)
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}", self._root_for(chain)

    def _root_for(self, chain: Sequence[x509.Certificate]) -> x509.Certificate | None:
        """The trust-store root this chain reaches, ignoring dates and names.

        Servers often send a cross-signed path (expired.badssl.com chains to the
        long-gone AddTrust root), so any position may be or be issued by a trusted root.
        """
        for cert in chain:
            if self.contains(cert):
                return cert
            issuer = self.find_issuer(cert)
            if issuer is not None:
                return issuer
        return None

    def contains(self, cert: x509.Certificate) -> bool:
        """Same subject and key as a trusted root (a re-issued or cross-signed copy counts)."""
        key = cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return any(
            r.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            == key
            for r in self.by_subject.get(cert.subject.public_bytes(), [])
        )

    def explain(
        self, chain: Sequence[x509.Certificate], error: str | None, root: x509.Certificate | None
    ) -> str | None:
        """Turn a verifier error into the reason an operator needs.

        The verifier reports the first technical failure on the path (often a
        missing authorityKeyIdentifier). If the chain never reaches a trusted
        root, that is the real problem.
        """
        if error is None or not chain or root is not None:
            return error
        last = chain[-1]
        self_issued = last.subject == last.issuer
        if len(chain) == 1 and self_issued:
            return f"self-signed certificate ({last.subject.rfc4514_string()}) is not in the {self.name} trust store"
        if self_issued:
            return f"chain ends at root {last.subject.rfc4514_string()}, which is not in the {self.name} trust store"
        return f"issuer {last.issuer.rfc4514_string()} is not in the {self.name} trust store"


@lru_cache(maxsize=1)
def _bundled() -> TrustStore:
    import certifi

    return TrustStore("bundled", _load_pem_blob(Path(certifi.where()).read_bytes()))


def _system_roots() -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    if sys.platform == "win32":
        for store in ("ROOT", "CA"):
            for der, enc, trust in ssl.enum_certificates(store):  # type: ignore[attr-defined]
                if enc != "x509_asn" or (trust is not True and "1.3.6.1.5.5.7.3.1" not in trust):
                    continue
                try:
                    certs.append(x509.load_der_x509_certificate(der))
                except ValueError:
                    continue
        return certs
    if sys.platform == "darwin":
        for kc in MACOS_KEYCHAINS:
            if not Path(kc).exists():
                continue
            proc = subprocess.run(  # noqa: S603 - fixed argv, read-only
                ["/usr/bin/security", "find-certificate", "-a", "-p", kc],
                capture_output=True,
                check=False,
                timeout=30,
            )
            certs += _load_pem_blob(proc.stdout)
        return certs
    paths = ssl.get_default_verify_paths()
    for candidate in (paths.cafile, paths.openssl_cafile):
        if candidate and Path(candidate).is_file():
            certs += _load_pem_blob(Path(candidate).read_bytes())
    for capath in (paths.capath, paths.openssl_capath):
        if capath and Path(capath).is_dir():
            for f in sorted(Path(capath).iterdir()):
                if f.is_file():
                    try:
                        certs += _load_pem_blob(f.read_bytes())
                    except OSError:
                        continue
    return certs


def load_trust_store(kind: str = "bundled", ca_bundle: Path | None = None) -> TrustStore:
    if ca_bundle is not None:
        try:
            roots = _load_pem_blob(ca_bundle.read_bytes())
        except OSError as exc:
            raise TrustStoreError(
                f"cannot read --ca-bundle {ca_bundle}: {exc.strerror or exc}"
            ) from exc
        if not roots:
            raise TrustStoreError(f"--ca-bundle {ca_bundle} contains no PEM certificates")
        return TrustStore(f"ca-bundle:{ca_bundle.name}", roots)
    if kind == "bundled":
        return _bundled()
    if kind == "system":
        roots = _system_roots()
        if not roots:
            raise TrustStoreError("could not load any certificates from the system trust store")
        return TrustStore("system", roots)
    raise TrustStoreError(f"unknown trust store {kind!r} (expected bundled or system)")
