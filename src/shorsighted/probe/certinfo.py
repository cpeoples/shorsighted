"""Convert ``cryptography`` X.509 objects into :class:`CertInfo` (pure, no I/O)."""

from __future__ import annotations

import datetime as dt
import warnings
from collections.abc import Iterable, Sequence

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import ExtensionOID

from shorsighted.models import CertInfo

# NIST CSOR / RFC 9881 (ML-DSA in X.509) and RFC 9909 (SLH-DSA in X.509).
ML_DSA_OIDS: dict[str, str] = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.32": "HashML-DSA-44-SHA512",
    "2.16.840.1.101.3.4.3.33": "HashML-DSA-65-SHA512",
    "2.16.840.1.101.3.4.3.34": "HashML-DSA-87-SHA512",
}

SLH_DSA_OIDS: dict[str, str] = {
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

PQ_SIGNATURE_OIDS: dict[str, str] = {**ML_DSA_OIDS, **SLH_DSA_OIDS}

_CURVE_NAMES = {"secp256r1": "secp256r1", "prime256v1": "secp256r1"}

# Fallback names for signature OIDs cryptography does not name.
_SIG_NAMES = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    **PQ_SIGNATURE_OIDS,
}


def load_der(der: bytes) -> x509.Certificate:
    """Parse DER and read every field the scan uses.

    cryptography decodes some fields only when they are first read, so a
    certificate with a malformed subject or extension loads and then raises
    later, mid-report. Reading them here, and mapping the exception types
    cryptography uses for malformed input onto ValueError, means a bad
    certificate fails in one place with one exception. Non-positive serials
    (an RFC 5280 violation some roots still have) don't warn.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            cert = x509.load_der_x509_certificate(der)
        cert_info(cert, "leaf")
    except (
        TypeError,
        x509.InvalidVersion,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
    ) as exc:
        # TypeError: e.g. a BIT STRING value in a name attribute.
        # InvalidVersion: a version other than v1, v2 or v3.
        # DuplicateExtension: RFC 5280 4.2 allows each extension once.
        # UnsupportedGeneralNameType: an x400Address or EDIPartyName, which
        # cryptography can't decode, so none of the extensions can be read.
        raise ValueError(f"undecodable certificate: {exc}") from exc
    return cert


def load_ders(ders: Iterable[bytes]) -> list[x509.Certificate]:
    """Parse each DER certificate, skipping any that don't parse."""
    certs: list[x509.Certificate] = []
    for der in ders:
        try:
            certs.append(load_der(der))
        except ValueError:
            continue
    return certs


def _key_details(cert: x509.Certificate) -> tuple[str, int | None, str | None, str | None]:
    """Return (key_type, key_size, curve, key_oid)."""
    key_oid = _spki_algorithm_oid(cert)
    if key_oid in ML_DSA_OIDS:
        return "ml-dsa", None, ML_DSA_OIDS[key_oid], key_oid
    if key_oid in SLH_DSA_OIDS:
        return "slh-dsa", None, SLH_DSA_OIDS[key_oid], key_oid
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):  # e.g. PQ keys in older cryptography
        return "unknown", None, None, key_oid
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", key.key_size, None, key_oid
    if isinstance(key, ec.EllipticCurvePublicKey):
        name = _CURVE_NAMES.get(key.curve.name, key.curve.name)
        return "ec", key.curve.key_size, name, key_oid
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", 256, None, key_oid
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448", 456, None, key_oid
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa", key.key_size, None, key_oid
    return "unknown", None, None, key_oid


def _spki_algorithm_oid(cert: x509.Certificate) -> str | None:
    try:
        oid = cert.public_key_algorithm_oid
    except ValueError:
        return None
    return oid.dotted_string


def _ext_hex(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> str | None:
    try:
        ext = cert.extensions.get_extension_for_oid(oid).value
    except (x509.ExtensionNotFound, ValueError):
        return None
    if isinstance(ext, x509.SubjectKeyIdentifier):
        return ext.digest.hex()
    if isinstance(ext, x509.AuthorityKeyIdentifier) and ext.key_identifier:
        return ext.key_identifier.hex()
    return None


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
    except (x509.ExtensionNotFound, ValueError):
        return False
    return bool(getattr(bc, "ca", False))


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    if not isinstance(ext, x509.SubjectAlternativeName):
        return []
    names: list[str] = [str(n) for n in ext.get_values_for_type(x509.DNSName)]
    names += [str(ip) for ip in ext.get_values_for_type(x509.IPAddress)]
    return names


def _signature(cert: x509.Certificate) -> tuple[str, str, str | None]:
    oid = cert.signature_algorithm_oid.dotted_string
    name = _SIG_NAMES.get(oid) or getattr(cert.signature_algorithm_oid, "_name", None) or oid
    hash_name: str | None
    try:
        h = cert.signature_hash_algorithm
        hash_name = h.name if h is not None else None
    except UnsupportedAlgorithm:
        hash_name = "sha1" if "sha1" in name.lower() else None
    return name, oid, hash_name


def _utc(value: dt.datetime) -> dt.datetime:
    return value if value.tzinfo else value.replace(tzinfo=dt.UTC)


def _serial(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


def cert_info(cert: x509.Certificate, position: str, from_trust_store: bool = False) -> CertInfo:
    # Some long-trusted roots (Starfield G2, SECOM RootCA2, HARICA 2015) have
    # serial 0, which RFC 5280 disallows. cryptography warns when it reads the
    # serial, and when it parses an AKI that names such a root as issuer.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return _cert_info(cert, position, from_trust_store)


def _cert_info(cert: x509.Certificate, position: str, from_trust_store: bool) -> CertInfo:
    key_type, key_size, curve, key_oid = _key_details(cert)
    sig_name, sig_oid, sig_hash = _signature(cert)
    return CertInfo(
        position=position,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=_serial(cert),
        sha256=_fp(cert),
        key_type=key_type,
        key_size=key_size,
        curve=curve,
        key_oid=key_oid,
        signature_algorithm=sig_name,
        signature_oid=sig_oid,
        signature_hash=sig_hash,
        ski=_ext_hex(cert, ExtensionOID.SUBJECT_KEY_IDENTIFIER),
        aki=_ext_hex(cert, ExtensionOID.AUTHORITY_KEY_IDENTIFIER),
        not_before=_utc(cert.not_valid_before_utc),
        not_after=_utc(cert.not_valid_after_utc),
        is_ca=_is_ca(cert),
        self_signed=cert.subject == cert.issuer,
        san=_sans(cert),
        from_trust_store=from_trust_store,
    )


def chain_info(
    presented: Sequence[x509.Certificate], root: x509.Certificate | None = None
) -> list[CertInfo]:
    """Describe a presented chain (leaf first), optionally appending a trust-store root."""
    out: list[CertInfo] = []
    for idx, cert in enumerate(presented):
        if idx == 0:
            pos = "leaf"
        elif cert.subject == cert.issuer:
            pos = "root"
        else:
            pos = "intermediate"
        out.append(cert_info(cert, pos))
    if root is not None and not any(c.sha256 == _fp(root) for c in out):
        out.append(cert_info(root, "root", from_trust_store=True))
    return out


def _fp(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
