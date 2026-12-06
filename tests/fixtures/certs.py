"""Certificate factory for tests. Keys are generated at test time, never committed."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from functools import cache
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

NOW = dt.datetime(2026, 12, 5, 12, 0, tzinfo=dt.UTC)


@cache
def key(kind: str) -> Any:
    if kind == "rsa1024":
        return rsa.generate_private_key(public_exponent=65537, key_size=1024)
    if kind == "rsa2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "rsa4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p256b":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind == "p384b":
        return ec.generate_private_key(ec.SECP384R1())
    if kind == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(kind)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


@dataclass
class Issued:
    cert: x509.Certificate
    key: Any


def make_cert(
    cn: str,
    key_kind: str,
    issuer: Issued | None = None,
    *,
    ca: bool = False,
    not_before: dt.datetime | None = None,
    days: float = 90,
    sans: list[str] | None = None,
    hash_alg: hashes.HashAlgorithm | None = None,
) -> Issued:
    priv = key(key_kind)
    nb = not_before or (NOW - dt.timedelta(days=10))
    # BR validity counts inclusively; subtract one second so `days` is exact.
    na = nb + dt.timedelta(days=days) - dt.timedelta(seconds=1)
    signer_key = issuer.key if issuer else priv
    issuer_name = issuer.cert.subject if issuer else _name(cn)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer_name)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(na)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(priv.public_key()), critical=False)
    )
    if issuer:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()),
            critical=False,
        )
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in (sans or [cn])]), critical=False
        )
    alg = None if isinstance(signer_key, ed25519.Ed25519PrivateKey) else hash_alg or hashes.SHA256()
    cert = builder.sign(signer_key, alg)  # type: ignore[arg-type]
    return Issued(cert, priv)


_SHA256_RSA_OID_DER = bytes.fromhex("06092a864886f70d01010b")  # 1.2.840.113549.1.1.11
_SHA1_RSA_OID_DER = bytes.fromhex("06092a864886f70d010105")  # 1.2.840.113549.1.1.5


def as_sha1_signed(cert: x509.Certificate) -> x509.Certificate:
    """Relabel an RSA/SHA-256 certificate as sha1WithRSAEncryption.

    Modern ``cryptography`` refuses to sign with SHA-1, so we patch the
    (same-length) OID in both AlgorithmIdentifiers. The signature is therefore
    invalid, which is fine: checks only parse certificates, they never verify
    the signature bytes.
    """
    from cryptography.hazmat.primitives.serialization import Encoding

    der = cert.public_bytes(Encoding.DER)
    assert der.count(_SHA256_RSA_OID_DER) == 2
    return x509.load_der_x509_certificate(der.replace(_SHA256_RSA_OID_DER, _SHA1_RSA_OID_DER))


def chain(
    root_kind: str, inter_kind: str, leaf_kind: str, **leaf_kw: Any
) -> list[x509.Certificate]:
    sha1 = leaf_kw.pop("sha1", False)
    root = make_cert(
        f"Root {root_kind}", root_kind, ca=True, days=3650, not_before=NOW - dt.timedelta(days=400)
    )
    inter = make_cert(
        f"Inter {inter_kind}",
        inter_kind,
        root,
        ca=True,
        days=1825,
        not_before=NOW - dt.timedelta(days=300),
    )
    leaf = make_cert(leaf_kw.pop("cn", "example.com"), leaf_kind, inter, **leaf_kw)
    leaf_cert = as_sha1_signed(leaf.cert) if sha1 else leaf.cert
    return [leaf_cert, inter.cert, root.cert]
