"""Certificates a server presents that don't decode.

Each case was found by fuzz/fuzz_parsers.py (cert target). The outer DER is
valid, so x509.load_der_x509_certificate accepts it, but reading a field
raises later.
"""

from __future__ import annotations

import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from shorsighted.probe.certinfo import chain_info, load_ders
from tests.fixtures.certs import make_cert

CN = b"\x0c\x04Leaf"  # UTF8String "Leaf"

BROKEN_CN = {
    "integer": b"\x02\x04Leaf",  # ValueError on read
    "bit_string": b"\x03\x04\x00eaf",  # TypeError on read
}


def broken_leaf(cn: bytes) -> bytes:
    der = make_cert("Leaf", "p256").cert.public_bytes(Encoding.DER)
    assert CN in der
    return der.replace(CN, cn)


@pytest.mark.parametrize("cn", BROKEN_CN.values(), ids=BROKEN_CN.keys())
def test_undecodable_name_is_dropped_at_load(cn: bytes) -> None:
    good = make_cert("Other", "p256").cert
    certs = load_ders([broken_leaf(cn), good.public_bytes(Encoding.DER)])
    assert certs == [good]
    # The report step reads every field; it must not raise on what load_ders kept.
    assert [c.subject for c in chain_info(certs)] == ["CN=Other"]


UNKNOWN_OID = x509.ObjectIdentifier("2.5.29.99")  # same DER length as 2.5.29.x


def renamed_extension(oid: bytes, value: bytes, *extra: x509.ExtensionType) -> bytes:
    """A cert with an extension the builder won't write, by renaming an unknown one.

    ``oid`` is the DER of the real 2.5.29.x OID; ``value`` its raw contents.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Renamed")])
    start = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + dt.timedelta(days=30))
        .add_extension(x509.UnrecognizedExtension(UNKNOWN_OID, value), critical=False)
    )
    for ext in extra:
        builder = builder.add_extension(ext, critical=False)
    der = builder.sign(key, hashes.SHA256()).public_bytes(Encoding.DER)
    unknown = bytes.fromhex("0603551d63")
    assert der.count(unknown) == 1
    return der.replace(unknown, oid)


def test_duplicate_extension_is_dropped_at_load() -> None:
    # RFC 5280 4.2 allows each extension once; the builder refuses a repeat.
    ski = x509.SubjectKeyIdentifier(b"\x01" * 20)
    der = renamed_extension(bytes.fromhex("0603551d0e"), ski.public_bytes(), ski)
    assert load_ders([der]) == []


def test_undecodable_general_name_is_dropped_at_load() -> None:
    # SubjectAltName holding an EDIPartyName ([5]), which cryptography can't decode.
    san = bytes.fromhex("3006a504a1020c00")  # partyName ""
    assert load_ders([renamed_extension(bytes.fromhex("0603551d11"), san)]) == []


def test_invalid_version_is_dropped_at_load() -> None:
    der = make_cert("Leaf", "p256").cert.public_bytes(Encoding.DER)
    v3 = bytes.fromhex("a003020102")  # [0] EXPLICIT INTEGER 2 (v3)
    assert der.count(v3) == 1
    assert load_ders([der.replace(v3, bytes.fromhex("a003020106"))]) == []


def test_only_broken_certificates_load_as_empty() -> None:
    assert load_ders([broken_leaf(BROKEN_CN["integer"]), b"not der"]) == []
