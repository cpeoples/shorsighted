from __future__ import annotations

import random

import pytest

from shorsighted.probe import groups as G
from shorsighted.probe.clienthello import (
    EXT_ALPN,
    EXT_KEY_SHARE,
    EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_SERVER_NAME,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS,
    MLKEM_Q,
    TLS12,
    TLS13,
    DecodeError,
    HelloSpec,
    build_client_hello,
    decode_client_hello,
    key_share_for,
    synthetic_mlkem_ek,
)


def seeded(seed: int = 1):  # type: ignore[no-untyped-def]
    rng = random.Random(seed)
    return lambda n: bytes(rng.getrandbits(8) for _ in range(n))


def test_iana_codepoints() -> None:
    # Values confirmed against the IANA TLS Supported Groups registry.
    assert G.X25519_MLKEM768.code == 0x11EC == 4588
    assert G.SECP256R1_MLKEM768.code == 0x11EB == 4587
    assert G.SECP384R1_MLKEM1024.code == 0x11ED == 4589
    assert G.X25519_KYBER768_DRAFT00.code == 0x6399 == 25497
    assert G.X25519.code == 29 and G.SECP256R1.code == 23 and G.SECP384R1.code == 24
    assert G.name_of(0x11EC) == "X25519MLKEM768"
    assert G.name_of(0x1234) == "0x1234" and G.name_of(None) is None
    assert all(G.is_grease(v) for v in G.GREASE_VALUES) and not G.is_grease(0x11EC)


def test_hrr_friendly_hello_round_trip() -> None:
    spec = HelloSpec(
        server_name="example.com",
        groups=(0x11EC, 0x11EB, 0x11ED, 0x6399, 0x001D, 0x0017),
        key_share_groups=(0x001D,),
    )
    raw = build_client_hello(spec, seeded())
    assert raw[0] == 0x16 and raw[1:3] == b"\x03\x01"
    assert int.from_bytes(raw[3:5], "big") == len(raw) - 5
    assert raw[5] == 0x01 and int.from_bytes(raw[6:9], "big") == len(raw) - 9
    d = decode_client_hello(raw)
    assert d.legacy_version == TLS12
    assert d.server_name == "example.com"
    assert len(d.session_id) == 32
    assert G.is_grease(d.groups[0]) and d.groups[1:] == list(spec.groups)
    assert [g for g, _ in d.key_shares if not G.is_grease(g)] == [0x001D]
    assert dict(d.key_shares)[0x001D] == 32
    assert G.is_grease(d.versions[0]) and d.versions[1:] == [TLS13, TLS12]
    assert d.alpn == ["h2", "http/1.1"]
    assert {0x1301, 0x1302, 0x1303} <= set(d.cipher_suites)
    types = [t for t, _ in d.extensions]
    assert G.is_grease(types[0]) and G.is_grease(types[-1]) and types[0] != types[-1]
    order = [
        EXT_SERVER_NAME,
        EXT_SUPPORTED_GROUPS,
        EXT_ALPN,
        EXT_SIGNATURE_ALGORITHMS,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_SUPPORTED_VERSIONS,
    ]
    assert [t for t in types if t in order] == order
    assert len(raw) < 600  # small enough for one packet


def test_full_pq_share_lengths() -> None:
    spec = HelloSpec(
        server_name="a.example",
        groups=(0x11EC,),
        key_share_groups=(0x11EC,),
        versions=(TLS13,),
        grease=False,
    )
    d = decode_client_hello(build_client_hello(spec, seeded()))
    assert d.key_shares == [(0x11EC, 1184 + 32)]
    assert d.versions == [TLS13]
    assert d.groups == [0x11EC]


@pytest.mark.parametrize("group", [g.code for g in G.ALL_GROUPS])
def test_key_share_sizes(group: int) -> None:
    assert len(key_share_for(group, seeded())) == G.BY_CODE[group].share_len


def test_unknown_key_share_rejected() -> None:
    with pytest.raises(ValueError, match="no key share"):
        key_share_for(0x9999, seeded())


def test_x25519_shares_are_real_public_keys() -> None:
    """xbox.com (Azure Front Door) rejects random X25519 bytes with illegal_parameter."""
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    rand = seeded()
    seed = seeded()(32)
    expect = (
        x25519.X25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    assert key_share_for(G.X25519.code, rand) == expect
    hybrid = key_share_for(G.X25519_MLKEM768.code, seeded())
    x_part = hybrid[-32:]
    assert x_part != seed[:32] and len(x_part) == 32


def test_synthetic_mlkem_passes_modulus_check() -> None:
    ek = synthetic_mlkem_ek(3, seeded(7))
    assert len(ek) == 1184
    packed = ek[:1152]
    for i in range(0, len(packed), 3):
        a = packed[i] | ((packed[i + 1] & 0x0F) << 8)
        b = (packed[i + 1] >> 4) | (packed[i + 2] << 4)
        assert a < MLKEM_Q and b < MLKEM_Q


def test_legacy_hello_has_no_tls13_extensions() -> None:
    spec = HelloSpec(
        server_name="x.example",
        groups=(0x001D,),
        key_share_groups=(),
        versions=(0x0301,),
        legacy_version=0x0301,
        grease=False,
    )
    d = decode_client_hello(build_client_hello(spec, seeded()))
    types = {t for t, _ in d.extensions}
    assert EXT_SUPPORTED_VERSIONS not in types and EXT_KEY_SHARE not in types
    assert d.legacy_version == 0x0301


def test_no_sni_and_idn() -> None:
    d = decode_client_hello(build_client_hello(HelloSpec(None, (0x1D,), (0x1D,)), seeded()))
    assert d.server_name is None
    d2 = decode_client_hello(
        build_client_hello(HelloSpec("bücher.example", (0x1D,), (0x1D,)), seeded())
    )
    assert d2.server_name == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x17\x03\x01\x00\x00",
        b"\x16\x03\x01\x00\x04\x02\x00\x00\x00",
        b"\x16\x03\x01\x00\x05\x01\x00\x00\x09\x03",
    ],
)
def test_decode_errors(raw: bytes) -> None:
    with pytest.raises(DecodeError):
        decode_client_hello(raw)


@pytest.mark.parametrize("padding", [0, 1, 3, 4, 5, 500])
def test_padding_grows_hello_by_exact_amount(padding: int) -> None:
    spec = HelloSpec(server_name="example.com", groups=[0x001D], key_share_groups=[0x001D])
    base = len(build_client_hello(spec, seeded()))
    padded = build_client_hello(HelloSpec(**{**spec.__dict__, "padding": padding}), seeded())
    # Below 4 bytes no padding extension fits, so the hello is left unpadded.
    assert len(padded) == base + (padding if padding >= 4 else 0)
    has_padding_ext = any(t == 0x0015 for t, _ in decode_client_hello(padded).extensions)
    assert has_padding_ext is (padding >= 4)
