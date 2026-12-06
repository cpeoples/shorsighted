"""Golden-byte tests for the ServerHello / HRR / alert parser."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from shorsighted.probe.parser import HRR_RANDOM, ResponseKind, parse_server_flight
from tests.fixtures.handshakes import alert, server_hello, tls12_server_hello

# HelloRetryRequest selecting X25519MLKEM768, written out byte by byte.
GOLDEN_HRR_11EC = bytes.fromhex(
    "160303"
    "0058"  # record: handshake, TLS1.2 legacy, len 88
    "02"
    "000054"  # ServerHello, len 84
    "0303"  # legacy_version
    + HRR_RANDOM.hex()  # special HRR random
    + "20"
    + "00" * 32  # session id echo
    + "1301"  # TLS_AES_128_GCM_SHA256
    "00"  # compression
    "000c"  # extensions length 12
    "002b"
    "0002"
    "0304"  # supported_versions: TLS 1.3
    "0033"
    "0002"
    "11ec"  # key_share (HRR): selected_group 0x11EC
)

# TLS 1.3 ServerHello selecting x25519 with a 32-byte share.
GOLDEN_SH_X25519 = bytes.fromhex(
    "160303"
    "007a"
    "02"
    "000076"
    "0303" + "42" * 32 + "20" + "00" * 32 + "1301"
    "00"
    "002e"
    "002b"
    "0002"
    "0304"
    "0033"
    "0024"
    "001d"
    "0020" + "11" * 32
)

GOLDEN_ALERT_HANDSHAKE_FAILURE = bytes.fromhex("15030300020228")
GOLDEN_ALERT_PROTOCOL_VERSION = bytes.fromhex("15030100020246")


def test_golden_hrr_matches_builder() -> None:
    assert server_hello(group=0x11EC, hrr=True) == GOLDEN_HRR_11EC
    assert server_hello(group=0x001D) == GOLDEN_SH_X25519


def test_parse_hrr() -> None:
    r = parse_server_flight(GOLDEN_HRR_11EC)
    assert r.kind == ResponseKind.HELLO_RETRY
    assert r.selected_group == 0x11EC
    assert r.version == 0x0304
    assert r.cipher_suite == 0x1301


def test_parse_server_hello() -> None:
    r = parse_server_flight(GOLDEN_SH_X25519)
    assert r.kind == ResponseKind.SERVER_HELLO
    assert r.selected_group == 0x001D and r.key_share_len == 32
    assert r.version == 0x0304 and r.legacy_version == 0x0303


def test_parse_full_pq_server_hello() -> None:
    r = parse_server_flight(server_hello(group=0x11EC, share_len=1088 + 32))
    assert r.selected_group == 0x11EC and r.key_share_len == 1120


def test_parse_tls12_fallback() -> None:
    r = parse_server_flight(tls12_server_hello())
    assert r.kind == ResponseKind.SERVER_HELLO
    assert r.version == 0x0303 and r.selected_group is None


def test_downgrade_sentinel() -> None:
    r = parse_server_flight(
        server_hello(version=None, group=None, random=b"\x00" * 24 + b"DOWNGRD\x01")
    )
    assert r.downgrade_sentinel == "tls12"


@pytest.mark.parametrize(
    ("raw", "name"),
    [
        (GOLDEN_ALERT_HANDSHAKE_FAILURE, "handshake_failure"),
        (GOLDEN_ALERT_PROTOCOL_VERSION, "protocol_version"),
        (alert(112), "unrecognized_name"),
        (alert(250), "alert_250"),
    ],
)
def test_parse_alerts(raw: bytes, name: str) -> None:
    r = parse_server_flight(raw)
    assert r.kind == ResponseKind.ALERT and r.alert == name and r.alert_level == 2


def test_ccs_then_server_hello() -> None:
    r = parse_server_flight(b"\x14\x03\x03\x00\x01\x01" + GOLDEN_SH_X25519)
    assert r.kind == ResponseKind.SERVER_HELLO


def test_fragmented_across_records() -> None:
    hs = GOLDEN_SH_X25519[5:]
    a, b = hs[:10], hs[10:]
    raw = (
        b"\x16\x03\x03"
        + len(a).to_bytes(2, "big")
        + a
        + b"\x16\x03\x03"
        + len(b).to_bytes(2, "big")
        + b
    )
    assert parse_server_flight(raw).selected_group == 0x001D


@pytest.mark.parametrize("cut", [0, 1, 4, 5, 6, 9, 40, len(GOLDEN_SH_X25519) - 1])
def test_truncated_is_incomplete(cut: int) -> None:
    assert parse_server_flight(GOLDEN_SH_X25519[:cut]).kind == ResponseKind.INCOMPLETE


@pytest.mark.parametrize(
    ("raw", "kind"),
    [
        (b"HTTP/1.1 400 Bad Request\r\n\r\n", ResponseKind.NOT_TLS),
        (b"\x16\x02\x00\x00\x01\x00", ResponseKind.NOT_TLS),
        (b"\x16\x03\x03\xff\xff" + b"\x00" * 10, ResponseKind.MALFORMED),
        (b"\x15\x03\x03\x00\x01\x02", ResponseKind.MALFORMED),
        (b"\x17\x03\x03\x00\x02ab", ResponseKind.MALFORMED),
        (b"\x16\x03\x03\x00\x04\x0b\x00\x00\x00", ResponseKind.MALFORMED),
        # ServerHello whose body is shorter than its fixed fields
        (b"\x16\x03\x03\x00\x08\x02\x00\x00\x04\x03\x03\x00\x00", ResponseKind.MALFORMED),
        # HRR without supported_versions is invalid
        (server_hello(group=0x11EC, hrr=True, version=None), ResponseKind.MALFORMED),
    ],
)
def test_malformed(raw: bytes, kind: ResponseKind) -> None:
    assert parse_server_flight(raw).kind == kind


def test_tls12_certificate_message() -> None:
    cert = b"\x30\x03\x02\x01\x01"
    entry = len(cert).to_bytes(3, "big") + cert
    body = len(entry).to_bytes(3, "big") + entry
    msg = b"\x0b" + len(body).to_bytes(3, "big") + body
    sh = tls12_server_hello(done=False)
    rec = b"\x16\x03\x03" + len(msg).to_bytes(2, "big") + msg
    r = parse_server_flight(sh + rec, want_certificates=True)
    assert r.certificates == [cert]


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=2048))
def test_parser_never_raises_on_garbage(data: bytes) -> None:
    r = parse_server_flight(data)
    assert r.kind in set(ResponseKind)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=200), st.integers(min_value=0, max_value=len(GOLDEN_SH_X25519)))
def test_parser_never_raises_on_mutated_hello(noise: bytes, at: int) -> None:
    mutated = GOLDEN_SH_X25519[:at] + noise + GOLDEN_SH_X25519[at + len(noise) :]
    parse_server_flight(mutated)
    parse_server_flight(mutated, want_certificates=True)
