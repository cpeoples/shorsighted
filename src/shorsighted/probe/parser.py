"""ServerHello / HelloRetryRequest / alert parser.

:func:`parse_server_flight` never raises: any input, including garbage,
yields a :class:`ServerResponse` with a ``kind``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum

from shorsighted.probe.clienthello import (
    EXT_KEY_SHARE,
    EXT_SUPPORTED_VERSIONS,
    TLS13,
    DecodeError,
    Reader,
)

# RFC 8446 4.1.3: HelloRetryRequest uses this special Random value.
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
assert HRR_RANDOM.hex().upper() == (
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

# RFC 8446 4.1.3: last 8 bytes of ServerHello.random signal a downgrade.
DOWNGRADE_TLS12 = b"DOWNGRD\x01"
DOWNGRADE_TLS11 = b"DOWNGRD\x00"

ALERTS = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    22: "record_overflow",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    51: "decrypt_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    116: "certificate_required",
    120: "no_application_protocol",
}

MAX_RECORD = 16384 + 2048


class ResponseKind(StrEnum):
    INCOMPLETE = "incomplete"  # need more bytes
    SERVER_HELLO = "server_hello"
    HELLO_RETRY = "hello_retry_request"
    ALERT = "alert"
    MALFORMED = "malformed"
    NOT_TLS = "not_tls"


@dataclass
class ServerResponse:
    kind: ResponseKind
    version: int | None = None  # negotiated version (supported_versions or legacy)
    legacy_version: int | None = None
    cipher_suite: int | None = None
    selected_group: int | None = None
    key_share_len: int | None = None
    alert_level: int | None = None
    alert: str | None = None
    downgrade_sentinel: str | None = None
    error: str | None = None
    extensions: list[int] = field(default_factory=list)
    certificates: list[bytes] = field(default_factory=list)
    consumed: int = 0

    @property
    def is_final(self) -> bool:
        return self.kind != ResponseKind.INCOMPLETE


def _records(data: bytes) -> tuple[list[tuple[int, int, bytes]], int, str | None]:
    """Split ``data`` into complete records. Returns (records, consumed, error)."""
    out: list[tuple[int, int, bytes]] = []
    pos = 0
    while len(data) - pos >= 5:
        ctype = data[pos]
        version = (data[pos + 1] << 8) | data[pos + 2]
        length = (data[pos + 3] << 8) | data[pos + 4]
        if ctype not in (20, 21, 22, 23) or data[pos + 1] != 3:
            return out, pos, "not_tls"
        if length > MAX_RECORD:
            return out, pos, "record_overflow"
        if len(data) - pos - 5 < length:
            break
        out.append((ctype, version, data[pos + 5 : pos + 5 + length]))
        pos += 5 + length
    return out, pos, None


def parse_server_flight(data: bytes, want_certificates: bool = False) -> ServerResponse:
    try:
        return _parse(data, want_certificates)
    except Exception as exc:  # defensive: the parser must never raise
        return ServerResponse(ResponseKind.MALFORMED, error=f"{type(exc).__name__}: {exc}")


def _parse(data: bytes, want_certificates: bool) -> ServerResponse:
    if data[:1] and data[0] not in (20, 21, 22, 23):
        # e.g. an HTTP response on a plaintext port
        return ServerResponse(ResponseKind.NOT_TLS, error=f"first byte 0x{data[0]:02x}")
    records, consumed, err = _records(data)
    if err == "not_tls" and not records:
        return ServerResponse(ResponseKind.NOT_TLS, error="invalid record header")
    if err == "record_overflow":
        return ServerResponse(ResponseKind.MALFORMED, error="record too large")
    hs_buf = b""
    hello: ServerResponse | None = None
    for ctype, _ver, payload in records:
        if ctype == 21:
            if len(payload) < 2:
                return ServerResponse(ResponseKind.MALFORMED, error="short alert")
            if hello is not None:
                return hello
            return ServerResponse(
                ResponseKind.ALERT,
                alert_level=payload[0],
                alert=ALERTS.get(payload[1], f"alert_{payload[1]}"),
                consumed=consumed,
            )
        if ctype == 20:  # change_cipher_spec (middlebox compat) - ignore
            continue
        if ctype == 23:
            # encrypted data: nothing more we can read in the clear
            if hello is not None:
                return hello
            return ServerResponse(
                ResponseKind.MALFORMED, error="application data before ServerHello"
            )
        hs_buf += payload
        while len(hs_buf) >= 4:
            mtype = hs_buf[0]
            mlen = (hs_buf[1] << 16) | (hs_buf[2] << 8) | hs_buf[3]
            if mlen > 1 << 18:
                return ServerResponse(ResponseKind.MALFORMED, error="handshake message too large")
            if len(hs_buf) < 4 + mlen:
                break
            body = hs_buf[4 : 4 + mlen]
            hs_buf = hs_buf[4 + mlen :]
            if hello is None:
                if mtype != 2:
                    return ServerResponse(
                        ResponseKind.MALFORMED, error=f"expected ServerHello, got type {mtype}"
                    )
                hello = _parse_server_hello(body)
                hello.consumed = consumed
                if hello.kind in (ResponseKind.MALFORMED, ResponseKind.HELLO_RETRY):
                    return hello
                if not want_certificates or (hello.version or 0) >= TLS13:
                    return hello
            elif mtype == 11:  # Certificate (TLS 1.2, plaintext)
                hello.certificates = _parse_tls12_certificates(body)
                return hello
            elif mtype == 14:  # ServerHelloDone without Certificate
                return hello
    if hello is not None and not want_certificates:
        return hello
    return ServerResponse(ResponseKind.INCOMPLETE, consumed=consumed)


def _parse_server_hello(body: bytes) -> ServerResponse:
    r = Reader(body)
    try:
        legacy_version = r.u16()
        random = r.take(32)
        r.vec8()  # session id echo
        suite = r.u16()
        r.u8()  # compression
        resp = ServerResponse(
            ResponseKind.HELLO_RETRY if random == HRR_RANDOM else ResponseKind.SERVER_HELLO,
            legacy_version=legacy_version,
            version=legacy_version,
            cipher_suite=suite,
        )
        if random[-8:] == DOWNGRADE_TLS12:
            resp.downgrade_sentinel = "tls12"
        elif random[-8:] == DOWNGRADE_TLS11:
            resp.downgrade_sentinel = "tls11"
        if r.remaining == 0:
            return resp
        ext = Reader(r.vec16())
        while ext.remaining:
            et = ext.u16()
            data = ext.vec16()
            resp.extensions.append(et)
            e = Reader(data)
            if et == EXT_SUPPORTED_VERSIONS:
                resp.version = e.u16()
            elif et == EXT_KEY_SHARE:
                resp.selected_group = e.u16()
                if resp.kind == ResponseKind.SERVER_HELLO and e.remaining:
                    resp.key_share_len = len(e.vec16())
        if resp.kind == ResponseKind.HELLO_RETRY and resp.version != TLS13:
            return ServerResponse(ResponseKind.MALFORMED, error="HRR without TLS 1.3")
        return resp
    except DecodeError as exc:
        return ServerResponse(ResponseKind.MALFORMED, error=f"ServerHello: {exc}")


def _parse_tls12_certificates(body: bytes) -> list[bytes]:
    r = Reader(body)
    try:
        lst = Reader(r.take(r.u24()))
        out: list[bytes] = []
        while lst.remaining:
            out.append(lst.take(lst.u24()))
        return out
    except DecodeError:
        return []


def incomplete_reason(data: bytes) -> str:
    if not data:
        return "connection closed before any response"
    return f"connection closed after {len(data)} bytes (truncated response)"
