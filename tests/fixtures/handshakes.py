"""Hand-built server handshake messages and a fake TLS server for probe tests."""

from __future__ import annotations

import asyncio
import contextlib
import struct
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

from shorsighted.probe.clienthello import DecodedHello, DecodeError, decode_client_hello
from shorsighted.probe.parser import HRR_RANDOM

X25519 = 0x001D
X25519MLKEM768 = 0x11EC
KYBER_DRAFT = 0x6399
# respond() result: read the hello, then neither answer nor close (CloudFront
# with a hello that has no classical key share).
HANG = b"\x00hang"


def _u16(n: int) -> bytes:
    return struct.pack("!H", n)


def ext(t: int, body: bytes) -> bytes:
    return _u16(t) + _u16(len(body)) + body


def server_hello(
    *,
    group: int | None = X25519,
    version: int | None = 0x0304,
    hrr: bool = False,
    suite: int = 0x1301,
    share_len: int = 32,
    random: bytes | None = None,
    extra_exts: bytes = b"",
) -> bytes:
    exts = b""
    if version is not None:
        exts += ext(0x002B, _u16(version))
    if group is not None:
        if hrr:
            exts += ext(0x0033, _u16(group))
        else:
            exts += ext(0x0033, _u16(group) + _u16(share_len) + b"\x11" * share_len)
    exts += extra_exts
    body = (
        b"\x03\x03"
        + (HRR_RANDOM if hrr else (random or b"\x42" * 32))
        + b"\x20"
        + b"\x00" * 32
        + _u16(suite)
        + b"\x00"
        + _u16(len(exts))
        + exts
    )
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + _u16(len(hs)) + hs


def tls12_server_hello(
    version: int = 0x0303,
    suite: int = 0xC02F,
    certificates: tuple[bytes, ...] = (),
    done: bool = True,
) -> bytes:
    exts = ext(0xFF01, b"\x00")
    body = (
        b""
        + _u16(version)
        + b"\x33" * 32
        + b"\x00"
        + _u16(suite)
        + b"\x00"
        + _u16(len(exts))
        + exts
    )
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    if certificates:
        lst = b"".join(struct.pack("!I", len(c))[1:] + c for c in certificates)
        cert_body = struct.pack("!I", len(lst))[1:] + lst
        hs += b"\x0b" + struct.pack("!I", len(cert_body))[1:] + cert_body
    if done:
        hs += b"\x0e\x00\x00\x00"  # ServerHelloDone
    return b"\x16" + _u16(version) + _u16(len(hs)) + hs


def alert(description: int, level: int = 2) -> bytes:
    return b"\x15\x03\x03\x00\x02" + bytes((level, description))


HANDSHAKE_FAILURE = 40
PROTOCOL_VERSION = 70
UNEXPECTED_MESSAGE = 10


@dataclass
class FakeServerConfig:
    """Behaviour knobs for :class:`FakeTlsServer`."""

    pq_groups: tuple[int, ...] = ()  # groups the server prefers, in order
    classical: bool = True
    tls13: bool = True
    legacy_versions: tuple[int, ...] = (0x0303,)  # versions accepted without supported_versions
    drop_large_hello: int | None = None  # close if ClientHello exceeds this many bytes
    hang_on_drop: bool = False  # with drop_large_hello / no_pq_response: hold, don't close
    require_sni: bool = False
    reject_http_alpn: bool = False  # like Dovecot 2.4: alert 120 if only h2/http1.1 offered
    silent: bool = False
    accept_first_flight: bool = True
    # Real-world misbehaviour (Office 365 SMTP, Yahoo IMAP, Yandex, CloudFront):
    #   "close" | "unexpected_message" | "hang" -> how to answer a hello with no classical group
    no_pq_response: str | None = None
    # Pre-1.3: suites the server will pick from, in its preference order (DHE-only,
    # RC4-only, ...). None = pick the first suite the client offers.
    legacy_suites: tuple[int, ...] | None = None
    certificates: tuple[bytes, ...] = ()  # DER chain sent in TLS <= 1.2 handshakes
    hellos: list[DecodedHello] = field(default_factory=list)


async def _read_record(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(5)
    length = (header[3] << 8) | header[4]
    return header + await reader.readexactly(length)


def respond(cfg: FakeServerConfig, raw: bytes) -> bytes | None:
    try:
        hello = decode_client_hello(raw)
    except DecodeError:
        return alert(50)
    cfg.hellos.append(hello)
    if cfg.drop_large_hello is not None and len(raw) > cfg.drop_large_hello:
        return HANG if cfg.hang_on_drop else None
    if cfg.require_sni and not hello.server_name:
        return alert(112)
    if cfg.reject_http_alpn and hello.alpn:
        return alert(120)  # no_application_protocol
    if not hello.versions:  # pre-1.3 style hello
        if hello.legacy_version in cfg.legacy_versions:
            suite = _pick_legacy_suite(cfg, hello)
            if suite is None:
                return alert(HANDSHAKE_FAILURE)
            return tls12_server_hello(hello.legacy_version, suite, cfg.certificates)
        return alert(PROTOCOL_VERSION)
    if not cfg.tls13:
        if 0x0303 in hello.versions and 0x0303 in cfg.legacy_versions:
            suite = _pick_legacy_suite(cfg, hello)
            if suite is None:
                return alert(HANDSHAKE_FAILURE)
            return tls12_server_hello(suite=suite, certificates=cfg.certificates)
        return alert(PROTOCOL_VERSION)
    shares = {g for g, _ in hello.key_shares}
    for g in cfg.pq_groups:
        if g in hello.groups:
            if g in shares and cfg.accept_first_flight:
                return server_hello(group=g, share_len=1088 + 32)
            return server_hello(group=g, hrr=True)
    if cfg.classical and X25519 in hello.groups:
        if X25519 in shares:
            return server_hello(group=X25519)
        return server_hello(group=X25519, hrr=True)
    if cfg.no_pq_response == "close":
        return None
    if cfg.no_pq_response == "hang":
        return HANG
    if cfg.no_pq_response == "unexpected_message":
        return alert(UNEXPECTED_MESSAGE)
    return alert(HANDSHAKE_FAILURE)


def _pick_legacy_suite(cfg: FakeServerConfig, hello: DecodedHello) -> int | None:
    if cfg.legacy_suites is None:
        return 0xC02F
    return next((s for s in cfg.legacy_suites if s in hello.cipher_suites), None)


class FakeTlsServer:
    def __init__(self, cfg: FakeServerConfig) -> None:
        self.cfg = cfg
        self.server: asyncio.Server | None = None
        self.port = 0
        self.connections = 0

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            raw = await asyncio.wait_for(_read_record(reader), 5)
            if self.cfg.silent:
                await asyncio.wait_for(reader.read(), 10)  # until the client gives up
                return
            out = respond(self.cfg, raw)
            if out is HANG:
                await asyncio.wait_for(reader.read(), 10)
                return
            if out:
                writer.write(out)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
            pass  # the client under test may hang up first
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def __aenter__(self) -> FakeTlsServer:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()


@contextlib.asynccontextmanager
async def fake_server(**kw: object) -> AsyncIterator[FakeTlsServer]:
    async with FakeTlsServer(FakeServerConfig(**kw)) as srv:  # type: ignore[arg-type]
        yield srv
