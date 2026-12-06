"""In-process STARTTLS servers: real plaintext dialogues, then a real TLS upgrade.

The TLS side is Python's ``ssl`` (OpenSSL), so with OpenSSL 3.5+ the upgraded
connection genuinely negotiates X25519MLKEM768, end to end, offline.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from tests.fixtures.certs import chain, key

PQ_CAPABLE = ssl.OPENSSL_VERSION_INFO >= (3, 5)
DOMAIN = "mail.example.test"


@cache
def _pem_files() -> tuple[str, str]:
    certs = chain("p384", "p384", "p256", cn=DOMAIN)
    d = Path(tempfile.mkdtemp(prefix="shorsighted-starttls-"))
    certfile, keyfile = d / "chain.pem", d / "key.pem"
    certfile.write_bytes(b"".join(c.public_bytes(Encoding.PEM) for c in certs[:2]))
    keyfile.write_bytes(
        key("p256").private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return str(certfile), str(keyfile)


def server_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(*_pem_files())
    return ctx


@dataclass
class StartTlsServerConfig:
    protocol: str
    offer: bool = True  # advertise STARTTLS
    accept: bool = True  # accept the upgrade command
    caps_in_greeting: bool = True  # IMAP: [CAPABILITY ...] in the greeting
    greeting: str | None = None  # override the first line
    received: list[bytes] = field(default_factory=list)


Reader = asyncio.StreamReader
Writer = asyncio.StreamWriter
Dialogue = Callable[[StartTlsServerConfig, Reader, Writer], Awaitable[bool]]


async def _say(w: Writer, text: str) -> None:
    w.write(text.encode())
    await w.drain()


async def _hear(cfg: StartTlsServerConfig, r: Reader) -> str:
    line = await asyncio.wait_for(r.readline(), 5)
    cfg.received.append(line)
    return line.decode().strip()


async def _smtp(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    await _say(w, (cfg.greeting or "220 mx.example.test ESMTP Postfix (Debian)") + "\r\n")
    if not (await _hear(cfg, r)).upper().startswith("EHLO"):
        return False
    ext = ["mx.example.test", "PIPELINING", "SIZE 10240000"]
    if cfg.offer:
        ext.append("STARTTLS")
    ext.append("8BITMIME")
    await _say(
        w, "".join(f"250{'-' if i < len(ext) - 1 else ' '}{e}\r\n" for i, e in enumerate(ext))
    )
    if (await _hear(cfg, r)).upper() != "STARTTLS":
        return False
    if not cfg.accept:
        await _say(w, "454 4.7.0 TLS not available due to local problem\r\n")
        return False
    await _say(w, "220 2.0.0 Ready to start TLS\r\n")
    return True


async def _imap(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    caps = "IMAP4rev1 SASL-IR LOGIN-REFERRALS" + (" STARTTLS LOGINDISABLED" if cfg.offer else "")
    if cfg.greeting:
        await _say(w, cfg.greeting + "\r\n")
    elif cfg.caps_in_greeting:
        await _say(w, f"* OK [CAPABILITY {caps}] Dovecot ready.\r\n")
    else:
        await _say(w, "* OK Dovecot ready.\r\n")
    while True:
        line = await _hear(cfg, r)
        if not line:
            return False
        tag, _, cmd = line.partition(" ")
        if cmd.upper() == "CAPABILITY":
            await _say(w, f"* CAPABILITY {caps}\r\n{tag} OK Capability completed.\r\n")
        elif cmd.upper() == "STARTTLS":
            if not cfg.accept:
                await _say(w, f"{tag} BAD TLS support isn't enabled.\r\n")
                return False
            await _say(w, f"{tag} OK Begin TLS negotiation now.\r\n")
            return True
        else:
            await _say(w, f"{tag} BAD Error in IMAP command\r\n")
            return False


async def _pop3(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    await _say(w, (cfg.greeting or "+OK Dovecot ready.") + "\r\n")
    while True:
        cmd = (await _hear(cfg, r)).upper()
        if cmd == "CAPA":
            caps = ["TOP", "UIDL", "USER"] + (["STLS"] if cfg.offer else [])
            await _say(w, "+OK\r\n" + "".join(c + "\r\n" for c in caps) + ".\r\n")
        elif cmd == "STLS":
            if not (cfg.offer and cfg.accept):
                await _say(w, "-ERR Command not permitted\r\n")
                return False
            await _say(w, "+OK Begin TLS negotiation now.\r\n")
            return True
        else:
            return False


async def _ftp(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    await _say(w, (cfg.greeting or "220 (vsFTPd 3.0.5)") + "\r\n")
    if (await _hear(cfg, r)).upper() != "AUTH TLS":
        return False
    if not cfg.offer:
        await _say(w, "530 Please login with USER and PASS.\r\n")
        return False
    await _say(w, "234 Proceed with negotiation.\r\n")
    return True


async def _ldap(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    head = await asyncio.wait_for(r.readexactly(2), 5)
    body = await r.readexactly(head[1])
    cfg.received.append(head + body)
    code, diag = (0, b"") if cfg.offer else (2, b"unsupported extended operation")
    # ExtendedResponse: resultCode ENUMERATED, matchedDN "", diagnosticMessage
    resp = b"\x0a\x01" + bytes([code]) + b"\x04\x00" + b"\x04" + bytes([len(diag)]) + diag
    op = b"\x78" + bytes([len(resp)]) + resp
    msg = b"\x02\x01\x01" + op
    w.write(b"\x30" + bytes([len(msg)]) + msg)
    await w.drain()
    return cfg.offer


async def _postgres(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    req = await asyncio.wait_for(r.readexactly(8), 5)
    cfg.received.append(req)
    w.write(b"S" if cfg.offer else b"N")
    await w.drain()
    return cfg.offer


async def _xmpp(cfg: StartTlsServerConfig, r: Reader, w: Writer) -> bool:
    buf = b""
    while b"version='1.0'>" not in buf:
        chunk = await asyncio.wait_for(r.read(4096), 5)
        if not chunk:
            return False
        buf += chunk
    cfg.received.append(buf)
    tls = (
        "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"
        if cfg.offer
        else ""
    )
    await _say(
        w,
        "<?xml version='1.0'?><stream:stream from='example.test' id='abc' version='1.0' "
        "xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"
        f"<stream:features>{tls}<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>"
        "<mechanism>PLAIN</mechanism></mechanisms></stream:features>",
    )
    if not cfg.offer:
        return False
    cmd = await asyncio.wait_for(r.read(4096), 5)
    cfg.received.append(cmd)
    if b"<starttls" not in cmd:
        return False
    await _say(w, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    return True


DIALOGUES: dict[str, Dialogue] = {
    "smtp": _smtp,
    "imap": _imap,
    "pop3": _pop3,
    "ftp": _ftp,
    "ldap": _ldap,
    "postgres": _postgres,
    "xmpp": _xmpp,
}


class FakeStartTlsServer:
    def __init__(self, cfg: StartTlsServerConfig) -> None:
        self.cfg = cfg
        self.ctx = server_context()
        self.server: asyncio.Server | None = None
        self.port = 0
        self.connections = 0
        self.upgrades = 0

    async def _handle(self, reader: Reader, writer: Writer) -> None:
        self.connections += 1
        try:
            if await DIALOGUES[self.cfg.protocol](self.cfg, reader, writer):
                self.upgrades += 1
                await writer.start_tls(self.ctx, ssl_handshake_timeout=5)
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(reader.read(1), 2)
        except Exception:  # probes hang up mid-handshake on purpose
            pass
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def __aenter__(self) -> FakeStartTlsServer:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc: object) -> None:
        assert self.server is not None
        self.server.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self.server.wait_closed(), 2)


@contextlib.asynccontextmanager
async def starttls_server(protocol: str, **kw: object) -> AsyncIterator[FakeStartTlsServer]:
    async with FakeStartTlsServer(StartTlsServerConfig(protocol, **kw)) as srv:  # type: ignore[arg-type]
        yield srv
