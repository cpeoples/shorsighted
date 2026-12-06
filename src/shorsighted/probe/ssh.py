"""SSH probe: read the server identification string and KEXINIT, then close.

No authentication and no key exchange are performed. RFC 4253 lets both
sides send their identification string immediately, and servers send their
KEXINIT (algorithm lists, in plaintext) right after.
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass, field

from shorsighted import __version__
from shorsighted.models import NetErrorKind, SshProbe
from shorsighted.probe.net import MIN_STEP_TIMEOUT, NetError, close_writer, connect

CLIENT_ID = f"SSH-2.0-ShorSighted_{__version__}\r\n".encode()
READ_CHUNK = 65536
MAX_PRE_BANNER = 8192
MAX_PACKET = 256 * 1024
SSH_MSG_KEXINIT = 20


@dataclass
class SshParse:
    complete: bool = False
    banner: str | None = None
    kex: list[str] = field(default_factory=list)
    host_keys: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    error: str | None = None


def _name_list(buf: bytes, pos: int) -> tuple[list[str], int]:
    if pos + 4 > len(buf):
        raise ValueError("truncated name-list length")
    (n,) = struct.unpack_from("!I", buf, pos)
    pos += 4
    if pos + n > len(buf):
        raise ValueError("truncated name-list")
    raw = buf[pos : pos + n]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("non-ASCII name-list") from exc
    return [s for s in text.split(",") if s], pos + n


def parse_kexinit(payload: bytes) -> SshParse:
    out = SshParse()
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        out.error = f"expected KEXINIT, got message type {payload[0] if payload else 'none'}"
        return out
    pos = 1 + 16  # message type + cookie
    if len(payload) < pos:
        out.error = "truncated KEXINIT"
        return out
    lists: list[list[str]] = []
    try:
        for _ in range(10):
            items, pos = _name_list(payload, pos)
            lists.append(items)
    except ValueError as exc:
        out.error = f"malformed KEXINIT: {exc}"
        return out
    out.kex, out.host_keys = lists[0], lists[1]
    out.ciphers = list(dict.fromkeys(lists[2] + lists[3]))
    out.macs = list(dict.fromkeys(lists[4] + lists[5]))
    out.complete = True
    return out


def parse_ssh_server(data: bytes) -> SshParse:
    """Parse banner + first binary packet. Never raises; ``complete`` is False if more data is needed."""
    try:
        return _parse(data)
    except Exception as exc:  # defensive
        return SshParse(error=f"{type(exc).__name__}: {exc}")


def _parse(data: bytes) -> SshParse:
    out = SshParse()
    pos = 0
    banner: str | None = None
    while banner is None:
        nl = data.find(b"\n", pos)
        if nl < 0:
            if len(data) > MAX_PRE_BANNER:
                out.error = "no SSH identification string"
            return out
        line = data[pos:nl].rstrip(b"\r")
        pos = nl + 1
        if line.startswith(b"SSH-"):
            banner = line.decode("utf-8", "replace")
        elif pos > MAX_PRE_BANNER:
            out.error = "no SSH identification string"
            return out
    out.banner = banner
    if not (banner.startswith("SSH-2.0-") or banner.startswith("SSH-1.99-")):
        out.error = f"unsupported SSH protocol version: {banner}"
        out.complete = True
        return out
    if len(data) - pos < 5:
        return out
    (plen,) = struct.unpack_from("!I", data, pos)
    if plen > MAX_PACKET or plen < 2:
        out.error = f"invalid packet length {plen}"
        out.complete = True
        return out
    if len(data) - pos - 4 < plen:
        return out
    padding = data[pos + 4]
    payload = data[pos + 5 : pos + 4 + plen - padding]
    parsed = parse_kexinit(payload)
    parsed.banner = banner
    parsed.complete = True
    return parsed


def software_of(banner: str | None) -> str | None:
    if not banner:
        return None
    parts = banner.split("-", 2)
    return parts[2].split(" ", 1)[0] if len(parts) == 3 else None


def _probe_result(
    ip: str, parsed: SshParse, error: str | None, kind: NetErrorKind | None = None
) -> SshProbe:
    return SshProbe(
        ip=ip,
        banner=parsed.banner,
        software=software_of(parsed.banner),
        kex_algorithms=parsed.kex,
        host_key_algorithms=parsed.host_keys,
        ciphers=parsed.ciphers,
        macs=parsed.macs,
        error=error,
        error_kind=kind,
    )


async def probe_ssh(ip: str, port: int, timeout: float) -> SshProbe:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    try:
        reader, writer = await connect(ip, port, timeout)
    except NetError as err:
        return SshProbe(ip=ip, error=f"{err.kind}: {err}", error_kind=err.kind)
    received = b""
    parsed = SshParse()
    try:
        writer.write(CLIENT_ID)
        try:
            # A peer that never reads would otherwise stall drain() past the deadline.
            await asyncio.wait_for(writer.drain(), max(deadline - loop.time(), MIN_STEP_TIMEOUT))
        except TimeoutError:
            return _probe_result(
                ip, parsed, f"timeout: could not send identification within {timeout:g}s", "timeout"
            )
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(READ_CHUNK), deadline - loop.time())
            except TimeoutError:
                return _probe_result(
                    ip, parsed, f"timeout: no KEXINIT within {timeout:g}s", "timeout"
                )
            if not chunk:
                if parsed.error:
                    return _probe_result(ip, parsed, parsed.error)
                return _probe_result(
                    ip, parsed, "closed: connection closed before KEXINIT", "closed"
                )
            received += chunk
            parsed = parse_ssh_server(received)
            if parsed.complete or parsed.error:
                return _probe_result(ip, parsed, parsed.error)
            if len(received) > MAX_PACKET + MAX_PRE_BANNER:
                return _probe_result(ip, parsed, "malformed: response too large")
    except OSError as exc:
        return SshProbe(ip=ip, error=f"reset: {exc.strerror or exc}", error_kind="reset")
    finally:
        await close_writer(writer)
