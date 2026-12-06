"""SSH probe parser, live probe against a fake server, and SSD-SSH."""

from __future__ import annotations

import asyncio
import contextlib
import os
import struct
from collections.abc import AsyncIterator, Sequence

import pytest
from hypothesis import given
from hypothesis import strategies as st

from shorsighted.checks.base import CheckContext
from shorsighted.checks.ssh import check_ssh
from shorsighted.models import ProbeResult, ProbeStatus, Severity, SshProbe, Target
from shorsighted.probe.ssh import parse_kexinit, parse_ssh_server, probe_ssh, software_of
from tests.fixtures.builders import CTX

OPENSSH_10_KEX = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "curve25519-sha256",
    "ecdh-sha2-nistp256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
]
HOSTKEYS = ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]


def name_list(items: Sequence[str]) -> bytes:
    data = ",".join(items).encode()
    return struct.pack("!I", len(data)) + data


def kexinit(
    kex: Sequence[str] = OPENSSH_10_KEX,
    hostkeys: Sequence[str] = HOSTKEYS,
    ciphers: Sequence[str] = ("chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"),
    macs: Sequence[str] = ("hmac-sha2-256-etm@openssh.com",),
) -> bytes:
    payload = bytes([20]) + os.urandom(16)
    for lst in (kex, hostkeys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += name_list(lst)
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 8 - (len(payload) + 5) % 8
    pad = pad + 8 if pad < 4 else pad
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def server_bytes(banner: bytes = b"SSH-2.0-OpenSSH_10.0p2 Debian-5", **kw: object) -> bytes:
    return banner + b"\r\n" + kexinit(**kw)  # type: ignore[arg-type]


def test_parse_full() -> None:
    p = parse_ssh_server(server_bytes())
    assert p.complete and p.error is None
    assert p.banner == "SSH-2.0-OpenSSH_10.0p2 Debian-5"
    assert p.kex == OPENSSH_10_KEX
    assert p.host_keys == HOSTKEYS
    assert software_of(p.banner) == "OpenSSH_10.0p2"


def test_parse_pre_banner_lines_and_partial() -> None:
    data = b"Welcome\r\nSome MOTD\r\n" + server_bytes()
    assert parse_ssh_server(data).complete
    for cut in (5, 30, len(data) - 3):
        p = parse_ssh_server(data[:cut])
        assert not p.complete and p.error is None


def test_parse_ssh1_and_garbage() -> None:
    p = parse_ssh_server(b"SSH-1.5-old\r\n")
    assert p.complete and "unsupported" in (p.error or "")
    assert parse_ssh_server(b"HTTP/1.1 400 Bad Request\r\n" * 600).error
    p = parse_ssh_server(b"SSH-2.0-x\r\n" + struct.pack("!IB", 999_999_999, 4))
    assert "invalid packet length" in (p.error or "")
    assert "expected KEXINIT" in (parse_kexinit(b"\x15rest").error or "")


@given(st.binary(max_size=600))
def test_parser_never_raises(data: bytes) -> None:
    parse_ssh_server(data)
    parse_ssh_server(b"SSH-2.0-fuzz\r\n" + data)


class FakeSshServer:
    def __init__(self, payload: bytes, silent: bool = False) -> None:
        self.payload, self.silent = payload, silent
        self.received = b""

    async def handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            if self.silent:
                await asyncio.wait_for(r.read(), 10)  # until the client gives up
                return
            w.write(self.payload)
            await w.drain()
            self.received = await asyncio.wait_for(r.readline(), 2)
            await asyncio.sleep(0.2)
        except (OSError, TimeoutError):
            pass  # the client under test may hang up first
        finally:
            w.close()


@contextlib.asynccontextmanager
async def serve(server: FakeSshServer) -> AsyncIterator[int]:
    srv = await asyncio.start_server(server.handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        srv.close()
        await srv.wait_closed()


async def test_probe_live_fake_server() -> None:
    fake = FakeSshServer(server_bytes())
    async with serve(fake) as port:
        p = await probe_ssh("127.0.0.1", port, 2.0)
    assert p.error is None
    assert p.kex_algorithms == OPENSSH_10_KEX
    assert p.software == "OpenSSH_10.0p2"
    assert fake.received.startswith(b"SSH-2.0-ShorSighted_")


async def test_probe_chunked_and_closed() -> None:
    async with serve(FakeSshServer(b"SSH-2.0-x\r\n")) as port:
        p = await probe_ssh("127.0.0.1", port, 2.0)
    assert p.banner == "SSH-2.0-x" and p.error_kind == "closed"


async def test_probe_timeout_and_refused() -> None:
    async with serve(FakeSshServer(b"", silent=True)) as port:
        p = await probe_ssh("127.0.0.1", port, 0.3)
    assert p.error_kind == "timeout"
    srv = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    srv.close()
    await srv.wait_closed()
    p = await probe_ssh("127.0.0.1", port, 10.0)  # Windows retries a refused connect for ~2s
    assert p.error_kind == "refused"


def result(*probes: SshProbe) -> ProbeResult:
    return ProbeResult(
        target=Target(host="h.example", port=22, protocol="ssh"),
        status=ProbeStatus.OK,
        ips=[p.ip for p in probes],
        ssh=list(probes),
    )


def sp(
    kex: list[str], hostkeys: list[str] = HOSTKEYS, ip: str = "192.0.2.1", **kw: object
) -> SshProbe:
    return SshProbe(
        ip=ip, banner="SSH-2.0-x", kex_algorithms=kex, host_key_algorithms=hostkeys, **kw
    )


@pytest.fixture
def ctx() -> CheckContext:
    return CTX


def titles(findings: list) -> list[tuple[Severity, str]]:  # type: ignore[type-arg]
    return [(f.severity, f.title) for f in findings]


def test_ssh_mlkem_passes(ctx: CheckContext) -> None:
    fs = check_ssh(result(sp(OPENSSH_10_KEX)), ctx)
    assert fs[0].passed and "mlkem768x25519-sha256" in fs[0].title
    assert not any(f.severity >= Severity.MEDIUM and not f.passed for f in fs)


def test_ssh_sntrup_only_low(ctx: CheckContext) -> None:
    fs = check_ssh(result(sp(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"])), ctx)
    assert fs[0].severity == Severity.LOW and "NTRU" in fs[0].title


def test_ssh_classical_high_and_weak(ctx: CheckContext) -> None:
    fs = check_ssh(
        result(
            sp(
                ["curve25519-sha256", "diffie-hellman-group14-sha1"],
                ["ssh-dss", "ssh-rsa"],
                ciphers=["aes128-ctr", "3des-cbc"],
            )
        ),
        ctx,
    )
    t = titles(fs)
    assert (
        Severity.HIGH,
        "No post-quantum SSH key exchange: sessions exposed to harvest-now, decrypt-later",
    ) in t
    assert any("SHA-1 Diffie-Hellman" in x for _, x in t)
    assert any("3des-cbc" in x for _, x in t)
    assert any(s == Severity.HIGH and "ssh-dss" in x for s, x in t)
    assert any(s == Severity.MEDIUM and "ssh-rsa" in x for s, x in t)
    classical = next(
        f
        for f in fs
        if f.title
        == "No post-quantum SSH key exchange: sessions exposed to harvest-now, decrypt-later"
    )
    assert classical.applies_to is not None


def test_ssh_pq_hostkey(ctx: CheckContext) -> None:
    fs = check_ssh(
        result(sp(OPENSSH_10_KEX, ["ssh-mldsa44-ed25519@openssh.com", "ssh-ed25519"])), ctx
    )
    assert any(f.passed and "Post-quantum host key" in f.title for f in fs)


def test_ssh_inconsistent_and_inconclusive(ctx: CheckContext) -> None:
    fs = check_ssh(result(sp(OPENSSH_10_KEX), sp(["curve25519-sha256"], ip="192.0.2.2")), ctx)
    assert any("Inconsistent" in f.title for f in fs)
    fs = check_ssh(result(SshProbe(ip="192.0.2.1", error="timeout: x")), ctx)
    assert titles(fs) == [(Severity.LOW, "SSH probe inconclusive")]


def test_ssh_ignores_tls_targets(ctx: CheckContext) -> None:
    r = result(sp(OPENSSH_10_KEX))
    r.target = Target(host="h.example")
    assert check_ssh(r, ctx) == []


async def test_probe_drain_is_bounded_by_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """A peer that never reads (full send buffer) must not hang the probe past its timeout."""
    from shorsighted.probe import ssh

    class StuckWriter:
        def write(self, data: bytes) -> None:
            pass

        async def drain(self) -> None:
            await asyncio.sleep(3600)

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def fake_connect(ip: str, port: int, timeout: float):  # type: ignore[no-untyped-def]
        return asyncio.StreamReader(), StuckWriter()

    monkeypatch.setattr(ssh, "connect", fake_connect)
    p = await asyncio.wait_for(probe_ssh("192.0.2.1", 22, 0.2), 5)
    assert p.error_kind == "timeout"
