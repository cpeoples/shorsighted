"""End-to-end probe tests against an in-process fake TLS server (no OpenSSL)."""

from __future__ import annotations

import ast
import asyncio
import ssl
from pathlib import Path

import pytest

import shorsighted.probe.kexprobe as kexprobe
from shorsighted.models import KexStatus, ProbeStatus, Target
from shorsighted.probe.kexprobe import (
    ProbeOptions,
    classify,
    probe_kex,
    probe_sni_required,
    probe_version,
)
from shorsighted.probe.net import NetError
from shorsighted.probe.parser import ResponseKind, ServerResponse
from shorsighted.probe.resolve import ResolveOptions
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import load_trust_store
from tests.fixtures.certs import NOW
from tests.fixtures.handshakes import KYBER_DRAFT, X25519MLKEM768, fake_server

OPTS = ProbeOptions(timeout=2.0)
# Windows retries a refused localhost connect for ~2s before reporting it.
REFUSED_TIMEOUT = 10.0


@pytest.mark.parametrize(
    ("server_kw", "expected", "group"),
    [
        ({"pq_groups": (X25519MLKEM768,)}, KexStatus.PQ_HYBRID, "X25519MLKEM768"),
        ({"pq_groups": (0x11EB,)}, KexStatus.PQ_HYBRID, "SecP256r1MLKEM768"),
        (
            {"pq_groups": (X25519MLKEM768,), "accept_first_flight": False},
            KexStatus.PQ_HYBRID,
            "X25519MLKEM768",
        ),
        ({"pq_groups": (KYBER_DRAFT,)}, KexStatus.LEGACY_DRAFT_PQ, "X25519Kyber768Draft00"),
        ({}, KexStatus.CLASSICAL_ONLY, "x25519"),
        ({"tls13": False}, KexStatus.NO_TLS13, None),
        ({"tls13": False, "legacy_versions": ()}, KexStatus.NO_TLS13, None),
    ],
)
async def test_probe_kex_verdicts(server_kw: dict, expected: KexStatus, group: str | None) -> None:  # type: ignore[type-arg]
    async with fake_server(**server_kw) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
    assert k.status == expected, k
    assert k.group_name == group
    assert srv.connections <= 2


async def test_hrr_path_uses_single_connection() -> None:
    async with fake_server(pq_groups=(X25519MLKEM768,), accept_first_flight=False) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
    assert k.hello_retry and srv.connections == 1


async def test_refused_is_error() -> None:
    async with fake_server() as srv:
        port = srv.port
    k = await probe_kex("127.0.0.1", port, "example.com", ProbeOptions(timeout=REFUSED_TIMEOUT))
    assert k.status == KexStatus.ERROR and k.error_kind == "refused"


async def test_kex_probe_times_out_on_silent_tls_server() -> None:
    async with fake_server(silent=True) as srv:
        k = await probe_kex("127.0.0.1", srv.port, None, ProbeOptions(timeout=0.3))
    assert k.status == KexStatus.ERROR and k.error_kind == "timeout"


async def test_version_and_sni_probes() -> None:
    async with fake_server(legacy_versions=(0x0301, 0x0303), require_sni=True) as srv:
        assert await probe_version("127.0.0.1", srv.port, "a", 0x0301, OPTS) is True
        assert await probe_version("127.0.0.1", srv.port, "a", 0x0302, OPTS) is False
        assert await probe_version("127.0.0.1", srv.port, "a", 0x0303, OPTS) is True
        assert await probe_sni_required("127.0.0.1", srv.port, OPTS) is True
    async with fake_server() as srv:
        assert await probe_sni_required("127.0.0.1", srv.port, OPTS) is False


async def test_no_application_protocol_retries_without_alpn() -> None:
    async with fake_server(pq_groups=(X25519MLKEM768,), reject_http_alpn=True) as srv:
        opts = ProbeOptions(timeout=2.0)
        k = await probe_kex("127.0.0.1", srv.port, "example.com", opts)
    assert k.status == KexStatus.PQ_HYBRID
    assert opts.alpn == ()  # sticky for the rest of the target
    assert [bool(h.alpn) for h in srv.cfg.hellos] == [True, False]


async def test_probe_uses_its_own_alpn_while_another_ip_drops_it() -> None:
    """Another IP of the same target clearing the shared ALPN must not change this probe's hellos."""
    opts = ProbeOptions(timeout=2.0)
    async with fake_server() as srv:  # classical-only: PQ attempt plus size control follow
        task = asyncio.create_task(probe_kex("127.0.0.1", srv.port, "example.com", opts))
        await asyncio.sleep(0)  # probe_kex has taken its copy
        opts.alpn = ()
        k = await task
    assert k.status == KexStatus.CLASSICAL_ONLY
    assert len(srv.cfg.hellos) >= 2 and all(h.alpn for h in srv.cfg.hellos)


async def test_alpn_rejection_sticks_for_the_whole_target() -> None:
    """Dovecot 2.4 on a generic TLS port: alert 120 for h2/http1.1, so drop ALPN once and keep it off."""
    async with fake_server(pq_groups=(X25519MLKEM768,), reject_http_alpn=True) as srv:
        r = await probe_target(
            Target(host="127.0.0.1", port=srv.port),
            TargetProbeConfig(timeout=1.0, check_legacy_versions=False),
            load_trust_store(),
            NOW,
        )
    assert r.kex[0].status == KexStatus.PQ_HYBRID
    assert [bool(h.alpn) for h in srv.cfg.hellos][:2] == [True, False]
    assert not any(h.alpn for h in srv.cfg.hellos[1:])


async def test_kex_never_touches_ssl(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("ssl used in KEX path")

    monkeypatch.setattr(ssl.SSLContext, "__new__", boom)
    monkeypatch.setattr(ssl, "create_default_context", boom)
    async with fake_server(pq_groups=(X25519MLKEM768,)) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
    assert k.status == KexStatus.PQ_HYBRID


@pytest.mark.parametrize(
    "module", ["kexprobe", "clienthello", "parser", "groups", "starttls", "net"]
)
def test_kex_modules_do_not_import_ssl(module: str) -> None:
    src = Path(kexprobe.__file__).with_name(f"{module}.py").read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            assert all(a.name.split(".")[0] != "ssl" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in {"ssl", "_ssl"}


async def test_probe_target_against_fake_server() -> None:
    async with fake_server(pq_groups=(X25519MLKEM768,), legacy_versions=(0x0301, 0x0303)) as srv:
        cfg = TargetProbeConfig(timeout=1.0, resolve=ResolveOptions())
        r = await probe_target(
            Target(host="127.0.0.1", port=srv.port),
            cfg,
            load_trust_store(),
            NOW,
        )
    assert r.status == ProbeStatus.OK
    assert r.kex[0].status == KexStatus.PQ_HYBRID
    assert (
        r.tls_versions.tls13 is True
        and r.tls_versions.tls10 is True
        and r.tls_versions.tls11 is False
    )
    assert r.chain_error  # fake server cannot complete a real handshake
    assert r.sni_required is None  # not checked for IP targets


async def test_probe_target_skipped_and_dns_error() -> None:
    trust = load_trust_store()
    r = await probe_target(
        Target(host="10.0.0.1", probe_skipped="internal"), TargetProbeConfig(), trust, NOW
    )
    assert r.status == ProbeStatus.SKIPPED
    r = await probe_target(
        Target(host="::1"), TargetProbeConfig(resolve=ResolveOptions(ipv6=False)), trust, NOW
    )
    assert r.status == ProbeStatus.DNS_ERROR


async def test_probe_target_unreachable() -> None:
    async with fake_server() as srv:
        port = srv.port
    r = await probe_target(
        Target(host="127.0.0.1", port=port),
        TargetProbeConfig(timeout=REFUSED_TIMEOUT),
        load_trust_store(),
        NOW,
    )
    assert r.status == ProbeStatus.TLS_ERROR
    assert [k.error_kind for k in r.kex] == ["refused"]


def _sh(
    group: int | None, version: int = 0x0304, kind: ResponseKind = ResponseKind.SERVER_HELLO
) -> ServerResponse:
    return ServerResponse(kind, version=version, selected_group=group)


@pytest.mark.parametrize(
    ("first", "first_err", "second", "second_err", "expected"),
    [
        (
            _sh(0x1D),
            None,
            ServerResponse(ResponseKind.ALERT, alert="protocol_version"),
            None,
            KexStatus.CLASSICAL_ONLY,
        ),
        (
            ServerResponse(ResponseKind.ALERT, alert="handshake_failure"),
            None,
            ServerResponse(ResponseKind.ALERT, alert="handshake_failure"),
            None,
            KexStatus.ERROR,
        ),
        (
            ServerResponse(ResponseKind.ALERT, alert="handshake_failure"),
            None,
            _sh(0x11EC),
            None,
            KexStatus.PQ_HYBRID,
        ),
        (None, NetError("reset", "reset"), None, None, KexStatus.ERROR),
        (ServerResponse(ResponseKind.MALFORMED, error="x"), None, None, None, KexStatus.ERROR),
        (_sh(0x6399), None, None, NetError("reset", "r"), KexStatus.LEGACY_DRAFT_PQ),
        (
            _sh(0x18, kind=ResponseKind.HELLO_RETRY),
            None,
            ServerResponse(ResponseKind.ALERT, alert="handshake_failure"),
            None,
            KexStatus.CLASSICAL_ONLY,
        ),
        # braintreegateway.com answers the PQ-only hello with a TLS 1.2 ServerHello.
        (_sh(0x1D), None, _sh(None, version=0x0303), None, KexStatus.CLASSICAL_ONLY),
        # ...but TLS 1.2 on the *first* hello is still "no TLS 1.3".
        (_sh(None, version=0x0303), None, _sh(None, version=0x0303), None, KexStatus.NO_TLS13),
    ],
)
def test_classify_table(first, first_err, second, second_err, expected) -> None:  # type: ignore[no-untyped-def]
    assert classify(first, first_err, second, second_err).status == expected
