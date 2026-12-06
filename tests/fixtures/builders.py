"""Shared builders for probe results, check contexts and stub probes."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from shorsighted.checks.base import CheckContext
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.models import KexProbe, KexStatus, ProbeResult, Target
from shorsighted.probe.scheduler import Gate
from tests.fixtures.certs import NOW

IP = "192.0.2.1"
DEADLINES = DeadlineSet.load()
CTX = CheckContext(DEADLINES, NOW)


def kex_result(
    target: Target | None = None,
    status: KexStatus = KexStatus.CLASSICAL_ONLY,
    *,
    group_name: str | None = "x25519",
    tls_version: str | None = "TLSv1.3",
    **kw: Any,
) -> ProbeResult:
    """A probed TLS target with one KEX verdict from :data:`IP`."""
    return ProbeResult(
        target=target or Target(host="example.com"),
        ips=[IP],
        kex=[KexProbe(ip=IP, status=status, group_name=group_name, tls_version=tls_version)],
        **kw,
    )


def stub_probe(
    status: KexStatus = KexStatus.CLASSICAL_ONLY,
) -> Callable[[Target, Gate], Awaitable[ProbeResult]]:
    """A scheduler probe that passes through the per-IP gate and answers ``status``."""

    async def probe(t: Target, gate: Gate) -> ProbeResult:
        async with gate(IP):
            pass
        return kex_result(t, status)

    return probe
