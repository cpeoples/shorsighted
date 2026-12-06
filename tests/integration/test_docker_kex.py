"""SSD-KEX against real OpenSSL 3.5+ servers (opt-in: pytest -m docker).

Start the servers first:
    docker compose -f docker/docker-compose.yml up -d --build
"""

from __future__ import annotations

import datetime as dt
import socket

import pytest

from shorsighted.checks.base import CheckContext
from shorsighted.checks.kex import check_kex
from shorsighted.engine.deadlines import DeadlineSet, load_bundled
from shorsighted.models import KexStatus, Target
from shorsighted.probe.kexprobe import ProbeOptions, probe_kex
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import load_trust_store

pytestmark = pytest.mark.docker

SERVERS = {
    14443: KexStatus.PQ_HYBRID,
    14444: KexStatus.CLASSICAL_ONLY,
    14445: KexStatus.NO_TLS13,
}


def _up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


@pytest.mark.parametrize(("port", "expected"), list(SERVERS.items()))
async def test_openssl_server_verdicts(port: int, expected: KexStatus) -> None:
    if not _up(port):
        pytest.skip("docker test servers not running")
    k = await probe_kex("127.0.0.1", port, "localhost", ProbeOptions(timeout=5))
    assert k.status == expected, k.attempts


async def test_full_target_probe_pq_server() -> None:
    if not _up(14443):
        pytest.skip("docker test servers not running")
    now = dt.datetime.now(dt.UTC)
    r = await probe_target(
        Target(host="127.0.0.1", port=14443, sni="localhost"),
        TargetProbeConfig(timeout=5),
        load_trust_store(),
        now,
    )
    assert r.chain and r.chain[0].curve == "secp384r1"
    assert r.chain_verified is False  # self-signed test cert
    findings = check_kex(r, CheckContext(DeadlineSet(load_bundled()), now))
    assert any(f.passed for f in findings)
