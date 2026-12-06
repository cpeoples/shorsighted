"""SSH probe against real OpenSSH 10 servers (opt-in: pytest -m docker).

docker compose -f docker/docker-compose.yml up -d --build
"""

from __future__ import annotations

import datetime as dt
import socket

import pytest

from shorsighted.checks.base import CheckContext
from shorsighted.checks.ssh import check_ssh
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.models import ProbeResult, Severity, Target
from shorsighted.probe.ssh import probe_ssh

pytestmark = pytest.mark.docker


def _up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


@pytest.fixture(autouse=True)
def require_compose() -> None:
    if not (_up(12222) and _up(12223)):
        pytest.skip("docker compose SSH services are not running")


async def _check(port: int):  # type: ignore[no-untyped-def]
    probe = await probe_ssh("127.0.0.1", port, 5.0)
    assert probe.error is None, probe.error
    result = ProbeResult(
        target=Target(host="127.0.0.1", port=port, protocol="ssh"), ips=["127.0.0.1"], ssh=[probe]
    )
    return probe, check_ssh(result, CheckContext(DeadlineSet.load(), dt.datetime.now(dt.UTC)))


async def test_openssh10_default_is_pq() -> None:
    probe, findings = await _check(12222)
    assert (probe.software or "").startswith("OpenSSH_10")
    assert "mlkem768x25519-sha256" in probe.kex_algorithms
    assert findings[0].passed


async def test_classical_only_server() -> None:
    probe, findings = await _check(12223)
    assert probe.kex_algorithms[:2] == ["curve25519-sha256", "diffie-hellman-group14-sha1"]
    sev = {f.title: f.severity for f in findings}
    assert (
        sev["No post-quantum SSH key exchange: sessions exposed to harvest-now, decrypt-later"]
        == Severity.HIGH
    )
    assert any("SHA-1 Diffie-Hellman" in t for t in sev)
