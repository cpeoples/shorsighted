"""STARTTLS against real Postfix 3.11 and Dovecot 2.4 on OpenSSL 3.5 (pytest -m docker).

    docker compose -f docker/docker-compose.yml up -d --build

These caught two things the in-process fakes could not:
  * Postfix 3.10 stayed classical on OpenSSL 3.5 (tls_eecdh_auto_curves); 3.11 does not
  * Dovecot 2.4 aborts handshakes that offer only HTTP ALPN protocols
"""

from __future__ import annotations

import datetime as dt
import socket

import pytest

from shorsighted.checks.base import CheckContext, run_probe_checks
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.models import KexStatus, ProbeResult, ProbeStatus, Target
from shorsighted.probe.kexprobe import ProbeOptions, probe_kex
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import load_trust_store

pytestmark = pytest.mark.docker

NAME = "mail.example.test"


def _up(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


async def _target(port: int, protocol: str) -> ProbeResult:
    if not _up(port):
        pytest.skip("docker mail servers not running")
    return await probe_target(
        Target(host="127.0.0.1", port=port, protocol=protocol, sni=NAME),
        TargetProbeConfig(timeout=8),
        load_trust_store(),
        dt.datetime.now(dt.UTC),
    )


def _findings(r: ProbeResult):  # type: ignore[no-untyped-def]
    return run_probe_checks(r, CheckContext(DeadlineSet.load(), dt.datetime.now(dt.UTC), 30))


@pytest.mark.parametrize(
    ("port", "protocol", "expected", "legacy_tls"),
    [
        # Postfix keeps smtpd_tls_protocols = >=TLSv1 for opportunistic TLS.
        (12525, "smtp", KexStatus.PQ_HYBRID, True),  # Postfix 3.11 default
        (12528, "smtp", KexStatus.CLASSICAL_ONLY, True),  # Postfix 3.10 groups
        (12526, "smtp", KexStatus.PQ_HYBRID, True),  # Postfix + X25519MLKEM768
        # Dovecot defaults to ssl_min_protocol = TLSv1.2.
        (11143, "imap", KexStatus.PQ_HYBRID, False),  # Dovecot default
        (11110, "pop3", KexStatus.PQ_HYBRID, False),
        (11993, "tls", KexStatus.PQ_HYBRID, False),  # IMAPS
        (11144, "imap", KexStatus.CLASSICAL_ONLY, False),  # Dovecot ssl_curve_list pinned
    ],
)
async def test_real_daemon_verdicts(
    port: int, protocol: str, expected: KexStatus, legacy_tls: bool
) -> None:
    r = await _target(port, protocol)
    assert r.status == ProbeStatus.OK, r.error
    assert {k.status for k in r.kex} == {expected}, [k.attempts for k in r.kex]
    assert r.chain and r.chain[0].curve == "secp384r1"
    assert r.tls_versions.tls13 is True
    assert r.tls_versions.tls10 is legacy_tls and r.tls_versions.tls11 is legacy_tls
    if protocol != "tls":
        assert r.starttls is not None and r.starttls.offered is True


async def test_postfix_legacy_tls_fix_is_postfix_specific() -> None:
    r = await _target(12525, "smtp")
    [legacy] = [f for f in _findings(r) if "Deprecated protocol" in f.title]
    assert "smtpd_tls_protocols" in legacy.remediation


async def test_classical_postfix_gets_the_verified_fix() -> None:
    r = await _target(12528, "smtp")
    assert r.starttls is not None and r.starttls.software == "postfix"
    [kex] = [f for f in _findings(r) if f.id == "SSD-KEX"]
    assert kex.severity.value != "info"
    assert "tls_eecdh_auto_curves = X25519MLKEM768" in kex.remediation


async def test_dovecot_is_detected_and_pinned_curves_explained() -> None:
    r = await _target(11144, "imap")
    assert r.starttls is not None and r.starttls.software == "dovecot"
    [kex] = [f for f in _findings(r) if f.id == "SSD-KEX"]
    assert "ssl_curve_list" in kex.remediation


@pytest.mark.parametrize(("port", "protocol"), [(12527, "smtp"), (11145, "imap")])
async def test_plaintext_only_daemons(port: int, protocol: str) -> None:
    r = await _target(port, protocol)
    assert r.status == ProbeStatus.OK, r.error
    assert r.starttls is not None and r.starttls.offered is False
    assert r.kex == [] and r.chain == []
    [plain] = [f for f in _findings(r) if "plaintext" in f.title]
    assert plain.severity.value == "high"


async def test_dovecot_rejects_http_alpn_and_we_recover() -> None:
    """Forcing HTTP ALPN onto IMAPS: Dovecot aborts, the probe retries without ALPN."""
    if not _up(11993):
        pytest.skip("docker mail servers not running")
    opts = ProbeOptions(timeout=8)  # default ALPN: h2, http/1.1
    k = await probe_kex("127.0.0.1", 11993, NAME, opts)
    assert k.status == KexStatus.PQ_HYBRID, k.attempts
    assert opts.alpn == ()  # remembered for the target's remaining probes
