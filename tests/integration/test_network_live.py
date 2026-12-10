"""Live probes against public hosts known to negotiate X25519MLKEM768.

Opt-in (pytest -m network); runs when CI is started by hand, never by default.
"""

from __future__ import annotations

import datetime as dt

import pytest

from shorsighted.models import KexStatus, ProbeStatus, Target
from shorsighted.probe.resolve import ResolveOptions
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import load_trust_store

pytestmark = pytest.mark.network

# Small allowlist; each verified to negotiate X25519MLKEM768 on 2026-12-05.
PQ_HOSTS = ["cloudflare.com", "www.google.com", "pq.cloudflareresearch.com"]


@pytest.mark.parametrize("host", PQ_HOSTS)
async def test_live_pq_host(host: str) -> None:
    r = await probe_target(
        Target(host=host), TargetProbeConfig(timeout=8), load_trust_store(), dt.datetime.now(dt.UTC)
    )
    assert r.status == ProbeStatus.OK, r.error
    ok = [k for k in r.kex if k.status != KexStatus.ERROR]
    assert ok and all(k.status == KexStatus.PQ_HYBRID for k in ok)
    assert r.chain_verified is True


# Each verified to offer mlkem768x25519-sha256 on 2026-12-05.
SSH_PQ_HOSTS = ["github.com", "gitlab.com"]


@pytest.mark.parametrize("host", SSH_PQ_HOSTS)
async def test_live_ssh_pq_host(host: str) -> None:
    r = await probe_target(
        Target(host=host, port=22, protocol="ssh"),
        TargetProbeConfig(timeout=8),
        load_trust_store(),
        dt.datetime.now(dt.UTC),
    )
    assert r.status == ProbeStatus.OK, r.error
    assert any("mlkem768x25519-sha256" in s.kex_algorithms for s in r.ssh)


# STARTTLS and implicit-TLS mail endpoints, verified 2026-12-05. Port 25 is
# deliberately absent: it is blocked on most CI and home networks.
MAIL_PQ = [
    ("smtp.gmail.com", 587, "smtp"),
    ("imap.gmail.com", 993, "tls"),
    ("pop.gmail.com", 995, "tls"),
]
MAIL_STARTTLS = [
    ("outlook.office365.com", 143, "imap"),
    ("outlook.office365.com", 110, "pop3"),
]


@pytest.mark.parametrize(("host", "port", "protocol"), MAIL_PQ)
async def test_live_mail_pq(host: str, port: int, protocol: str) -> None:
    r = await probe_target(
        Target(host=host, port=port, protocol=protocol),
        TargetProbeConfig(timeout=10, resolve=ResolveOptions(ipv6=False)),
        load_trust_store(),
        dt.datetime.now(dt.UTC),
    )
    assert r.status == ProbeStatus.OK, r.error
    assert any(k.status == KexStatus.PQ_HYBRID for k in r.kex)
    assert r.chain_verified is True
    if protocol != "tls":
        assert r.starttls is not None and r.starttls.offered is True


@pytest.mark.parametrize(("host", "port", "protocol"), MAIL_STARTTLS)
async def test_live_mail_starttls(host: str, port: int, protocol: str) -> None:
    # Only asserts the upgrade works; the PQ verdict here is Microsoft's to change.
    r = await probe_target(
        Target(host=host, port=port, protocol=protocol),
        TargetProbeConfig(timeout=10, resolve=ResolveOptions(ipv6=False)),
        load_trust_store(),
        dt.datetime.now(dt.UTC),
    )
    assert r.status == ProbeStatus.OK, r.error
    assert r.starttls is not None and r.starttls.offered is True
    assert r.starttls.software == "microsoft-exchange"
    assert any(k.status != KexStatus.ERROR for k in r.kex)
    assert r.chain
