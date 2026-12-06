"""STARTTLS: protocol dialogues, raw PQ probe over the upgrade, checks, mail discovery."""

from __future__ import annotations

import asyncio
from typing import Any

import dns.resolver
import pytest

from shorsighted.checks.base import run_probe_checks
from shorsighted.models import (
    KexStatus,
    ProbeResult,
    ProbeStatus,
    RawInput,
    StartTlsInfo,
    Target,
)
from shorsighted.probe import starttls as S
from shorsighted.probe.chain import fetch_chain
from shorsighted.probe.kexprobe import ProbeOptions, probe_kex
from shorsighted.probe.resolve import ResolveOptions
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import load_trust_store
from shorsighted.protocols import canonical
from shorsighted.targets.mail import expand_mail
from shorsighted.targets.normalize import NormalizeError, normalize
from tests.fixtures.builders import CTX, kex_result
from tests.fixtures.certs import NOW
from tests.fixtures.starttls_server import DOMAIN, PQ_CAPABLE, starttls_server

PROTOCOLS = ["smtp", "imap", "pop3", "ftp", "ldap", "postgres", "xmpp"]


def opts(protocol: str, timeout: float = 3.0) -> ProbeOptions:
    return ProbeOptions(timeout=timeout, starttls=protocol, starttls_domain=DOMAIN)


@pytest.mark.parametrize(
    ("value", "protocol", "port"),
    [
        ("smtp://mx.example.com", "smtp", 25),
        ("submission://smtp.example.com", "smtp", 587),
        ("smtp.example.com:587", "smtp", 587),
        ("mx.example.com:25", "smtp", 25),
        ("imap://mail.example.com", "imap", 143),
        ("mail.example.com:143", "imap", 143),
        ("imaps://mail.example.com", "tls", 993),
        ("mail.example.com:993", "tls", 993),
        ("smtps://smtp.example.com", "tls", 465),
        ("pop3://mail.example.com", "pop3", 110),
        ("ftp://ftp.example.com", "ftp", 21),
        ("ldap://ldap.example.com", "ldap", 389),
        ("ldaps://ldap.example.com", "tls", 636),
        ("postgres://db.example.com", "postgres", 5432),
        ("postgresql://db.example.com:6543", "postgres", 6543),
        ("xmpp://chat.example.com", "xmpp", 5222),
        ("smtp://mx.example.com:2525", "smtp", 2525),
        ("example.com", "tls", 443),
        ("mail://example.com", "mail", 25),
    ],
)
def test_scheme_and_port_inference(value: str, protocol: str, port: int) -> None:
    [t] = normalize(RawInput(value=value))
    assert (t.protocol, t.port) == (protocol, port)


def test_explicit_protocol_wins_and_is_canonicalised() -> None:
    [t] = normalize(RawInput(value="mx.example.com:2526", protocol="STARTTLS"))
    assert (t.protocol, t.port) == ("smtp", 2526)
    [t] = normalize(RawInput(value="db.example.com", protocol="postgresql"))
    assert (t.protocol, t.port) == ("postgres", 5432)
    with pytest.raises(NormalizeError, match="unknown protocol"):
        normalize(RawInput(value="x.example.com", protocol="gopher"))
    with pytest.raises(ValueError):
        canonical("nope")


def test_mail_scheme_needs_a_domain() -> None:
    with pytest.raises(NormalizeError, match="mail domain"):
        normalize(RawInput(value="mail://192.0.2.1"))


def test_display_and_dedupe_key() -> None:
    [smtp] = normalize(RawInput(value="smtp://mx.example.com"))
    [imaps] = normalize(RawInput(value="mx.example.com:993"))
    [https] = normalize(RawInput(value="mx.example.com:25", protocol="tls"))
    assert smtp.display == "smtp://mx.example.com:25"
    assert imaps.display == "imaps://mx.example.com:993"
    assert https.display == "mx.example.com:25"
    assert smtp.key != https.key  # same host:port, different protocol


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_raw_pq_probe_after_upgrade(protocol: str) -> None:
    async with starttls_server(protocol) as srv:
        k = await probe_kex("127.0.0.1", srv.port, DOMAIN, opts(protocol))
    assert srv.upgrades >= 1
    if PQ_CAPABLE:
        assert k.status == KexStatus.PQ_HYBRID, k
        assert k.group_name == "X25519MLKEM768"
    else:  # pragma: no cover - older OpenSSL in the test runner
        assert k.status == KexStatus.CLASSICAL_ONLY, k


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_chain_fetch_after_upgrade(protocol: str) -> None:
    async with starttls_server(protocol) as srv:
        fetched = await fetch_chain("127.0.0.1", srv.port, DOMAIN, 3.0, protocol, DOMAIN)
    assert fetched.error is None, fetched.error
    assert len(fetched.certificates) == 2
    assert fetched.session is not None and fetched.session.protocol == protocol


async def test_imap_without_capabilities_in_greeting_asks_for_them() -> None:
    async with starttls_server("imap", caps_in_greeting=False) as srv:
        k = await probe_kex("127.0.0.1", srv.port, DOMAIN, opts("imap"))
    assert k.status != KexStatus.ERROR
    assert any(b"CAPABILITY" in line for line in srv.cfg.received)


async def test_never_authenticates_or_sends_mail() -> None:
    async with starttls_server("smtp") as srv:
        await probe_kex("127.0.0.1", srv.port, DOMAIN, opts("smtp"))
    sent = b" ".join(srv.cfg.received).upper()
    for verb in (b"AUTH", b"MAIL FROM", b"RCPT", b"DATA", b"LOGIN"):
        assert verb not in sent


@pytest.mark.parametrize("protocol", PROTOCOLS)
async def test_not_offered_is_a_definite_answer(protocol: str) -> None:
    async with starttls_server(protocol, offer=False) as srv:
        k = await probe_kex("127.0.0.1", srv.port, DOMAIN, opts(protocol))
    assert k.status == KexStatus.ERROR
    assert k.error_kind == "starttls_not_offered", k.error
    assert len(k.attempts) == 1  # no second ClientHello once we know


async def test_upgrade_refused_is_rejected_not_plaintext() -> None:
    async with starttls_server("smtp", accept=False) as srv:
        k = await probe_kex("127.0.0.1", srv.port, DOMAIN, opts("smtp"))
    assert k.error_kind == "starttls_rejected", k.error


async def test_wrong_protocol_is_reported() -> None:
    async with starttls_server("pop3") as srv:
        k = await probe_kex("127.0.0.1", srv.port, DOMAIN, opts("smtp"))
    assert k.error_kind == "starttls_protocol", k.error


async def test_smtp_greeting_refusal() -> None:
    async with starttls_server("smtp", greeting="554 5.7.1 no thanks") as srv:
        k = await probe_kex("127.0.0.1", srv.port, DOMAIN, opts("smtp"))
    assert k.error_kind == "starttls_rejected", k.error


async def test_starttls_dialogue_times_out_on_silent_server() -> None:
    async def silent(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.read()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        k = await probe_kex("127.0.0.1", port, DOMAIN, opts("smtp", timeout=0.3))
    finally:
        server.close()
    assert k.error_kind == "timeout", k.error


async def test_tls_on_a_starttls_port_is_explained() -> None:
    async def tls_first(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"\x15\x03\x03\x00\x02\x02\x28\r\n")
        await w.drain()
        await asyncio.sleep(1)

    server = await asyncio.start_server(tls_first, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        k = await probe_kex("127.0.0.1", port, DOMAIN, opts("imap"))
    finally:
        server.close()
    assert "imaps://" in (k.error or "")


async def _probe(protocol: str, **kw: Any) -> ProbeResult:
    async with starttls_server(protocol, **kw) as srv:
        return await probe_target(
            Target(host="127.0.0.1", port=srv.port, protocol=protocol, sni=DOMAIN),
            TargetProbeConfig(timeout=3.0, check_legacy_versions=False),
            load_trust_store(),
            NOW,
        )


async def test_probe_target_smtp_records_session() -> None:
    r = await _probe("smtp")
    assert r.status == ProbeStatus.OK, r.error
    assert r.starttls is not None and r.starttls.offered is True
    assert r.starttls.software == "postfix"
    assert "STARTTLS" in r.starttls.capabilities
    assert r.chain and r.sni_required is None
    titles = [f.title for f in run_probe_checks(r, CTX)]
    assert any("STARTTLS offered" in t for t in titles)
    if PQ_CAPABLE:
        assert any("Post-quantum hybrid" in t for t in titles)


async def test_plaintext_only_service_is_high() -> None:
    r = await _probe("imap", offer=False)
    assert r.status == ProbeStatus.OK
    assert r.starttls is not None and r.starttls.offered is False
    assert r.starttls.software == "dovecot"
    findings = run_probe_checks(r, CTX)
    plain = [f for f in findings if "plaintext" in f.title]
    assert len(plain) == 1 and plain[0].severity.value == "high"
    assert "Dovecot" in plain[0].remediation
    assert not [f for f in findings if f.id in ("SSD-KEX", "SSD-CHAIN")]


def test_kex_remediation_uses_detected_software() -> None:
    r = kex_result(
        Target(host="mx.example.com", port=25, protocol="smtp"),
        tls_version=None,
        starttls=StartTlsInfo(protocol="smtp", offered=True, software="microsoft-exchange"),
    )
    [kex] = [f for f in run_probe_checks(r, CTX) if f.id == "SSD-KEX"]
    assert "Microsoft Exchange" in kex.remediation
    r.starttls = StartTlsInfo(protocol="smtp", offered=True)
    [kex] = [f for f in run_probe_checks(r, CTX) if f.id == "SSD-KEX"]
    assert "Postfix" in kex.remediation


def test_port_25_timeout_hint() -> None:
    from shorsighted.probe import target as T

    t = Target(host="mx.example.com", port=25, protocol="smtp")
    assert "port 25" in T._blocked_port_hint(t, ProbeStatus.TIMEOUT)
    assert T._blocked_port_hint(t, ProbeStatus.TLS_ERROR) == ""


@pytest.mark.parametrize(
    ("greeting", "product"),
    [
        ("mx.google.com ESMTP a1-v6si gsmtp", "google"),
        ("Microsoft ESMTP MAIL Service ready", "microsoft-exchange"),
        ("* OK The Microsoft Exchange IMAP4 service is ready.", "microsoft-exchange"),
        ("mail.example.com ESMTP Exim 4.97", "exim"),
        ("(vsFTPd 3.0.5)", "vsftpd"),
        ("ProFTPD Server ready", "proftpd"),
        ("hello", None),
        (None, None),
    ],
)
def test_detect_software(greeting: str | None, product: str | None) -> None:
    assert S.detect_software(greeting) == product


class FakeResolver:
    def __init__(self, records: dict[tuple[str, str], list[Any] | type[Exception]]) -> None:
        self.records = records

    async def resolve(self, name: str, rdtype: str) -> list[Any]:
        value = self.records.get((name, rdtype), dns.resolver.NXDOMAIN)
        if isinstance(value, type):
            raise value()
        return value


class MX:
    def __init__(self, pref: int, host: str) -> None:
        self.preference, self.exchange = pref, host


class SRV:
    def __init__(self, port: int, host: str, priority: int = 0, weight: int = 0) -> None:
        self.port, self.target, self.priority, self.weight = port, host, priority, weight


def _mail_target(domain: str, scheme: str = "mail") -> Target:
    [t] = normalize(RawInput(value=f"{scheme}://{domain}"))
    return t


async def test_expand_gmail_like_domain() -> None:
    r = FakeResolver(
        {
            ("gmail.com", "MX"): [MX(10, "alt1.mx.test."), MX(5, "mx.test.")],
            ("_submission._tcp.gmail.com", "SRV"): [SRV(587, "smtp.test.")],
            ("_imaps._tcp.gmail.com", "SRV"): [SRV(993, "imap.test.")],
            ("_imap._tcp.gmail.com", "SRV"): [SRV(0, ".")],
            ("_pop3s._tcp.gmail.com", "SRV"): [SRV(995, "pop.test.")],
        }
    )
    exp = await expand_mail([_mail_target("gmail.com")], ResolveOptions(), r)  # type: ignore[arg-type]
    got = [(t.host, t.port, t.protocol) for t in exp.targets]
    assert got[:2] == [("mx.test", 25, "smtp"), ("alt1.mx.test", 25, "smtp")]  # MX preference
    assert ("smtp.test", 587, "smtp") in got
    assert ("imap.test", 993, "tls") in got
    assert ("pop.test", 995, "tls") in got
    assert all(t.protocol != "imap" for t in exp.targets)  # "." = not provided
    assert any("not provided" in n for n in exp.notes)
    assert all("mail:gmail.com" in t.tags for t in exp.targets)
    assert all(t.provenance[-1].source == "dns:mail" for t in exp.targets)


async def test_mx_only_skips_srv() -> None:
    r = FakeResolver(
        {
            ("example.com", "MX"): [MX(10, "mx.example.com.")],
            ("_imaps._tcp.example.com", "SRV"): [SRV(993, "imap.example.com.")],
        }
    )
    exp = await expand_mail([_mail_target("example.com", "mx")], ResolveOptions(), r)  # type: ignore[arg-type]
    assert [(t.host, t.protocol) for t in exp.targets] == [("mx.example.com", "smtp")]


async def test_null_mx_and_implicit_mx() -> None:
    r = FakeResolver(
        {
            ("nomail.example", "MX"): [MX(0, ".")],
            ("implicit.example", "MX"): dns.resolver.NoAnswer,
        }
    )
    targets = [_mail_target("nomail.example", "mx"), _mail_target("implicit.example", "mx")]
    exp = await expand_mail(targets, ResolveOptions(), r)  # type: ignore[arg-type]
    assert [(t.host, t.protocol) for t in exp.targets] == [("implicit.example", "smtp")]
    assert any("null MX" in w for w in exp.warnings)
    assert any("implicit MX" in n for n in exp.notes)


async def test_nxdomain_and_passthrough() -> None:
    [web] = normalize(RawInput(value="example.com"))
    exp = await expand_mail([web, _mail_target("nx.example")], ResolveOptions(), FakeResolver({}))  # type: ignore[arg-type]
    assert exp.targets == [web]
    assert any("NXDOMAIN" in w for w in exp.warnings)


async def test_mx_shared_by_two_domains_is_probed_once() -> None:
    r = FakeResolver(
        {
            ("a.example", "MX"): [MX(10, "mx.shared.test.")],
            ("b.example", "MX"): [MX(10, "mx.shared.test.")],
        }
    )
    targets = [_mail_target("a.example", "mx"), _mail_target("b.example", "mx")]
    exp = await expand_mail(targets, ResolveOptions(), r)  # type: ignore[arg-type]
    [t] = exp.targets
    assert {"mail:a.example", "mail:b.example"} <= set(t.tags)


async def test_starttls_connect_errors_use_shared_mapping() -> None:
    srv = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    srv.close()
    await srv.wait_closed()
    # Windows retries a refused connect for ~2s.
    fetched = await fetch_chain("127.0.0.1", port, DOMAIN, 10.0, "smtp", DOMAIN)
    assert fetched.error_kind == "refused"
    assert fetched.error == "connection refused"


def test_ldap_truncated_element_is_a_protocol_error() -> None:
    # A resultCode element claiming 5 bytes when only 1 follows.
    with pytest.raises(S.StartTlsError) as exc:
        S._ber_items(b"\x0a\x05\x00")
    assert exc.value.kind == "protocol"
