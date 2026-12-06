"""Offline regressions for bugs first found by cross-checking live sites.

Each test names the site where the behaviour was seen. They run against
in-process fake servers, so they need no network and no OpenSSL.
"""

from __future__ import annotations

import asyncio
import datetime as dt
from typing import Any

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from shorsighted.checks.lifetime import check_lifetime
from shorsighted.checks.tls import check_tls
from shorsighted.engine.scoring import score_finding
from shorsighted.models import (
    KexStatus,
    ProbeResult,
    Severity,
    Target,
    TlsVersionSupport,
)
from shorsighted.probe.certinfo import chain_info
from shorsighted.probe.clienthello import TLS10, TLS12
from shorsighted.probe.groups import GREASE_VALUES
from shorsighted.probe.kexprobe import ProbeOptions, probe_kex, probe_version, probe_weak_suites
from shorsighted.probe.starttls import StartTlsError, negotiate
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import TrustStore
from tests.fixtures.builders import CTX, kex_result
from tests.fixtures.certs import NOW, chain, make_cert
from tests.fixtures.handshakes import X25519MLKEM768, fake_server
from tests.fixtures.starttls_server import starttls_server

OPTS = ProbeOptions(timeout=2.0)
FAST = ProbeOptions(timeout=0.5)  # for fakes that hang until the client gives up

DHE_RSA_AES128_GCM = 0x009E
RC4_SHA = 0x0005
ECDHE_RC4 = 0xC011
ECDHE_3DES = 0xC012
ECDHE_NULL = 0xC010


@pytest.mark.parametrize(
    "behaviour",
    [
        "close",  # smtp.office365.com:587 - silent close on a hello with no classical group
        "unexpected_message",  # imap.mail.yahoo.com:993 - alert 10 instead of 40
        "hang",  # cdn-lfs.hf.co (CloudFront) - reads the hello, never answers
    ],
)
async def test_nonstandard_pq_refusal_is_classical_after_size_control(behaviour: str) -> None:
    async with fake_server(no_pq_response=behaviour) as srv:
        k = await probe_kex(
            "127.0.0.1", srv.port, "example.com", FAST if behaviour == "hang" else OPTS
        )
    assert k.status == KexStatus.CLASSICAL_ONLY, k
    assert "same size" in (k.error or "")
    assert [a["attempt"] for a in k.attempts] == ["hrr_friendly", "pq_first_flight", "size_control"]
    assert srv.connections == 3


async def test_size_control_matches_pq_hello_length() -> None:
    async with fake_server(no_pq_response="close") as srv:
        await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
    pq, control = srv.cfg.hellos[1], srv.cfg.hellos[2]
    assert any(g == X25519MLKEM768 for g, _ in pq.key_shares)
    real = {g for g, _ in control.key_shares if g not in GREASE_VALUES}
    assert real == {0x001D}  # classical only, the group the server picked
    pq_len = sum(len(d) + 4 for _, d in pq.extensions)
    ctl_len = sum(len(d) + 4 for _, d in control.extensions)
    assert abs(pq_len - ctl_len) <= 8


async def test_path_that_drops_all_large_hellos_stays_inconclusive() -> None:
    """The size control must not turn a middlebox that drops large hellos into a 'classical' verdict."""
    async with fake_server(drop_large_hello=1000) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
    assert k.status == KexStatus.ERROR and k.error_kind == "closed"
    assert [(a["attempt"], a.get("error_kind")) for a in k.attempts] == [
        ("hrr_friendly", None),
        ("pq_first_flight", "closed"),
        ("size_control", "closed"),
    ]


async def test_path_that_hangs_on_all_large_hellos_stays_inconclusive() -> None:
    """Running the size control after a timeout must not hide a size-based drop."""
    async with fake_server(drop_large_hello=1000, hang_on_drop=True) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", FAST)
    assert k.status == KexStatus.ERROR and k.error_kind == "timeout"
    assert "padded to the same size also failed" in (k.error or "")
    assert [(a["attempt"], a.get("error_kind")) for a in k.attempts] == [
        ("hrr_friendly", None),
        ("pq_first_flight", "timeout"),
        ("size_control", "timeout"),
    ]


async def test_pq_server_never_needs_size_control() -> None:
    async with fake_server(pq_groups=(X25519MLKEM768,)) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
    assert k.status == KexStatus.PQ_HYBRID and srv.connections == 1


async def test_dhe_only_server_is_not_inconclusive() -> None:
    """dh2048.badssl.com: finite-field DHE only; we used to offer no DHE suite."""
    async with fake_server(tls13=False, legacy_suites=(DHE_RSA_AES128_GCM,)) as srv:
        k = await probe_kex("127.0.0.1", srv.port, "example.com", OPTS)
        ok = await probe_version("127.0.0.1", srv.port, "example.com", TLS12, OPTS)
    assert k.status == KexStatus.NO_TLS13, k
    assert ok is True


@pytest.mark.parametrize(
    ("suite", "name", "severity"),
    [
        (ECDHE_RC4, "ECDHE-RSA-RC4-SHA", Severity.HIGH),  # rc4.badssl.com
        (RC4_SHA, "RC4-SHA", Severity.HIGH),
        (ECDHE_3DES, "ECDHE-RSA-DES-CBC3-SHA", Severity.MEDIUM),  # 3des.badssl.com
        (ECDHE_NULL, "ECDHE-RSA-NULL-SHA", Severity.HIGH),  # null.badssl.com
    ],
)
async def test_weak_cipher_only_servers_answer_and_are_flagged(
    suite: int, name: str, severity: Severity
) -> None:
    async with fake_server(
        tls13=False, legacy_versions=(0x0301, 0x0303), legacy_suites=(suite,)
    ) as srv:
        ciphers: dict[str, str] = {}
        for v in (TLS10, TLS12):
            assert await probe_version("127.0.0.1", srv.port, "x", v, OPTS, ciphers) is True
    assert ciphers == {"TLSv1.0": name, "TLSv1.2": name}
    p = _tls_only(TlsVersionSupport(tls13=False, tls12=True, tls10=True, ciphers=ciphers))
    (f,) = [f for f in check_tls(p, CTX) if f.title.startswith("Weak cipher")]
    assert name in f.title and f.severity == severity


def test_modern_ciphers_are_not_flagged() -> None:
    v = TlsVersionSupport(tls13=True, tls12=True, ciphers={"TLSv1.2": "0xC02F"})
    assert not [f for f in check_tls(_tls_only(v), CTX) if "Weak cipher" in f.title]


async def test_weak_suite_behind_aes_is_found_by_weak_only_probe() -> None:
    """Server prefers AES-GCM but still allows RC4: the normal version probe never
    sees it; offering only weak suites does (verified against OpenSSL 1.1.1)."""
    async with fake_server(tls13=False, legacy_suites=(0xC02F, ECDHE_RC4)) as srv:
        ciphers: dict[str, str] = {}
        assert await probe_version("127.0.0.1", srv.port, "x", TLS12, OPTS, ciphers) is True
        assert "RC4" not in ciphers["TLSv1.2"]
        assert await probe_weak_suites("127.0.0.1", srv.port, "x", TLS12, OPTS) == (
            "ECDHE-RSA-RC4-SHA"
        )
    async with fake_server(tls13=False, legacy_suites=(0xC02F,)) as srv:
        assert await probe_weak_suites("127.0.0.1", srv.port, "x", TLS12, OPTS) is None


def test_weak_suite_only_accepted_is_one_step_lower() -> None:
    v = TlsVersionSupport(
        tls13=True,
        tls12=True,
        ciphers={"TLSv1.2": "0xC02F"},
        weak_accepted={"TLSv1.2": "ECDHE-RSA-RC4-SHA"},
    )
    (f,) = [f for f in check_tls(_tls_only(v), CTX) if f.rule == "tls.weak-cipher"]
    assert f.severity == Severity.MEDIUM  # negotiated RC4 is HIGH
    assert f.title.startswith("Weak cipher accepted")
    v3 = v.model_copy(update={"weak_accepted": {"TLSv1.2": "DES-CBC3-SHA"}})
    (f,) = [f for f in check_tls(_tls_only(v3), CTX) if f.rule == "tls.weak-cipher"]
    assert f.severity == Severity.LOW


def test_legacy_only_server_is_high_and_not_double_counted() -> None:
    """ldap.forumsys.com: TLS 1.0/1.1 only, no TLS 1.2."""
    v = TlsVersionSupport(tls13=False, tls12=False, tls11=True, tls10=True)
    titles = {f.title: f.severity for f in check_tls(_tls_only(v), CTX) if not f.passed}
    assert (
        titles["Only deprecated protocols supported (TLS 1.0, TLS 1.1; no TLS 1.2 or 1.3)"]
        == Severity.HIGH
    )
    assert not [t for t in titles if t.startswith("Deprecated protocol(s) still enabled")]


def _tls_only(v: TlsVersionSupport) -> ProbeResult:
    return kex_result(
        Target(host="old.example"),
        KexStatus.NO_TLS13,
        group_name=None,
        tls_version=None,
        tls_versions=v,
    )


async def test_ftp_multiline_banner_with_free_text_lines() -> None:
    """test.rebex.net: a 220- banner whose middle line has no reply code."""
    greeting = (
        "220-Welcome to test.rebex.net!\r\n"
        "    See https://test.rebex.net/ for more information.\r\n"
        "220 If you don't have an account, log in as 'anonymous'."
    )
    async with starttls_server("ftp", greeting=greeting) as srv:
        r, w = await asyncio.open_connection("127.0.0.1", srv.port)
        try:
            s = await negotiate("ftp", r, w, None, 2.0)
        finally:
            w.close()
    assert s.greeting.startswith("Welcome to test.rebex.net")
    assert s.capabilities == ["AUTH TLS"]


async def test_ftp_garbage_is_still_a_protocol_error() -> None:
    async with starttls_server("ftp", greeting="hello there") as srv:
        r, w = await asyncio.open_connection("127.0.0.1", srv.port)
        with pytest.raises(StartTlsError) as e:
            await negotiate("ftp", r, w, None, 2.0)
        w.close()
    assert e.value.kind == "protocol"


def test_cross_signed_path_to_trusted_root_is_anchored() -> None:
    """expired.badssl.com sends COMODO cross-signed by the removed AddTrust root, which must still anchor at the self-signed COMODO root."""
    old_root = make_cert(
        "AddTrust External CA Root",
        "p384b",
        ca=True,
        days=7000,
        not_before=NOW - dt.timedelta(days=6000),
    )
    trusted = make_cert(
        "COMODO RSA Certification Authority",
        "p384",
        ca=True,
        days=7000,
        not_before=NOW - dt.timedelta(days=3000),
    )
    cross = make_cert(
        "COMODO RSA Certification Authority",
        "p384",
        old_root,
        ca=True,
        days=3000,
        not_before=NOW - dt.timedelta(days=2000),
    )
    inter = make_cert(
        "COMODO RSA DV CA",
        "p256",
        trusted,
        ca=True,
        days=3000,
        not_before=NOW - dt.timedelta(days=2000),
    )
    leaf = make_cert(
        "expired.example", "rsa2048", inter, days=365, not_before=NOW - dt.timedelta(days=500)
    )
    store = TrustStore("test", [trusted.cert])
    sent = [leaf.cert, inter.cert, cross.cert]
    ok, err, root = store.verify(sent, "expired.example", NOW)
    assert ok is False and root is not None
    assert root.subject == trusted.cert.subject
    assert "not in the test trust store" not in (store.explain(sent, err, root) or "")


async def test_xmpp_stream_error_reason_is_reported() -> None:
    """jabber.de rate-limits with a policy-violation stream error whose reason must reach the report."""
    reason = "You exceeded the number of connections/logins allowed in 60 seconds, good bye."

    async def jabber(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.read(4096)
        w.write(
            b"<stream:stream from='jabber.de'><stream:error><policy-violation "
            b"xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>"
            b"<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>" + reason.encode() + b"</text>"
            b"</stream:error></stream:stream>"
        )
        await w.drain()
        w.close()

    server = await asyncio.start_server(jabber, "127.0.0.1", 0)
    try:
        r, w = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        with pytest.raises(StartTlsError) as e:
            await negotiate("xmpp", r, w, "jabber.de", 2.0)
        w.close()
    finally:
        server.close()
    assert e.value.kind == "rejected"
    assert f"policy-violation ({reason})" in str(e.value)


def _life(days: int, remaining: int, **kw: Any) -> list[str]:
    nb = NOW - dt.timedelta(days=days - remaining)
    p = ProbeResult(
        target=Target(host="example.com"),
        chain=chain_info(chain("rsa4096", "rsa2048", "rsa2048", days=days, not_before=nb)),
        chain_anchored=True,
        **kw,
    )
    return [f.title for f in check_lifetime(p, CTX) if "expires in" in f.title]


@pytest.mark.parametrize(
    ("days", "remaining", "warn"),
    [
        (90, 28, False),  # wikipedia.org, whitehouse.gov: normal certbot timing
        (90, 14, True),  # renewal is overdue
        (30, 10, False),  # fastly.com-style 30-day certificate mid-life
        (30, 4, True),
        (398, 25, True),  # long-lived certificate: full 30-day window applies
        (398, 40, False),
        (47, 6, True),  # post-2029 47-day certificates: 7-day floor
    ],
)
def test_expiry_warning_scales_with_lifetime(days: int, remaining: int, warn: bool) -> None:
    assert bool(_life(days, remaining)) is warn


def test_renewal_schedule_warning_never_escalates() -> None:
    """reddit.com and linkedin.com serve 180-day certificates, and the 100-day limit at next issuance must not grade them D."""
    p = ProbeResult(
        target=Target(host="example.com"),
        chain=chain_info(chain("rsa4096", "rsa2048", "rsa2048", days=199)),
        chain_anchored=True,
    )
    (f,) = [f for f in check_lifetime(p, CTX) if "must be at most" in f.title]
    for days_before in (100, 20, 1):
        on = dt.date(2027, 3, 15) - dt.timedelta(days=days_before)
        assert score_finding(f, CTX.deadlines, on).severity == Severity.LOW


async def test_raw_chain_fallback_for_servers_ssl_refuses() -> None:
    """tls-v1-0.badssl.com, rc4.badssl.com and ldap.forumsys.com need the chain read from the plaintext TLS <= 1.2 Certificate message because Python's ssl refuses them."""
    certs = chain("p384", "p256", "rsa2048")
    ders = tuple(c.public_bytes(Encoding.DER) for c in certs[:2])
    async with fake_server(
        tls13=False,
        legacy_versions=(0x0301,),  # TLS 1.0 only: ssl.PROTOCOL_TLS_CLIENT won't go there
        legacy_suites=(ECDHE_RC4,),
        certificates=ders,
    ) as srv:
        result = await probe_target(
            Target(host="127.0.0.1", port=srv.port),
            TargetProbeConfig(timeout=2.0),
            TrustStore("t", []),
            NOW,
        )
    assert result.chain_source == "raw_tls12", result.chain_error
    assert [c.subject for c in result.chain[:2]] == [c.subject.rfc4514_string() for c in certs[:2]]
    assert result.tls_versions.tls10 is True and result.tls_versions.tls12 is False
    titles = [f.title for f in check_tls(result, CTX)]
    assert any(t.startswith("Only deprecated protocols supported (TLS 1.0") for t in titles)


async def test_probe_target_records_negotiated_cipher() -> None:
    async with fake_server(
        tls13=False, legacy_versions=(0x0301, 0x0302, 0x0303), legacy_suites=(ECDHE_RC4,)
    ) as srv:
        cfg = TargetProbeConfig(timeout=2.0)
        result = await probe_target(
            Target(host="127.0.0.1", port=srv.port), cfg, TrustStore("t", []), NOW
        )
    assert result.tls_versions.ciphers.get("TLSv1.2") == "ECDHE-RSA-RC4-SHA"
