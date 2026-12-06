"""Report-accuracy regressions found by reviewing real scans (badssl.com, Gmail, the mail lab)."""

from __future__ import annotations

import asyncio
import dataclasses
import datetime as dt
import itertools

from shorsighted.checks.chain import check_chain
from shorsighted.checks.kex import check_kex
from shorsighted.checks.lifetime import check_lifetime
from shorsighted.checks.tls import check_tls
from shorsighted.engine.scoring import score_finding
from shorsighted.models import (
    DeadlineCategory,
    DeadlineKind,
    Finding,
    KexStatus,
    ProbeResult,
    Severity,
    StartTlsInfo,
    Target,
    TlsVersionSupport,
)
from shorsighted.pipeline import Scan, ScanOptions
from shorsighted.probe.certinfo import chain_info
from shorsighted.probe.scheduler import Gate
from shorsighted.probe.truststore import TrustStore
from shorsighted.protocols import service_name
from tests.fixtures.builders import CTX, DEADLINES, kex_result, stub_probe
from tests.fixtures.certs import NOW, chain, make_cert


def _no_tls13() -> ProbeResult:
    return kex_result(
        Target(host="old.example"),
        KexStatus.NO_TLS13,
        group_name=None,
        tls_version="TLSv1.2",
        tls_versions=TlsVersionSupport(tls13=False, tls12=True),
    )


def test_missing_tls13_is_scored_once() -> None:
    p = _no_tls13()
    kex = [f for f in check_kex(p, CTX) if not f.passed]
    tls = [f for f in check_tls(p, CTX) if f.title == "TLS 1.3 not supported"]
    assert [f.severity for f in kex] == [Severity.HIGH]
    assert [f.severity for f in tls] == [Severity.INFO]
    assert "SSD-KEX" in tls[0].detail


def test_missing_tls13_without_kex_verdict_still_high() -> None:
    p = _no_tls13()
    p.kex = []
    (f,) = [f for f in check_tls(p, CTX) if f.title == "TLS 1.3 not supported"]
    assert f.severity == Severity.HIGH


def test_service_names_are_short() -> None:
    assert service_name("smtp") == "SMTP"
    assert service_name("postgres") == "PostgreSQL"
    assert service_name("xmpp") == "XMPP"
    assert service_name("tls", 993) == "IMAP"
    assert service_name("tls", 443) == "HTTPS"
    p = ProbeResult(
        target=Target(host="m.example", port=25, protocol="smtp"),
        starttls=StartTlsInfo(protocol="smtp", offered=False, error="x"),
    )
    titles = [f.title for f in check_tls(p, CTX)]
    assert titles[0].startswith("SMTP service does not offer STARTTLS")
    assert "RFC" not in titles[0]


def test_self_signed_reason_is_human() -> None:
    issued = make_cert("self.example", "p256", ca=False)
    store = TrustStore("bundled", [make_cert("Some Root", "p384", ca=True).cert])
    ok, err, root = store.verify([issued.cert], "self.example", NOW)
    assert not ok and root is None
    why = store.explain([issued.cert], err, root)
    assert why is not None and why.startswith("self-signed certificate (CN=self.example)")
    assert "authorityKeyIdentifier" not in why


def test_untrusted_root_reason_names_root() -> None:
    certs = chain("p384", "p384b", "p256")
    store = TrustStore("bundled", [])
    _, err, root = store.verify(certs, "example.com", NOW)
    why = store.explain(certs, err, root)
    assert why is not None and "chain ends at root CN=Root p384" in why


def test_anchored_chain_keeps_real_error() -> None:
    certs = chain("p384", "p384b", "p256")
    store = TrustStore("bundled", [certs[-1]])
    _, err, root = store.verify(certs, "wrong.example", NOW)
    assert root is not None
    assert store.explain(certs, err, root) == err


def test_hostname_mismatch_on_trusted_chain_reported_once() -> None:
    certs = chain("p384", "p384b", "p384")
    p = ProbeResult(
        target=Target(host="wrong.example"),
        chain=chain_info(certs),
        chain_verified=False,
        chain_anchored=True,
        hostname_match=False,
        verify_error="leaf certificate has no matching subjectAltName for wrong.example",
    )
    assert not [f for f in check_chain(p, CTX) if "does not verify" in f.title]
    assert [f for f in check_lifetime(p, CTX) if "does not cover" in f.title]
    # An untrusted chain still gets its own verify finding.
    p.chain_anchored = False
    assert [f for f in check_chain(p, CTX) if "does not verify" in f.title]


def test_lifetime_only_ignores_verifier_wording() -> None:
    """Expired and mismatched leaves defer to SSD-LIFE whatever the verifier's message says."""
    certs = chain("p384", "p384b", "p384")
    for host, ctx in (
        ("wrong.example", CTX),  # SAN does not cover the name; hostname_match left unset
        ("example.com", dataclasses.replace(CTX, now=NOW + dt.timedelta(days=4000))),
    ):
        p = ProbeResult(
            target=Target(host=host),
            chain=chain_info(certs),
            chain_verified=False,
            chain_anchored=True,
            verify_error="some future cryptography wording",
        )
        assert not [f for f in check_chain(p, ctx) if f.rule == "chain.untrusted"], host


ROADMAP = {
    "chrome-mtc-phase2",
    "chrome-cqrs-phase3",
    "cloudflare-mtc-issuance",
    "cloudflare-fully-pq",
    "letsencrypt-mtc-production",
    "google-pqc-2029",
    "microsoft-qsp-2029",
}


def test_roadmap_targets_are_milestones_not_deadlines() -> None:
    for i in ROADMAP:
        d = DEADLINES.get(i)
        assert d is not None and d.kind == DeadlineKind.MILESTONE, i
    sig = DEADLINES.nearest(DeadlineCategory.SIGNATURE_ALGO, NOW.date())
    assert sig is not None and sig.id not in ROADMAP


def test_max_severity_caps_escalation() -> None:
    f = Finding(
        id="SSD-CHAIN",
        severity=Severity.HIGH,
        max_severity=Severity.HIGH,
        target="t",
        title="t",
        remediation="r",
        deadline_id="chrome-p256-ca-distrust",
    )
    # 30 days out would normally escalate straight to critical.
    on = dt.date(2027, 2, 13)
    assert score_finding(f, DEADLINES, on).severity == Severity.HIGH
    uncapped = f.model_copy(update={"max_severity": None})
    assert score_finding(uncapped, DEADLINES, on).severity == Severity.CRITICAL


def test_report_keeps_input_order() -> None:
    targets = [Target(host=f"h{i}.example") for i in range(12)]
    inner = stub_probe()
    done = {t.host: asyncio.Event() for t in targets}
    after = {a.host: b.host for a, b in itertools.pairwise(targets)}
    finished: list[str] = []

    async def probe(t: Target, gate: Gate) -> ProbeResult:
        # Each target waits for the next one, forcing completion in reverse input order.
        if t.host in after:
            await asyncio.wait_for(done[after[t.host]].wait(), 5)
        r = await inner(t, gate)
        finished.append(t.display)
        done[t.host].set()
        return r

    scan = Scan(ScanOptions(concurrency=12), trust=TrustStore("test", []))
    report, _ = asyncio.run(scan.run(targets, probe=probe))
    want = [t.display for t in targets]
    assert finished == want[::-1]
    assert [s.target for s in report.targets] == want
    seen = list(dict.fromkeys(f.target for f in report.findings))
    assert seen == want


def _picked(code: int, status: KexStatus = KexStatus.CLASSICAL_ONLY) -> ProbeResult:
    p = kex_result(status=status, group_name=None)
    p.kex[0].selected_group = code
    return p


def test_p256_fallback_is_an_ungraded_note() -> None:
    from shorsighted.engine.scoring import grade

    (note,) = [f for f in check_kex(_picked(0x0017), CTX) if f.rule == "kex.p256-fallback"]
    assert note.severity == Severity.INFO and note.max_severity == Severity.INFO
    assert "unconfirmed" in note.detail
    scored = score_finding(note, DEADLINES, NOW.date())
    assert scored.severity == Severity.INFO
    # The grade comes from the classical-only verdict, not from P-256.
    with_note = [score_finding(f, DEADLINES, NOW.date()) for f in check_kex(_picked(0x0017), CTX)]
    without = [score_finding(f, DEADLINES, NOW.date()) for f in check_kex(_picked(0x001D), CTX)]
    assert grade(with_note) == grade(without)


def test_no_p256_note_for_other_groups_or_pq() -> None:
    for code, status in (
        (0x001D, KexStatus.CLASSICAL_ONLY),
        (0x0018, KexStatus.CLASSICAL_ONLY),
        (0x11EC, KexStatus.PQ_HYBRID),
        (0x11EB, KexStatus.PQ_HYBRID),
    ):
        assert not [
            f for f in check_kex(_picked(code, status), CTX) if f.rule == "kex.p256-fallback"
        ]
