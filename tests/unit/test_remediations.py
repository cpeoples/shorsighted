"""Remediation catalog: coverage of every rule a check emits, validation, overrides."""

from __future__ import annotations

import ast
import datetime as dt
import io
import re
from pathlib import Path

import pytest

import shorsighted
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.engine.remediations import (
    Catalog,
    Kind,
    RemediationError,
    parse_catalog,
    parse_overrides,
)
from shorsighted.models import KexStatus, Report, ScoredFinding, Severity, TargetSummary
from shorsighted.report import registry
from shorsighted.report.html import rank_fixes, scan_notes

SRC = Path(shorsighted.__file__).parent


def emitted_rules() -> set[str]:
    """Rule ids in the source: rule="..." keywords and the cloud checks' positional rule."""
    rules: set[str] = set()
    for p in SRC.rglob("*.py"):
        for n in ast.walk(ast.parse(p.read_text())):
            if isinstance(n, ast.keyword) and n.arg == "rule":
                if isinstance(n.value, ast.Constant):
                    rules.add(str(n.value.value))
                elif isinstance(n.value, ast.IfExp):
                    rules |= {
                        str(b.value)
                        for b in (n.value.body, n.value.orelse)
                        if isinstance(b, ast.Constant)
                    }
            if (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and n.func.id == "_finding"
                and len(n.args) > 1
                and isinstance(n.args[1], ast.Constant)
            ):
                rules.add(str(n.args[1].value))
    # SSD-KEX verdicts: rule=f"kex.{status}"; ERROR is reported as inconclusive/unreachable.
    rules |= {f"kex.{s.value.replace('_', '-')}" for s in KexStatus if s != KexStatus.ERROR}
    return rules


def test_every_emitted_rule_has_a_catalog_entry_and_none_are_stale() -> None:
    rules = emitted_rules()
    catalog = set(Catalog.bundled().entries)
    assert len(rules) > 60
    assert rules - catalog == set(), "add these to data/remediations.yaml"
    assert catalog - rules == set(), "no check emits these any more"


def test_bundled_catalog_is_well_formed() -> None:
    for rule, entry in Catalog.bundled().entries.items():
        assert re.fullmatch(r"[a-z]+\.[a-z0-9-]+", rule)
        assert entry.title and entry.title[0].isupper(), rule
        assert entry.remediation is None and entry.runbook is None, "user-only fields"
        assert all(r.startswith("https://") for r in entry.references), rule
        if entry.kind == Kind.PASS:
            assert not (entry.steps or entry.snippets), rule


def test_rules_are_unique_per_check_prefix() -> None:
    prefix = {"kex", "tls", "ssh", "life", "chain", "aws", "cloud", "mcp"}
    assert {r.split(".")[0] for r in Catalog.bundled().entries} == prefix


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("kex.classical-only: {kind: fix}", "title"),
        ("kex.classical-only: {kind: fix, title: T, colour: red}", "colour"),
        ("kex.classical-only: {kind: urgent, title: T}", "kind"),
        ("kex.classical-only: {kind: fix, title: T, references: [javascript:alert(1)]}", "URL"),
        ("Not A Rule: {kind: fix, title: T}", "invalid rule id"),
        ("- a\n- b", "mapping"),
        ("a: [", "invalid YAML"),
    ],
)
def test_invalid_catalog_entries_are_rejected(text: str, match: str) -> None:
    with pytest.raises(RemediationError, match=match):
        parse_catalog(text)


def test_overrides_extend_by_default_and_replace_on_request(tmp_path: Path) -> None:
    f = tmp_path / "rem.yaml"
    f.write_text(
        "remediations:\n"
        "  kex.classical-only:\n"
        "    remediation: Open a NETOPS ticket and follow the PQ runbook.\n"
        "    runbook: https://wiki.example.com/pq-tls\n"
        "    snippets: {f5: 'tmsh modify ltm profile client-ssl ...'}\n"
        "    references: [https://wiki.example.com/pq-faq]\n"
        "  ssh.classical-only:\n"
        "    replace: true\n"
        "    steps: [Use the golden image]\n"
    )
    cat = Catalog.load(f)
    bundled = Catalog.bundled()
    kex = cat.get("kex.classical-only")
    assert kex is not None
    base = bundled.entries["kex.classical-only"]
    assert kex.title == base.title  # untouched fields keep the bundled value
    assert set(base.snippets) < set(kex.snippets) and "f5" in kex.snippets
    assert kex.references[: len(base.references)] == base.references
    assert kex.references[-1] == "https://wiki.example.com/pq-faq"
    ssh = cat.get("ssh.classical-only")
    assert ssh is not None
    assert ssh.steps == ("Use the golden image",) and not ssh.snippets and not ssh.references


def test_override_with_unknown_rule_is_an_error() -> None:
    overrides = parse_overrides("kex.clasical-only: {runbook: https://x.example}")
    with pytest.raises(RemediationError, match="unknown rule id"):
        Catalog.bundled().with_overrides(overrides)


def test_override_runbook_must_be_a_url() -> None:
    with pytest.raises(RemediationError, match="URL"):
        parse_overrides("kex.classical-only: {runbook: 'file:///etc/passwd'}")


def _f(**kw: object) -> ScoredFinding:
    base: dict[str, object] = {
        "id": "SSD-KEX",
        "rule": "kex.classical-only",
        "severity": Severity.HIGH,
        "base_severity": Severity.HIGH,
        "target": "a.example:443",
        "title": "No PQ",
        "remediation": "Enable X25519MLKEM768.",
    }
    base.update(kw)
    return ScoredFinding.model_validate(base)


def test_apply_overrides_fix_text_and_runbook_in_every_format() -> None:
    cat = Catalog.bundled().with_overrides(
        parse_overrides(
            "kex.classical-only: {remediation: Follow RB-12, runbook: 'https://wiki.example/rb12'}"
        )
    )
    findings = [_f(), _f(rule="life.expired", id="SSD-LIFE", remediation="Renew.")]
    cat.apply(findings)
    assert findings[0].remediation == "Follow RB-12"
    assert findings[0].runbook == "https://wiki.example/rb12"
    assert findings[1].remediation == "Renew." and findings[1].runbook is None


def test_scan_applies_remediation_file(tmp_path: Path) -> None:
    from shorsighted.engine import clock
    from shorsighted.models import Finding
    from shorsighted.pipeline import Scan, ScanOptions
    from shorsighted.probe.truststore import TrustStore

    f = tmp_path / "rem.yaml"
    f.write_text("life.expired: {remediation: Page the PKI on-call.}\n")
    clock.set_clock(lambda: dt.datetime(2026, 12, 5, tzinfo=dt.UTC))
    try:
        scan = Scan(ScanOptions(remediations=f), trust=TrustStore("test", []))
        [scored] = scan.score(
            [
                Finding(
                    id="SSD-LIFE",
                    rule="life.expired",
                    severity=Severity.CRITICAL,
                    target="t:443",
                    title="Certificate expired",
                    remediation="Renew.",
                )
            ]
        )
    finally:
        clock.set_clock(None)
    assert scored.remediation == "Page the PKI on-call."


def test_notes_are_not_fixes_and_plans_are_separate() -> None:
    findings = [
        _f(target="a:443"),
        _f(target="b:443"),
        _f(
            target="a:443",
            id="SSD-KEX",
            rule="kex.unreachable-ips",
            severity=Severity.INFO,
            remediation="Scan from a host with IPv6 connectivity, or pass --ipv4-only.",
        ),
        _f(
            target="a:443",
            id="SSD-CHAIN",
            rule="chain.quantum-vulnerable-auth",
            severity=Severity.INFO,
            remediation="Plan for post-quantum certificates.",
        ),
    ]
    fixes = rank_fixes(findings)
    assert [(f.rule, f.kind) for f in fixes] == [
        ("kex.classical-only", Kind.FIX),
        ("chain.quantum-vulnerable-auth", Kind.PLAN),
    ]
    assert fixes[0].targets == {"a:443", "b:443"}
    [note] = scan_notes(findings)
    assert note.rule == "kex.unreachable-ips" and note.targets == {"a:443"}


def _html(report: Report, cat: Catalog | None = None) -> str:
    out = io.StringIO()
    reporter = registry.get("html")
    ctx = registry.ReportContext(
        DeadlineSet.load(), color=False, remediations=cat or Catalog.bundled()
    )
    reporter.start(out, ctx)
    reporter.finish(report)
    return out.getvalue()


def test_html_lists_affected_targets_with_grades_and_links() -> None:
    findings = [_f(target=f"h{i}.example:443") for i in range(3)]
    report = Report(
        tool_version="0",
        generated_at=dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
        findings=findings,
        targets=[
            TargetSummary(target=f"h{i}.example:443", status="fail", grade="D") for i in range(3)
        ],
    )
    page = _html(report)
    assert "3 affected targets</summary>" in page
    lst = page.split('<ul class="targets">', 1)[1].split("</ul>", 1)[0]
    assert lst.count("<li>") == 3 and ", " not in lst
    assert '<a href="#t1"><code>h0.example:443</code></a>' in lst
    assert '<details id="t1"' in page  # the link lands on that target's findings
    assert "How to fix</summary>" in page and "X25519MLKEM768:X25519" in page


def test_html_runbook_link_is_escaped() -> None:
    cat = Catalog.bundled().with_overrides(
        parse_overrides("kex.classical-only: {runbook: 'https://wiki.example/rb?a=1&b=2'}")
    )
    f = _f()
    cat.apply([f])
    page = _html(
        Report(tool_version="0", generated_at=dt.datetime(2026, 1, 1, tzinfo=dt.UTC), findings=[f]),
        cat,
    )
    assert 'Runbook: <a href="https://wiki.example/rb?a=1&amp;b=2"' in page


def test_runbook_with_markup_is_rejected_at_load() -> None:
    with pytest.raises(RemediationError, match="URL"):
        parse_overrides("kex.classical-only: {runbook: 'https://wiki.example/<script>'}")


def test_scan_report_carries_guidance_for_every_open_rule(tmp_path: Path) -> None:
    """Report.remediations: merged catalog entries for the rules found, not passes."""
    from shorsighted.engine import clock
    from shorsighted.models import Finding
    from shorsighted.pipeline import Scan, ScanOptions
    from shorsighted.probe.truststore import TrustStore

    f = tmp_path / "rem.yaml"
    f.write_text("kex.classical-only: {runbook: 'https://wiki.example/pq'}\n")
    clock.set_clock(lambda: dt.datetime(2026, 12, 5, tzinfo=dt.UTC))
    try:
        scan = Scan(ScanOptions(remediations=f), trust=TrustStore("test", []))
        extra = [
            Finding(
                id="SSD-KEX",
                rule="kex.classical-only",
                severity=Severity.HIGH,
                target="a:443",
                title="No PQ",
                remediation="Enable it.",
            ),
            Finding(
                id="SSD-TLS",
                rule="tls.tls13",
                severity=Severity.INFO,
                passed=True,
                target="a:443",
                title="TLS 1.3",
                remediation="",
            ),
        ]
        import asyncio

        report, _ = asyncio.run(scan.run([], extra_findings=extra))
    finally:
        clock.set_clock(None)
    assert set(report.remediations) == {"kex.classical-only"}
    entry = report.remediations["kex.classical-only"]
    assert entry.runbook == "https://wiki.example/pq" and entry.snippets["nginx"]


def _render(fmt: str, report: Report) -> str:
    out = io.StringIO()
    reporter = registry.get(fmt)
    reporter.start(out, registry.ReportContext(DeadlineSet.load(), color=False, width=400))
    if reporter.streaming:
        for s in report.targets:
            reporter.target_done(
                _probe(s.target), s, [f for f in report.findings if f.target == s.target]
            )
    reporter.finish(report)
    return out.getvalue()


def _probe(display: str):  # type: ignore[no-untyped-def]
    from shorsighted.models import ProbeResult, ProbeStatus, Target

    host, port = display.rsplit(":", 1)
    return ProbeResult(target=Target(raw=display, host=host, port=int(port)), status=ProbeStatus.OK)


@pytest.mark.parametrize("fmt", ["table", "json", "jsonl", "csv", "sarif", "markdown", "html"])
def test_every_format_carries_fix_rule_runbook_and_guidance(fmt: str) -> None:
    cat = Catalog.bundled().with_overrides(
        parse_overrides(
            "kex.classical-only: {remediation: Follow RB-12, runbook: 'https://wiki.example/rb12'}"
        )
    )
    f = _f()
    cat.apply([f])
    report = Report(
        tool_version="t",
        generated_at=dt.datetime(2026, 12, 5, tzinfo=dt.UTC),
        targets=[TargetSummary(target="a.example:443", grade="D", status="fail")],
        findings=[f],
        remediations={"kex.classical-only": cat.get("kex.classical-only")},
    )
    text = _render(fmt, report)
    assert "Follow RB-12" in text, "fix text"
    assert "https://wiki.example/rb12" in text, "runbook"
    assert "kex.classical-only" in text, "rule id"
    if fmt != "csv":  # one row per finding; guidance is in json/sarif/markdown/html
        guided = "ssl_ecdh_curve X25519MLKEM768" in text or "explain <rule>" in text
        assert guided, "catalog guidance or a pointer to it"
