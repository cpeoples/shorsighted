"""Hostile strings in findings (titles, targets, URLs) cannot inject into reports."""

from __future__ import annotations

import csv
import datetime as dt
import io
import re

from shorsighted.models import Report, ScoredFinding, Severity, TargetSummary
from shorsighted.pipeline import Scan, ScanOptions
from shorsighted.probe.truststore import TrustStore
from shorsighted.report import registry

EVIL_TITLE = "[link=http://x]y[/link] [bold]B[/bold] \x1b[31mred"


def _finding(**kw: object) -> ScoredFinding:
    base: dict[str, object] = {
        "id": "SSD-KEX",
        "severity": Severity.HIGH,
        "base_severity": Severity.HIGH,
        "target": "h.example:443",
        "title": "t",
        "remediation": "r",
    }
    base.update(kw)
    return ScoredFinding.model_validate(base)


def _report(*findings: ScoredFinding, **kw: object) -> Report:
    return Report(
        tool_version="0",
        generated_at=dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
        findings=list(findings),
        **kw,
    )


def render(fmt: str, report: Report) -> str:
    out = io.StringIO()
    r = registry.get(fmt)
    ctx = registry.ReportContext(
        Scan(ScanOptions(), trust=TrustStore("bundled", [])).deadlines,
        color=False,
        width=400,
        input_uri="-",
    )
    r.start(out, ctx)
    r.finish(report)
    return out.getvalue()


def test_csv_neutralizes_formula_cells() -> None:
    evil = ['=HYPERLINK("http://x")', "+1", "-1+1", "@SUM(A1)", "\tx", "\rx"]
    rep = _report(*(_finding(title=e, remediation=e, owner=e) for e in evil), _finding())
    rows = list(csv.DictReader(io.StringIO(render("csv", rep))))
    for row, e in zip(rows, evil, strict=False):
        assert row["title"] == row["remediation"] == row["owner"] == "'" + e
    assert rows[-1]["title"] == "t"
    assert rows[-1]["days_until"] == ""


def test_markdown_code_spans_and_deadline_links() -> None:
    common = {"deadline_id": "X", "deadline_date": dt.date(2030, 1, 1), "days_until": 5}
    rep = _report(
        _finding(target="a`b``c", deadline_source_url="https://ok.example/d", **common),
        _finding(target="t2", deadline_source_url="javascript:alert(1)", **common),
        _finding(target="t3", deadline_source_url="https://x.example/a) [z](http://e", **common),
        targets=[TargetSummary(target="a`b``c", status="fail", grade="F")],
        dns_failures=["d`n`s"],
    )
    md = render("markdown", rep)
    assert "| ``` a`b``c ``` |" in md
    assert "### ``` a`b``c ```" in md
    assert "- `` d`n`s ``" in md
    assert "](https://ok.example/d)" in md
    assert "javascript:" not in md
    assert "x.example" not in md
    assert md.count("](") == 1


def test_markdown_text_cannot_inject_html_links_or_rows() -> None:
    evil = "a\rb [x](https://evil.example) ![i](https://t.example/p.gif) <img src=x> c\\"
    rep = _report(_finding(title=evil, remediation=evil), warnings=[evil])
    md = render("markdown", rep)
    assert "<img" not in md and not re.search(r"(?<!\\)\]\(", md)
    assert "\r" not in md
    assert r"a b \[x\](https://evil.example) !\[i\]" in md
    assert r"&lt;img src=x&gt; c\\" in md


def test_table_does_not_interpret_markup_or_control_chars() -> None:
    rep = _report(
        _finding(title=EVIL_TITLE, target="[bold]t[/bold]", remediation="[red]r[/red]"),
        warnings=["[link=http://x]w[/link]\x1b]8;;http://e\x07"],
        targets=[TargetSummary(target="[i]t[/i]", status="fail", grade="F")],
    )
    out = render("table", rep)
    assert "[link=http://x]y[/link]" in out
    assert "[bold]B[/bold]" in out
    assert "[bold]t[/bold]" in out
    assert "[red]r[/red]" in out
    assert "[i]t[/i]" in out
    assert "warning: [link=http://x]w[/link]" in out
    assert "\x1b" not in out
    assert "\x07" not in out


def test_html_escapes_everything_and_only_links_safe_urls() -> None:
    common = {"deadline_id": "X", "deadline_date": dt.date(2030, 1, 1), "days_until": 5}
    evil = "<script>alert(1)</script><img src=x onerror=alert(2)>\"'"
    rep = _report(
        _finding(
            target=evil,
            title=evil,
            detail=evil,
            remediation=evil,
            owner=evil,
            deadline_source_url="https://ok.example/d",
            **common,
        ),
        _finding(target="t2", deadline_source_url="javascript:alert(1)", **common),
        _finding(target="t3", deadline_source_url='https://x.example/"onmouseover="a', **common),
        targets=[TargetSummary(target=evil, status="fail", grade="D", owner=evil)],
        warnings=[evil],
        dns_failures=[evil],
    )
    page = render("html", rep)
    assert "<script" not in page and "<img" not in page
    assert "onerror=alert(2)&gt;" in page
    # Deadline links: only the safe one. (Fix references and in-page #anchors are fine.)
    assert page.count('href="https://ok.example/d"') == 1
    hrefs = re.findall(r'href="([^"]*)"', page)
    assert all(h.startswith(("https://", "#")) for h in hrefs)
    assert "javascript:" not in page and "onmouseover" not in page
    assert "default-src 'none'" in page


def test_html_ranks_fixes_by_severity_then_grade_lift() -> None:
    from shorsighted.report.html import rank_fixes

    rep = [
        _finding(target="a", severity=Severity.HIGH, remediation="enable pq"),
        _finding(target="b", severity=Severity.HIGH, remediation="enable pq"),
        _finding(target="b", severity=Severity.HIGH, id="SSD-TLS", remediation="tls13"),
        _finding(target="a", severity=Severity.LOW, id="SSD-LIFE", remediation="automate"),
        _finding(target="c", severity=Severity.CRITICAL, id="SSD-LIFE", remediation="renew"),
        _finding(target="c", severity=Severity.INFO, passed=True, remediation="none"),
        _finding(target="d", severity=Severity.INFO, id="SSD-TLS", remediation="None needed."),
    ]
    fixes = rank_fixes(rep)
    assert [(f.check, f.remediation) for f in fixes] == [
        ("SSD-LIFE", "renew"),
        ("SSD-KEX", "enable pq"),
        ("SSD-TLS", "tls13"),
        ("SSD-LIFE", "automate"),
    ]
    pq = fixes[1]
    assert pq.targets == {"a", "b"}
    # a goes D -> B; b stays D because SSD-TLS is still high.
    assert pq.lifts == 1
