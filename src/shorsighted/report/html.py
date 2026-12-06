"""Self-contained HTML report: graded targets, fixes ranked by impact, findings per target.

The page loads nothing external and runs no script (the light/dark switch is
CSS radio buttons); a Content-Security-Policy says so, which keeps a report
opened from disk or an artifact store inert even if a hostile server name
slipped past escaping.
"""

from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from shorsighted.engine.remediations import Catalog, Kind, Remediation
from shorsighted.engine.scoring import grade
from shorsighted.models import Report, ScoredFinding, Severity, TargetSummary
from shorsighted.report.registry import (
    SAFE_URL,
    SEVERITIES,
    BaseReporter,
    deadline_label,
    register,
)

GRADES = ("A", "B", "C", "D", "F")
_GRADE_ORDER = {g: i for i, g in enumerate(GRADES)}
# Informational findings whose remediation is "None needed..." are not fixes.
_NO_ACTION = re.compile(r"none\b", re.IGNORECASE)
_PQ_RULES = frozenset({"kex.pq-hybrid", "ssh.mlkem"})
_KEX_RULES = frozenset(
    {
        "kex.pq-hybrid",
        "kex.legacy-draft-pq",
        "kex.classical-only",
        "kex.no-tls13",
        "ssh.mlkem",
        "ssh.sntrup-only",
        "ssh.classical-only",
    }
)

_CSS = """
:root{--bg:#f7f8fa;--fg:#1d2330;--muted:#5d6676;--card:#fff;--line:#e3e6eb;
--A:#1f9d55;--B:#6cae2f;--C:#d4a20b;--D:#e8710a;--F:#d0312d;--na:#8a93a3;
--critical:#b3141b;--high:#e8710a;--medium:#d4a20b;--low:#2b7bb9;--info:#8a93a3;
color-scheme:light}
@media (prefers-color-scheme:dark){:root:not(:has(#theme-light:checked)){--bg:#12151b;
--fg:#e4e7ec;--muted:#9aa3b2;--card:#1b1f27;--line:#2c323d;color-scheme:dark}}
:root:has(#theme-dark:checked){--bg:#12151b;--fg:#e4e7ec;--muted:#9aa3b2;--card:#1b1f27;
--line:#2c323d;color-scheme:dark}
.theme{position:absolute;top:24px;right:24px;display:flex;border:1px solid var(--line);
border-radius:8px;overflow:hidden;background:var(--card);font-size:12px}
.theme input{position:absolute;opacity:0;pointer-events:none}
.theme label{padding:4px 10px;cursor:pointer;color:var(--muted)}
.theme input:checked+label{background:var(--fg);color:var(--bg)}
.theme input:focus-visible+label{outline:2px solid var(--low);outline-offset:-2px}
header{position:relative;padding-right:200px}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:var(--bg);color:var(--fg)}
main{max-width:1200px;margin:0 auto;padding:24px}
h1{margin:0 0 4px;font-size:24px}h2{margin:32px 0 12px;font-size:18px}
.meta{color:var(--muted);margin:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:28px;font-weight:700}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--line);margin:8px 0 6px}
.bar span{display:block;height:100%}
.legend{display:flex;flex-wrap:wrap;gap:12px;color:var(--muted);font-size:12px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);
border-radius:10px;overflow:hidden}
th,td{padding:8px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:var(--bg)}
tr:last-child td{border-bottom:0}
td.num{text-align:right;font-variant-numeric:tabular-nums}
code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
code.id,.sev,.grade{white-space:nowrap;word-break:normal}
.grade{display:inline-block;min-width:28px;padding:2px 8px;border-radius:6px;color:#fff;
font-weight:700;text-align:center}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;
font-weight:600;text-transform:uppercase}
.g-A{background:var(--A)}.g-B{background:var(--B)}.g-C{background:var(--C)}
.g-D{background:var(--D)}.g-F{background:var(--F)}.g-na{background:var(--na)}
.s-critical{background:var(--critical)}.s-high{background:var(--high)}
.s-medium{background:var(--medium)}.s-low{background:var(--low)}.s-info{background:var(--info)}
.s-pass{background:var(--A)}
.zero{color:var(--muted)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0}
details>summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
details>summary::marker{color:var(--muted)}
details table{border:0;border-top:1px solid var(--line);border-radius:0}
.detail{color:var(--muted);font-size:13px}
.fix{border-left:4px solid var(--line)}
.fixtext{margin:2px 0 4px}
.rule{color:var(--muted);font:11px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:nowrap}
.card .v small{font-size:16px;color:var(--muted);font-weight:600}
.card .sub{color:var(--muted);font-size:12px}
details.drop{display:block;border:0;background:none;margin:6px 0 0}
details.drop>summary{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;
border:1px solid var(--line);border-radius:999px;font-size:12px;color:var(--fg);
background:var(--bg);list-style:none;user-select:none}
details.drop>summary::-webkit-details-marker{display:none}
details.drop>summary::before{content:"";width:0;height:0;border-style:solid;
border-width:4px 0 4px 6px;border-color:transparent transparent transparent currentColor;
transition:transform .15s}
details.drop[open]>summary::before{transform:rotate(90deg)}
details.drop>summary:hover{border-color:var(--muted)}
details.drop>summary:focus-visible{outline:2px solid var(--low);outline-offset:1px}
details.drop>div{padding:8px 2px 2px}
details.drop ol{margin:4px 0;padding-left:20px}
ul.targets{list-style:none;margin:6px 0 0;padding:6px;display:grid;
grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:4px 12px;max-height:280px;
overflow:auto;border:1px solid var(--line);border-radius:8px;background:var(--bg)}
ul.targets li{display:flex;gap:8px;align-items:center;min-width:0}
ul.targets .grade{min-width:22px;padding:0 5px;font-size:11px}
ul.targets a{color:inherit;text-decoration:none;min-width:0}
ul.targets a:hover code{text-decoration:underline}
.snip{margin:6px 0}.snip span{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.snip pre{margin:2px 0 0;padding:8px 10px;background:var(--bg);border:1px solid var(--line);
border-radius:6px;overflow:auto;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap}
ul.refs{margin:4px 0;padding-left:18px;font-size:12px}
a{color:var(--low)}
.muted{color:var(--muted)}
ul.plain{margin:0;padding-left:18px}
footer{margin-top:40px;color:var(--muted);font-size:12px}
"""

_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _grade_badge(g: str) -> str:
    cls = f"g-{g}" if g in _GRADE_ORDER else "g-na"
    return f'<span class="grade {cls}">{_e(g)}</span>'


def _sev_badge(f: ScoredFinding) -> str:
    if f.passed:
        return '<span class="sev s-pass">pass</span>'
    return f'<span class="sev s-{f.severity.value}">{_e(f.severity.value)}</span>'


def _num(n: int) -> str:
    return f'<td class="num{" zero" if not n else ""}">{n}</td>'


def _link(url: str) -> str:
    """Callers check SAFE_URL first; escaping still applies."""
    return f'<a href="{_e(url)}" rel="noopener noreferrer">{_e(url)}</a>'


def _bar(counts: Counter[str], keys: tuple[str, ...], css: str) -> str:
    total = sum(counts[k] for k in keys) or 1
    parts = "".join(
        f'<span style="width:{100 * counts[k] / total:.2f}%;background:var(--{css}{k})" '
        f'title="{_e(k)}: {counts[k]}"></span>'
        for k in keys
        if counts[k]
    )
    legend = "".join(
        f'<span><i style="background:var(--{css}{k})"></i>{_e(k)} {counts[k]}</span>' for k in keys
    )
    return f'<div class="bar">{parts}</div><div class="legend">{legend}</div>'


@dataclass
class Fix:
    """Failing findings that share one remediation, across targets."""

    check: str
    remediation: str
    severity: Severity
    rule: str | None = None
    kind: Kind = Kind.FIX
    titles: Counter[str] = field(default_factory=Counter)
    targets: set[str] = field(default_factory=set)
    lifts: int = 0  # targets whose grade improves once this fix alone is applied


def rank_fixes(findings: list[ScoredFinding], catalog: Catalog | None = None) -> list[Fix]:
    """Group failing findings by remediation and rank by worst severity, then reach.

    Scan notes (kind ``note`` in the catalog) aren't changes to the target, so
    they are left out; use :func:`scan_notes` for those.
    """
    cat = catalog or Catalog.bundled()
    failing = [f for f in findings if not f.passed]
    by_target: dict[str, list[ScoredFinding]] = defaultdict(list)
    for f in failing:
        by_target[f.target].append(f)
    fixes: dict[tuple[str, str], Fix] = {}
    for f in failing:
        kind = cat.kind(f)
        if kind == Kind.NOTE or _NO_ACTION.match(f.remediation):
            continue
        key = (f.rule or f.id, f.remediation)
        fix = fixes.get(key)
        if fix is None:
            fix = fixes[key] = Fix(f.id, f.remediation, f.severity, f.rule, kind)
        fix.severity = Severity.max(fix.severity, f.severity)
        fix.titles[f.title] += 1
        fix.targets.add(f.target)
    for fkey, fix in fixes.items():
        for t in fix.targets:
            own = by_target[t]
            rest = [f for f in own if (f.rule or f.id, f.remediation) != fkey]
            if _GRADE_ORDER[grade(rest)] < _GRADE_ORDER[grade(own)]:
                fix.lifts += 1
    return sorted(
        fixes.values(),
        key=lambda x: (-x.severity.rank, -x.lifts, -len(x.targets), x.check, x.remediation),
    )


def scan_notes(findings: list[ScoredFinding], catalog: Catalog | None = None) -> list[Fix]:
    """Open findings about the scan itself (interception, unreachable IPs), grouped by rule."""
    cat = catalog or Catalog.bundled()
    notes: dict[str, Fix] = {}
    for f in findings:
        if f.passed or cat.kind(f) != Kind.NOTE:
            continue
        key = f.rule or f.id
        note = notes.get(key)
        if note is None:
            note = notes[key] = Fix(f.id, f.remediation, f.severity, f.rule, Kind.NOTE)
        note.severity = Severity.max(note.severity, f.severity)
        note.titles[f.title] += 1
        note.targets.add(f.target)
    return sorted(notes.values(), key=lambda x: (-x.severity.rank, -len(x.targets), x.check))


@register("html")
class HtmlReporter(BaseReporter):
    name = "html"

    def finish(self, report: Report) -> None:
        self._grades = {s.target: s.grade for s in report.targets}
        orphans: dict[str, list[ScoredFinding]] = defaultdict(list)
        for f in report.findings:  # config-only targets have no summary
            if f.target not in self._grades:
                orphans[f.target].append(f)
        self._grades.update({t: grade(fs) for t, fs in orphans.items()})
        self._anchors: dict[str, str] = {}
        w = self.out.write
        w(
            '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="referrer" content="no-referrer">'
            f"<title>ShorSighted report</title><style>{_CSS}</style></head><body><main>\n"
        )
        w("<header><h1>ShorSighted report</h1>")
        w(
            f'<p class="meta">Generated {_e(report.generated_at.isoformat(timespec="seconds"))} '
            f"by ShorSighted {_e(report.tool_version)} &middot; trust store "
            f"<code>{_e(report.trust_store)}</code></p>"
        )
        w(
            '<div class="theme" role="radiogroup" aria-label="Color theme">'
            '<input type="radio" name="theme" id="theme-auto" checked>'
            '<label for="theme-auto">Auto</label>'
            '<input type="radio" name="theme" id="theme-light"><label for="theme-light">Light</label>'
            '<input type="radio" name="theme" id="theme-dark"><label for="theme-dark">Dark</label>'
            "</div></header>\n"
        )
        self._summary(report)
        self._fixes(report)
        self._targets(report)
        self._findings(report)
        self._problems(report)
        w(
            "<footer>Grades follow the worst open finding: critical F, high D, medium C, "
            "low B, info only A. Severities escalate as dated deadlines approach.</footer>"
        )
        w("</main></body></html>\n")

    def _summary(self, report: Report) -> None:
        w = self.out.write
        tot = report.totals
        grades = Counter(s.grade for s in report.targets if s.grade in _GRADE_ORDER)
        sev = Counter({k: report.severity_counts.get(k, 0) for k in SEVERITIES})
        graded = sum(grades.values())
        total = sum(tot.values())
        unmeasured = total - graded
        intercepted = sum(1 for f in report.findings if f.rule == "chain.intercepted")
        # TLS and SSH both count; a target with any PQ verdict is counted once.
        pq = len({f.target for f in report.findings if f.passed and f.rule in _PQ_RULES})
        kex = len({f.target for f in report.findings if f.rule in _KEX_RULES})
        at_risk = grades["D"] + grades["F"]
        cards = (
            ("Targets", str(total), f"{graded} measured"),
            (
                "Post-quantum key exchange",
                f"{pq}<small> / {kex}</small>",
                f"{round(100 * pq / kex) if kex else 0}% of targets with a key exchange verdict",
            ),
            ("Grade D or F", str(at_risk), "high or critical findings open"),
            (
                "Not measured",
                str(unmeasured),
                f"{intercepted} intercepted by a middlebox"
                if intercepted
                else "DNS / connection failures",
            ),
        )
        w('<section class="cards">')
        for label, value, sub in cards:
            w(
                f'<div class="card"><div class="k">{_e(label)}</div><div class="v">{value}</div>'
                f'<div class="sub">{_e(sub)}</div></div>'
            )
        w("</section>")
        w('<section class="cards">')
        w(
            f'<div class="card"><div class="k">Grades ({graded} graded)</div>'
            f"{_bar(grades, GRADES, '')}</div>"
        )
        w(
            f'<div class="card"><div class="k">Open findings ({sum(sev.values())})</div>'
            f"{_bar(sev, SEVERITIES, '')}</div>"
        )
        w("</section>\n")

    def _fixes(self, report: Report) -> None:
        cat = self.ctx.remediations
        fixes = rank_fixes(report.findings, cat)
        now = [f for f in fixes if f.kind == Kind.FIX and f.severity != Severity.INFO]
        later = [f for f in fixes if f not in now]
        w = self.out.write
        if now:
            w(
                "<h2>Fixes, highest impact first</h2>"
                '<p class="muted">Each row is one remediation and every target it applies to. '
                "&ldquo;Raises grade&rdquo; counts the targets whose grade improves with this "
                "fix alone.</p>"
            )
            self._fix_table(now, lifts=True)
        if later:
            w(
                "<h2>Plan and track</h2>"
                '<p class="muted">Nothing to change today: future algorithm moves, roadmap items '
                "and context already scored elsewhere.</p>"
            )
            self._fix_table(later, lifts=False)
        notes = scan_notes(report.findings, cat)
        if notes:
            w(
                "<h2>Scan notes</h2>"
                '<p class="muted">About this scan, not the targets: what could not be measured '
                "from here and why. Re-run from another network to fill the gaps.</p>"
            )
            self._fix_table(notes, lifts=False)

    def _fix_table(self, fixes: list[Fix], *, lifts: bool) -> None:
        w = self.out.write
        w(
            "<table><thead><tr><th>Severity</th><th>Check</th><th>Fix</th><th>Targets</th>"
            + ("<th>Raises grade</th>" if lifts else "")
            + "</tr></thead><tbody>\n"
        )
        for fix in fixes:
            entry = self.ctx.remediations.get(fix.rule)
            headline = entry.title if entry else fix.remediation
            titles = "".join(
                f"<li>{_e(t)}{f' ({n})' if n > 1 else ''}</li>"
                for t, n in fix.titles.most_common(5)
            )
            more = len(fix.titles) - 5
            if more > 0:
                titles += f'<li class="muted">and {more} more</li>'
            text = (
                f'<p class="fixtext">{_e(fix.remediation)}</p>'
                if fix.remediation != headline
                else ""
            )
            w(
                f'<tr class="fix" style="border-left-color:var(--{fix.severity.value})">'
                f'<td><span class="sev s-{fix.severity.value}">{_e(fix.severity.value)}</span></td>'
                f'<td><code class="id">{_e(fix.check)}</code>'
                + (f'<div class="rule">{_e(fix.rule)}</div>' if fix.rule else "")
                + f"</td><td><strong>{_e(headline)}</strong>{text}"
                f'<ul class="plain detail">{titles}</ul>'
                f"{self._howto(entry)}{self._target_list(fix.targets)}</td>"
                f'<td class="num">{len(fix.targets)}</td>'
                + (_num(fix.lifts) if lifts else "")
                + "</tr>\n"
            )
        w("</tbody></table>\n")

    def _howto(self, entry: Remediation | None) -> str:
        if entry is None or not (entry.why or entry.steps or entry.snippets or entry.references):
            return ""
        body = f"<p>{_e(entry.why)}</p>" if entry.why else ""
        if entry.steps:
            body += "<ol>" + "".join(f"<li>{_e(s)}</li>" for s in entry.steps) + "</ol>"
        for name, snippet in entry.snippets.items():
            body += f'<div class="snip"><span>{_e(name)}</span><pre>{_e(snippet)}</pre></div>'
        if entry.runbook and SAFE_URL.fullmatch(entry.runbook):
            body += f"<p>Runbook: {_link(entry.runbook)}</p>"
        refs = [r for r in entry.references if SAFE_URL.fullmatch(r)]
        if refs:
            body += '<ul class="refs">' + "".join(f"<li>{_link(r)}</li>" for r in refs) + "</ul>"
        return f'<details class="drop"><summary>How to fix</summary><div>{body}</div></details>'

    def _target_list(self, targets: set[str]) -> str:
        items = "".join(
            f"<li>{_grade_badge(self._grades.get(t, '-'))}"
            f'<a href="#{self._anchor(t)}"><code>{_e(t)}</code></a></li>'
            for t in sorted(
                targets, key=lambda t: (-_GRADE_ORDER.get(self._grades.get(t, ""), -1), t)
            )
        )
        n = len(targets)
        return (
            f'<details class="drop"><summary>{n} affected target{"s" if n != 1 else ""}'
            f'</summary><ul class="targets">{items}</ul></details>'
        )

    def _anchor(self, target: str) -> str:
        return self._anchors.setdefault(target, f"t{len(self._anchors) + 1}")

    def _targets(self, report: Report) -> None:
        if not report.targets:
            return
        w = self.out.write
        w(
            "<h2>Targets</h2><table><thead><tr><th>Target</th><th>Grade</th><th>Status</th>"
            "<th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Nearest deadline</th>"
            "<th>Owner</th></tr></thead><tbody>\n"
        )
        for s in sorted(report.targets, key=_target_order):
            c = s.counts
            nd = ""
            if s.nearest_deadline:
                nd = f"{s.nearest_deadline} {s.nearest_deadline_date} ({s.nearest_deadline_days}d)"
            w(
                f"<tr><td><code>{_e(s.target)}</code></td><td>{_grade_badge(s.grade)}</td>"
                f"<td>{_e(s.status)}</td>"
                + "".join(_num(c.get(k, 0)) for k in SEVERITIES[:-1])  # info is not a problem count
                + f"<td>{_e(nd)}</td><td>{_e(s.owner or '')}</td></tr>\n"
            )
        w("</tbody></table>\n")

    def _findings(self, report: Report) -> None:
        groups = self.ctx.by_target(report.findings)
        if not groups:
            return
        summaries = {s.target: s for s in report.targets}
        w = self.out.write
        w("<h2>Findings by target</h2>\n")

        def order(t: str) -> tuple[int, str]:
            s = summaries.get(t)
            return (_target_order(s)[0] if s else 0, t)

        for target in sorted(groups, key=order):
            items = sorted(groups[target], key=lambda f: (f.passed, -f.severity.rank, f.id))
            s = summaries.get(target)
            g = s.grade if s else grade(items)
            open_attr = " open" if g in ("D", "F") else ""
            n_open = sum(not f.passed for f in items)
            w(
                f'<details id="{self._anchor(target)}"{open_attr}><summary>{_grade_badge(g)} <code>{_e(target)}</code>'
                f'<span class="muted">{n_open} open finding{"s" if n_open != 1 else ""}</span>'
                "</summary><table><thead><tr><th>Severity</th><th>Check</th><th>Finding</th>"
                "<th>Deadline</th><th>Remediation</th></tr></thead><tbody>\n"
            )
            for f in items:
                w(
                    f'<tr><td>{_sev_badge(f)}</td><td><code class="id">{_e(f.id)}</code></td>'
                    f"<td>{_e(f.title)}"
                    + (f'<div class="detail">{_e(f.detail)}</div>' if f.detail else "")
                    + f"</td><td>{self._deadline(f)}</td><td>{_e(f.remediation)}"
                    + (
                        f'<div class="detail">Runbook: {_link(f.runbook)}</div>'
                        if f.runbook and SAFE_URL.fullmatch(f.runbook)
                        else ""
                    )
                    + "</td></tr>\n"
                )
            w("</tbody></table></details>\n")

    def _deadline(self, f: ScoredFinding) -> str:
        label = deadline_label(self.ctx, f)
        if not label:
            return ""
        url = f.deadline_source_url
        if url and SAFE_URL.fullmatch(url):
            return f'<a href="{_e(url)}" rel="noopener noreferrer">{_e(label)}</a>'
        return _e(label)

    def _problems(self, report: Report) -> None:
        w = self.out.write
        for title, items in (
            ("Warnings", report.warnings),
            ("DNS failures", report.dns_failures),
            ("Connection/TLS failures", report.tls_failures),
        ):
            if items:
                w(f"<h2>{_e(title)} ({len(items)})</h2><ul>")
                w("".join(f"<li><code>{_e(x)}</code></li>" for x in items))
                w("</ul>\n")


def _target_order(s: TargetSummary) -> tuple[int, str]:
    """Worst grade first; ungraded (errors) last."""
    return (-_GRADE_ORDER.get(s.grade, -1), s.target)
