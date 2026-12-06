"""Markdown report (for PR comments, wikis, tickets)."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence

from shorsighted.models import TOTAL_KEYS, Kind, Remediation, Report, ScoredFinding
from shorsighted.report.registry import (
    SAFE_URL,
    SEVERITIES,
    BaseReporter,
    deadline_label,
    register,
)


def _cell(text: str) -> str:
    """Keep ``text`` on one line and inside its table cell."""
    return re.sub(r"\r\n?|\n", " ", text).replace("|", "\\|")


def _esc(text: str) -> str:
    """Markdown-inert text: no raw HTML, links or images from a hostile server or input file.

    Rendered output is unchanged for ordinary text.
    """
    text = text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    return _cell(text.replace("<", "&lt;").replace(">", "&gt;"))


def _longest_backticks(text: str) -> int:
    return max((len(run) for run in re.findall(r"`+", text)), default=0)


def _code(text: str) -> str:
    """A code span that cannot be closed early by backticks in ``text``.

    Backslashes do not escape inside code spans, so (per CommonMark) the fence is
    one backtick longer than the longest backtick run, space-padded when needed.
    """
    text = _cell(text)
    longest = _longest_backticks(text)
    if not longest:
        return f"`{text}`"
    fence = "`" * (longest + 1)
    return f"{fence} {text} {fence}"


def _counts(w: Callable[[str], object], keys: Sequence[str], counts: Mapping[str, int]) -> None:
    w(f"| {' | '.join(keys)} |\n|{'---|' * len(keys)}\n")
    w(f"| {' | '.join(str(counts.get(k, 0)) for k in keys)} |\n\n")


def _fix_cell(f: ScoredFinding) -> str:
    cell = _esc(f.remediation)
    if f.runbook and SAFE_URL.fullmatch(f.runbook):
        cell += f" ([runbook]({f.runbook}))"
    return cell


def _guides(report: Report) -> list[tuple[str, Remediation]]:
    """Catalog entries worth a "How to fix" section: fixes and plans with detail."""
    return sorted(
        (
            (rule, e)
            for rule, e in report.remediations.items()
            if e.kind in (Kind.FIX, Kind.PLAN) and (e.why or e.steps or e.snippets or e.references)
        ),
        key=lambda item: (item[1].kind != Kind.FIX, item[0]),
    )


@register("markdown")
class MarkdownReporter(BaseReporter):
    name = "markdown"

    def finish(self, report: Report) -> None:
        w = self.out.write
        w("# ShorSighted report\n\n")
        w(
            f"Generated {report.generated_at.isoformat()} by ShorSighted {report.tool_version}; "
            f"trust store: `{report.trust_store}`.\n\n"
        )
        _counts(w, TOTAL_KEYS, report.totals)
        _counts(w, SEVERITIES, report.severity_counts)
        if report.targets:
            w(
                "## Targets\n\n| Target | Grade | Status | Nearest deadline | Owner |\n|---|---|---|---|---|\n"
            )
            for s in report.targets:
                nd = (
                    f"{s.nearest_deadline} ({s.nearest_deadline_date}, {s.nearest_deadline_days}d)"
                    if s.nearest_deadline
                    else ""
                )
                w(
                    f"| {_code(s.target)} | {s.grade} | {s.status} | {_esc(nd)} | {_esc(s.owner or '')} |\n"
                )
            w("\n")
        groups = self.ctx.by_target(report.findings)
        if groups:
            w("## Findings\n\n")
        for target, target_findings in groups.items():
            w(
                f"### {_code(target)}\n\n| Severity | Check | Finding | Deadline | Remediation |\n|---|---|---|---|---|\n"
            )
            for f in sorted(target_findings, key=lambda f: -f.severity.rank):
                dl = _esc(deadline_label(self.ctx, f))
                url = f.deadline_source_url
                if dl and url and SAFE_URL.fullmatch(url):
                    dl = f"[{dl}]({url})"
                w(f"| {f.severity.value} | {f.id} | {_esc(f.title)} | {dl} | {_fix_cell(f)} |\n")
            w("\n")
        guides = _guides(report)
        if guides:
            w("## How to fix\n\n")
            for rule, entry in guides:
                w(f"### {_code(rule)}: {_esc(entry.title)}\n\n")
                if entry.why:
                    w(f"{_esc(entry.why)}\n\n")
                for i, step in enumerate(entry.steps, 1):
                    w(f"{i}. {_esc(step)}\n")
                if entry.steps:
                    w("\n")
                for name, snippet in entry.snippets.items():
                    fence = "`" * max(3, _longest_backticks(snippet) + 1)
                    w(f"{_esc(name)}:\n\n{fence}\n{snippet}\n{fence}\n\n")
                if entry.runbook and SAFE_URL.fullmatch(entry.runbook):
                    w(f"Runbook: <{entry.runbook}>\n\n")
                refs = [r for r in entry.references if SAFE_URL.fullmatch(r)]
                if refs:
                    w("".join(f"- <{r}>\n" for r in refs) + "\n")
        if report.warnings:
            w("## Warnings\n\n" + "".join(f"- {_esc(x)}\n" for x in report.warnings) + "\n")
        if report.dns_failures:
            w(
                "## DNS failures\n\n"
                + "".join(f"- {_code(x)}\n" for x in report.dns_failures)
                + "\n"
            )
        if report.tls_failures:
            w(
                "## Connection/TLS failures\n\n"
                + "".join(f"- {_code(x)}\n" for x in report.tls_failures)
                + "\n"
            )
