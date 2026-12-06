"""Rich table output. Degrades to plain text when piped (no color, no box art)."""

from __future__ import annotations

import re
from typing import TextIO

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from shorsighted.models import TOTAL_KEYS, Kind, Report, Severity
from shorsighted.report.registry import SEVERITIES, BaseReporter, deadline_label, register

SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
GRADE_STYLE = {
    "A": "bold green",
    "B": "green",
    "C": "yellow",
    "D": "red",
    "F": "bold red",
    "-": "dim",
}


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _t(value: object, style: str = "") -> Text:
    """Untrusted data as literal Rich text: no markup, no terminal control bytes."""
    text = _CONTROL.sub(lambda m: " " if m.group() in "\t\n\r" else "", str(value))
    return Text(text, style=style)


def make_console(out: TextIO, color: bool, width: int | None = None) -> Console:
    is_tty = bool(getattr(out, "isatty", lambda: False)())
    return Console(
        file=out,
        no_color=not color,
        color_system="auto" if color and is_tty else None,
        force_terminal=False if not is_tty else None,
        width=width or (None if is_tty else 160),
        highlight=False,
        emoji=False,
        soft_wrap=False,
    )


@register("table")
class TableReporter(BaseReporter):
    name = "table"

    def finish(self, report: Report) -> None:
        con = make_console(self.out, self.ctx.color, self.ctx.width)
        plain = not con.is_terminal
        bx = box.ASCII if plain else box.ROUNDED

        if report.targets:
            t = Table(title="Targets", box=bx, show_lines=False, expand=False)
            for col in (
                "Target",
                "Grade",
                "Status",
                "Crit",
                "High",
                "Med",
                "Low",
                "Nearest deadline",
            ):
                t.add_column(col, overflow="fold")
            for s in report.targets:
                nd = ""
                if s.nearest_deadline:
                    nd = f"{s.nearest_deadline} {s.nearest_deadline_date} ({s.nearest_deadline_days}d)"
                c = s.counts
                t.add_row(
                    _t(s.target),
                    _t(s.grade, style=GRADE_STYLE.get(s.grade, "")),
                    _t(s.status),
                    str(c.get("critical", 0)),
                    str(c.get("high", 0)),
                    str(c.get("medium", 0)),
                    str(c.get("low", 0)),
                    _t(nd),
                )
            con.print(t)

        shown = self.ctx.shown(report.findings)
        if shown:
            ft = Table(title="Findings", box=bx, show_lines=not plain)
            for col in ("Severity", "Check", "Target", "Finding", "Deadline", "Remediation"):
                ft.add_column(col, overflow="fold")
            for f in sorted(shown, key=lambda f: (-f.severity.rank, f.target, f.id)):
                check = _t(f.id)
                if f.rule:
                    check.append_text(_t(f"\n{f.rule}", style="dim"))
                fix = _t(f.remediation)
                if f.runbook:
                    fix.append_text(_t(f"\nRunbook: {f.runbook}"))
                ft.add_row(
                    Text(f.severity.value.upper(), style=SEV_STYLE[f.severity]),
                    check,
                    _t(f.target),
                    _t(f.title),
                    _t(deadline_label(self.ctx, f)),
                    fix,
                )
            con.print(ft)
            guided = [
                r
                for r, e in report.remediations.items()
                if e.kind in (Kind.FIX, Kind.PLAN) and (e.steps or e.snippets)
            ]
            if guided:
                con.print(
                    _t(
                        "Step-by-step fixes and config snippets: shorsighted explain <rule> "
                        f"({', '.join(guided[:6])}{' ...' if len(guided) > 6 else ''})",
                        style="dim",
                    )
                )

        tot = report.totals
        sc = report.severity_counts
        con.print(
            f"Targets: {sum(tot.values())}  "
            + "  ".join(f"{k} {tot.get(k, 0)}" for k in TOTAL_KEYS)
        )
        con.print("Findings: " + "  ".join(f"{k} {sc.get(k, 0)}" for k in SEVERITIES))
        con.print(_t(f"Trust store: {report.trust_store}"))
        if report.slowest:
            con.print(
                _t(
                    "Slowest: "
                    + ", ".join(
                        f"{s['target']} ({s['duration_ms']:.0f} ms)" for s in report.slowest
                    )
                )
            )
        if report.dns_failures:
            con.print(
                _t(
                    f"DNS failures ({len(report.dns_failures)}): "
                    + ", ".join(report.dns_failures[:20])
                    + (" ..." if len(report.dns_failures) > 20 else "")
                )
            )
        if report.tls_failures:
            con.print(
                _t(
                    f"TLS/connect failures ({len(report.tls_failures)}): "
                    + ", ".join(report.tls_failures[:20])
                    + (" ..." if len(report.tls_failures) > 20 else "")
                )
            )
        for w in report.warnings:
            con.print(_t(f"warning: {w}", style="yellow"))
