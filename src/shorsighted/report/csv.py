"""CSV: one row per finding."""

from __future__ import annotations

import csv

from shorsighted.models import Report
from shorsighted.report.registry import BaseReporter, register

# OWASP CSV injection guidance: spreadsheets evaluate cells starting with these.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> object:
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


COLUMNS = [
    "target",
    "check",
    "severity",
    "base_severity",
    "title",
    "deadline_id",
    "deadline_date",
    "days_until",
    "deadline_verified",
    "deadline_source_url",
    "remediation",
    "owner",
    "tags",
    "passed",
    "rule",
    "runbook",
]


@register("csv")
class CsvReporter(BaseReporter):
    name = "csv"

    def finish(self, report: Report) -> None:
        w = csv.writer(self.out, lineterminator="\n")
        w.writerow(COLUMNS)
        for f in self.ctx.shown(report.findings):
            w.writerow(
                [
                    _cell(v)
                    for v in (
                        f.target,
                        f.id,
                        f.severity.value,
                        f.base_severity.value,
                        f.title,
                        f.deadline_id or "",
                        f.deadline_date.isoformat() if f.deadline_date else "",
                        "" if f.days_until is None else f.days_until,
                        "" if f.deadline_verified is None else str(f.deadline_verified).lower(),
                        f.deadline_source_url or "",
                        f.remediation,
                        f.owner or "",
                        ";".join(f.tags),
                        str(f.passed).lower(),
                        f.rule or "",
                        f.runbook or "",
                    )
                ]
            )
