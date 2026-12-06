"""JSON (one versioned document) and JSONL (one line per target as it finishes)."""

from __future__ import annotations

import json
from typing import Any, TextIO

from shorsighted.models import SCHEMA_VERSION, ProbeResult, Report, ScoredFinding, TargetSummary
from shorsighted.report.registry import BaseReporter, ReportContext, register


def report_dict(report: Report) -> dict[str, Any]:
    doc = report.model_dump(mode="json")
    if not doc.get("probes"):
        doc.pop("probes", None)
    return doc


@register("json")
class JsonReporter(BaseReporter):
    name = "json"

    def finish(self, report: Report) -> None:
        json.dump(report_dict(report), self.out, indent=2, sort_keys=False, ensure_ascii=False)
        self.out.write("\n")


@register("jsonl")
class JsonlReporter(BaseReporter):
    """Streams ``{"type": "target", ...}`` lines, then one ``{"type": "summary"}`` line."""

    name = "jsonl"
    streaming = True

    def start(self, out: TextIO, ctx: ReportContext) -> None:
        super().start(out, ctx)
        self._streamed = 0  # per-target findings already written as "target" lines

    def target_done(
        self, probe: ProbeResult, summary: TargetSummary, findings: list[ScoredFinding]
    ) -> None:
        line = {
            "type": "target",
            "schema_version": SCHEMA_VERSION,
            "summary": summary.model_dump(mode="json"),
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        self._streamed += len(findings)
        self.out.write(json.dumps(line, ensure_ascii=False) + "\n")
        self.out.flush()

    def finish(self, report: Report) -> None:
        doc = report_dict(report)
        # Per-target findings were already streamed. If the run also retained
        # them (e.g. for --sarif-output) they lead report.findings, followed by
        # the run-level (config) findings; keep only the latter.
        if doc.pop("targets", None):
            doc["findings"] = doc["findings"][self._streamed :]
        tail = {"type": "summary", **doc}
        self.out.write(json.dumps(tail, ensure_ascii=False) + "\n")
        self.out.flush()
