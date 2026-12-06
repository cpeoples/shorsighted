"""SARIF 2.1.0 for GitHub code scanning."""

from __future__ import annotations

import hashlib
import json
import re

from shorsighted import __version__
from shorsighted.checks.base import all_checks
from shorsighted.models import Remediation, Report, ScoredFinding, Severity
from shorsighted.report.registry import BaseReporter, deadline_label, register

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/cpeoples/shorsighted"

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub maps properties.security-severity to critical/high/medium/low.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _fingerprint(f: ScoredFinding) -> str:
    return hashlib.sha256(f"{f.id}|{f.target}|{f.title}".encode()).hexdigest()[:32]


def _help_text(summary: str, guides: list[tuple[str, Remediation]]) -> str:
    parts = [summary]
    for rule, e in guides:
        lines = [f"{rule}: {e.title}"]
        if e.why:
            lines.append(e.why)
        lines += [f"{i}. {s}" for i, s in enumerate(e.steps, 1)]
        lines += [f"{name}: {snip}" for name, snip in e.snippets.items()]
        if e.runbook:
            lines.append(f"Runbook: {e.runbook}")
        lines += list(e.references)
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def _help_markdown(summary: str, guides: list[tuple[str, Remediation]]) -> str:
    parts = [summary]
    for rule, e in guides:
        md = [f"### `{rule}`: {e.title}"]
        if e.why:
            md.append(e.why)
        if e.steps:
            md.append("\n".join(f"{i}. {s}" for i, s in enumerate(e.steps, 1)))
        for name, snip in e.snippets.items():
            fence = "`" * max(3, max((len(r) for r in re.findall(r"`+", snip)), default=0) + 1)
            md.append(f"{name}:\n\n{fence}\n{snip}\n{fence}")
        if e.runbook:
            md.append(f"Runbook: <{e.runbook}>")
        if e.references:
            md.append("\n".join(f"- <{r}>" for r in e.references))
        parts.append("\n\n".join(md))
    return "\n\n".join(parts)


@register("sarif")
class SarifReporter(BaseReporter):
    name = "sarif"

    def finish(self, report: Report) -> None:
        checks = all_checks()
        used = sorted({f.id for f in report.findings if not f.passed})
        by_check: dict[str, list[str]] = {}
        for f in report.findings:
            if not f.passed and f.rule and f.rule in report.remediations:
                by_check.setdefault(f.id, [])
                if f.rule not in by_check[f.id]:
                    by_check[f.id].append(f.rule)
        rules = []
        for rid in used:
            info = checks.get(rid)
            summary = info.summary if info else rid
            guides = [(r, report.remediations[r]) for r in by_check.get(rid, [])]
            rules.append(
                {
                    "id": rid,
                    "name": rid.replace("-", ""),
                    "shortDescription": {"text": info.title if info else rid},
                    "fullDescription": {"text": summary},
                    "helpUri": f"{INFO_URI}/blob/main/docs/checks/{rid}.md",
                    "help": {
                        "text": _help_text(summary, guides),
                        "markdown": _help_markdown(summary, guides),
                    },
                    "properties": {"tags": ["security", "cryptography", "post-quantum"]},
                }
            )
        index = {r["id"]: i for i, r in enumerate(rules)}
        uri = self.ctx.input_uri or "shorsighted.yaml"
        results = []
        for f in report.findings:
            if f.passed:
                continue
            text = f"{f.target}: {f.title}"
            dl = deadline_label(self.ctx, f)
            if dl:
                text += f" [deadline: {dl}]"
            text += f". Remediation: {f.remediation}"
            if f.runbook:
                text += f" Runbook: {f.runbook}"
            results.append(
                {
                    "ruleId": f.id,
                    "ruleIndex": index[f.id],
                    "level": LEVEL[f.severity],
                    "message": {"text": text},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": 1},
                            },
                            "logicalLocations": [{"name": f.target, "kind": "resource"}],
                        }
                    ],
                    "partialFingerprints": {"shorsighted/v1": _fingerprint(f)},
                    "properties": {
                        "security-severity": SECURITY_SEVERITY[f.severity],
                        "severity": f.severity.value,
                        "rule": f.rule,
                        "runbook": f.runbook,
                        "target": f.target,
                        "deadline_id": f.deadline_id,
                        "deadline_date": f.deadline_date.isoformat() if f.deadline_date else None,
                        "days_until": f.days_until,
                        "deadline_verified": f.deadline_verified,
                        "deadline_source_url": f.deadline_source_url,
                        "tags": f.tags,
                        "owner": f.owner,
                    },
                }
            )
        doc = {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ShorSighted",
                            "version": __version__,
                            "semanticVersion": __version__,
                            "informationUri": INFO_URI,
                            "rules": rules,
                        }
                    },
                    "results": results,
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "endTimeUtc": report.generated_at.isoformat().replace("+00:00", "Z"),
                        }
                    ],
                    "properties": {"trust_store": report.trust_store, "totals": report.totals},
                }
            ],
        }
        json.dump(doc, self.out, indent=2)
        self.out.write("\n")
