"""Severity escalation, A-F grading, summaries and --fail-on."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Iterable, Sequence

from shorsighted.engine import clock
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.models import (
    Deadline,
    Finding,
    ProbeResult,
    ProbeStatus,
    ScoredFinding,
    Severity,
    TargetSummary,
)

DEFAULT_THRESHOLDS: tuple[int, ...] = (180, 90, 30)


def escalate(
    base: Severity,
    deadline: Deadline,
    days_until: int,
    thresholds: Sequence[int] = DEFAULT_THRESHOLDS,
) -> Severity:
    """Escalate severity as a deadline approaches. Never lowers ``base``.

    * On or after the deadline (``days_until <= 0``): ``severity_after``.
    * Otherwise start from ``severity_before`` and bump one level for every
      threshold that ``days_until`` is at or under, capped at ``severity_after``.
    """
    if days_until <= 0:
        return Severity.max(base, deadline.severity_after)
    start = Severity.max(base, deadline.severity_before)
    steps = sum(1 for t in thresholds if days_until <= t)
    return start.bump(steps, cap=deadline.severity_after)


def score_finding(
    finding: Finding,
    deadlines: DeadlineSet,
    today: dt.date | None = None,
    thresholds: Sequence[int] = DEFAULT_THRESHOLDS,
) -> ScoredFinding:
    """Attach the finding's deadline and escalate its severity (passes keep theirs).

    ``max_severity`` caps escalation, never the finding's own severity.
    """
    today = today or clock.today()
    deadline = deadlines.attach(finding, today)
    fields = finding.model_dump()
    fields["base_severity"] = finding.severity
    if deadline is None:
        return ScoredFinding(**fields)
    days = (deadline.date - today).days
    fields.update(
        deadline_id=deadline.id,
        deadline_date=deadline.date,
        days_until=days,
        deadline_verified=deadline.verified,
        deadline_source_url=deadline.source_url,
    )
    if not finding.passed:
        severity = escalate(finding.severity, deadline, days, thresholds)
        if finding.max_severity is not None and severity.rank > finding.max_severity.rank:
            severity = Severity.max(finding.severity, finding.max_severity)
        fields["severity"] = severity
    return ScoredFinding(**fields)


def counts_for_fail(finding: ScoredFinding, include_unverified: bool) -> bool:
    if finding.passed:
        return False
    return not (finding.deadline_verified is False and not include_unverified)


def should_fail(
    findings: Iterable[ScoredFinding], fail_on: str, include_unverified: bool = False
) -> bool:
    if fail_on == "none":
        return False
    threshold = Severity(fail_on)
    return any(
        f.severity.rank >= threshold.rank and counts_for_fail(f, include_unverified)
        for f in findings
    )


GRADE_BY_SEVERITY = {
    Severity.CRITICAL: "F",
    Severity.HIGH: "D",
    Severity.MEDIUM: "C",
    Severity.LOW: "B",
    Severity.INFO: "A",
}


def grade(findings: Sequence[ScoredFinding]) -> str:
    worst = [f.severity for f in findings if not f.passed]
    if not worst:
        return "A"
    return GRADE_BY_SEVERITY[Severity.max(*worst)]


def summarize_target(
    probe: ProbeResult, findings: Sequence[ScoredFinding], today: dt.date
) -> TargetSummary:
    counts = Counter(f.severity.value for f in findings if not f.passed)
    status: str
    if probe.status == ProbeStatus.SKIPPED:
        status = "skipped"
    elif probe.status == ProbeStatus.TIMEOUT:
        status = "timeout"
    elif probe.status in (ProbeStatus.DNS_ERROR, ProbeStatus.TLS_ERROR):
        status = "error"
    elif any(f.severity.rank > Severity.INFO.rank and not f.passed for f in findings):
        status = "fail"
    else:
        status = "pass"
    upcoming = [
        f
        for f in findings
        if f.deadline_date is not None and f.deadline_date >= today and not f.passed
    ]
    nearest = min(upcoming, key=lambda f: (f.deadline_date, f.deadline_id or ""), default=None)
    has_probe_findings = bool(findings) and probe.status in (ProbeStatus.OK, ProbeStatus.SKIPPED)
    return TargetSummary(
        target=probe.target.display,
        status=status,
        grade=grade(findings) if has_probe_findings or status in ("pass", "fail") else "-",
        counts=dict(counts),
        nearest_deadline=nearest.deadline_id if nearest else None,
        nearest_deadline_date=nearest.deadline_date if nearest else None,
        nearest_deadline_days=nearest.days_until if nearest else None,
        tags=probe.target.tags,
        owner=probe.target.owner,
        duration_ms=probe.duration_ms,
        error=probe.error,
    )
