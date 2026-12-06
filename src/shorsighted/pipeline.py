"""One scan run: schedule probes, run checks, score, stream to reporters."""

from __future__ import annotations

import heapq
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from shorsighted import __version__
from shorsighted.checks.base import CheckContext, run_probe_checks
from shorsighted.engine import clock
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.engine.remediations import Catalog
from shorsighted.engine.scoring import (
    DEFAULT_THRESHOLDS,
    score_finding,
    should_fail,
    summarize_target,
)
from shorsighted.models import (
    TOTAL_KEYS,
    Finding,
    ProbeResult,
    ProbeStatus,
    Report,
    ScoredFinding,
    Severity,
    Target,
    TargetSummary,
)
from shorsighted.probe import interception
from shorsighted.probe.resolve import ResolveOptions
from shorsighted.probe.scheduler import Gate, ProbeFn, ResumeState, Scheduler
from shorsighted.probe.target import TargetProbeConfig, probe_target
from shorsighted.probe.truststore import TrustStore, load_trust_store


class ResumeError(Exception):
    """The --resume state file cannot be read or appended to."""


def _open_resume(path: Path) -> ResumeState:
    try:
        return ResumeState(path)
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        raise ResumeError(f"cannot use --resume {path}: {reason}") from exc


@dataclass
class ScanOptions:
    concurrency: int = 20
    per_host: int = 2
    per_ip: int = 2
    rate: float | None = None
    timeout: float = 5.0
    resolver: str | None = None
    ipv4: bool = True
    ipv6: bool = True
    trust_store: str = "bundled"
    ca_bundle: Path | None = None
    deadlines: Path | None = None
    replace_deadlines: bool = False
    remediations: Path | None = None
    expiry_warn_days: int = 30
    thresholds: Sequence[int] = DEFAULT_THRESHOLDS
    fail_on: str = "none"
    include_unverified: bool = False
    include_probes: bool = False
    check_legacy_versions: bool = True
    max_ips: int = 16
    resume: Path | None = None


class TargetSink(Protocol):
    """Receives each target's results as soon as they're scored (for jsonl/progress)."""

    def target_done(
        self, probe: ProbeResult, summary: TargetSummary, findings: list[ScoredFinding]
    ) -> None: ...


@dataclass
class Accumulator:
    retain: bool = True
    keep_probes: bool = False
    fail_on: str = "none"
    include_unverified: bool = False
    summaries: list[TargetSummary] = field(default_factory=list)
    findings: list[ScoredFinding] = field(default_factory=list)
    probes: list[ProbeResult] = field(default_factory=list)
    totals: Counter[str] = field(default_factory=Counter)
    severities: Counter[str] = field(default_factory=Counter)
    slowest: list[tuple[float, str]] = field(default_factory=list)
    dns_failures: list[str] = field(default_factory=list)
    tls_failures: list[str] = field(default_factory=list)
    rules: set[str] = field(default_factory=set)  # non-passing rules seen (even unretained)
    failed: bool = False

    def add(
        self, probe: ProbeResult, summary: TargetSummary, findings: list[ScoredFinding]
    ) -> None:
        self.totals[summary.status] += 1
        self._count(findings)
        if probe.status != ProbeStatus.SKIPPED:
            heapq.heappush(self.slowest, (probe.duration_ms, probe.target.display))
            if len(self.slowest) > 5:
                heapq.heappop(self.slowest)
        if probe.status == ProbeStatus.DNS_ERROR:
            self.dns_failures.append(probe.target.display)
        elif probe.status in (ProbeStatus.TLS_ERROR, ProbeStatus.TIMEOUT):
            self.tls_failures.append(probe.target.display)
        if self.retain:
            self.summaries.append(summary)
            self.findings.extend(findings)
            if self.keep_probes:
                self.probes.append(probe)

    def add_extra(self, findings: list[ScoredFinding]) -> None:
        """Findings not tied to a probe (cloud config checks); always kept, listed last."""
        self._count(findings)
        self.findings.extend(findings)

    def _count(self, findings: list[ScoredFinding]) -> None:
        for f in findings:
            if not f.passed:
                self.severities[f.severity.value] += 1
                if f.rule:
                    self.rules.add(f.rule)
        self.failed = self.failed or should_fail(findings, self.fail_on, self.include_unverified)

    def sort_like(self, targets: Sequence[Target]) -> None:
        """Probes finish in network order; report in input order so a scan is reproducible."""
        order = {t.display: i for i, t in enumerate(targets)}
        last = len(order)
        self.summaries.sort(key=lambda s: order.get(s.target, last))
        self.findings.sort(key=lambda f: order.get(f.target, last))
        self.probes.sort(key=lambda p: order.get(p.target.display, last))
        self.dns_failures.sort(key=lambda t: order.get(t, last))
        self.tls_failures.sort(key=lambda t: order.get(t, last))


class Scan:
    def __init__(
        self,
        opts: ScanOptions,
        trust: TrustStore | None = None,
        deadlines: DeadlineSet | None = None,
    ) -> None:
        self.opts = opts
        self.trust = trust or load_trust_store(opts.trust_store, opts.ca_bundle)
        self.deadlines = deadlines or DeadlineSet.load(opts.deadlines, opts.replace_deadlines)
        self.remediations = Catalog.load(opts.remediations)
        self.now = clock.now()
        self.ctx = CheckContext(self.deadlines, self.now, opts.expiry_warn_days)
        self.probe_cfg = TargetProbeConfig(
            timeout=opts.timeout,
            resolve=ResolveOptions(opts.resolver, opts.ipv4, opts.ipv6, opts.timeout),
            check_legacy_versions=opts.check_legacy_versions,
            max_ips=opts.max_ips,
        )

    async def default_probe(self, target: Target, gate: Gate) -> ProbeResult:
        return await probe_target(target, self.probe_cfg, self.trust, self.now, gate)

    def score(self, findings: Sequence[Finding]) -> list[ScoredFinding]:
        today = self.now.date()
        scored = [score_finding(f, self.deadlines, today, self.opts.thresholds) for f in findings]
        self.remediations.apply(scored)
        return scored

    def evaluate(
        self, probe: ProbeResult
    ) -> tuple[ProbeResult, TargetSummary, list[ScoredFinding]]:
        """Checks, scores and summary for one probe.

        Returns the probe as reported: behind a TLS-inspecting proxy it is a
        copy marked as an error, so failure lists, --include-probes and jsonl
        agree with the summary.
        """
        intercepted = interception.detect(probe) if probe.status == ProbeStatus.OK else None
        if intercepted is not None:
            product, issuer = intercepted
            msg = interception.message(product, probe.target.host)
            probe = probe.model_copy(update={"status": ProbeStatus.TLS_ERROR, "error": msg})
            findings = [
                Finding(
                    id="SSD-CHAIN",
                    rule="chain.intercepted",
                    severity=Severity.INFO,
                    target=probe.target.display,
                    title=f"Not measured: TLS interception by {product}",
                    detail=msg,
                    evidence={"interceptor": product, "issuer": issuer},
                    remediation="Scan from a network without TLS inspection, or bypass inspection for this host.",
                    tags=list(probe.target.tags),
                    owner=probe.target.owner,
                )
            ]
        else:
            findings = run_probe_checks(probe, self.ctx)
        scored = self.score(findings)
        return probe, summarize_target(probe, scored, self.now.date()), scored

    async def run(
        self,
        targets: Sequence[Target],
        sinks: Sequence[TargetSink] = (),
        retain: bool = True,
        probe: ProbeFn | None = None,
        extra_findings: Sequence[Finding] = (),
        warnings: Sequence[str] = (),
    ) -> tuple[Report, bool]:
        acc = Accumulator(
            retain=retain,
            keep_probes=self.opts.include_probes,
            fail_on=self.opts.fail_on,
            include_unverified=self.opts.include_unverified,
        )
        warn = list(warnings)
        state = _open_resume(self.opts.resume) if self.opts.resume else None
        try:
            todo = [t for t in targets if not (state and state.is_done(t))]
            if len(todo) < len(targets):
                skipped = len(targets) - len(todo)
                warn.append(f"--resume: skipped {skipped} target(s) already completed")

            def on_result(result: ProbeResult) -> None:
                result, summary, scored = self.evaluate(result)
                acc.add(result, summary, scored)
                if state:
                    state.mark(result)
                for s in sinks:
                    s.target_done(result, summary, scored)

            scheduler = Scheduler(
                probe or self.default_probe,
                self.opts.concurrency,
                self.opts.per_host,
                self.opts.per_ip,
                self.opts.rate,
            )
            await scheduler.run(todo, on_result)
        finally:
            if state:
                state.close()
        acc.sort_like(targets)
        acc.add_extra(self.score(extra_findings))
        return self._report(acc, warn), acc.failed

    def _report(self, acc: Accumulator, warnings: list[str]) -> Report:
        return Report(
            tool_version=__version__,
            generated_at=self.now,
            trust_store=self.trust.name,
            deadlines_source=self.deadlines.sources,
            targets=acc.summaries,
            findings=acc.findings,
            totals={**acc.totals, **{k: 0 for k in TOTAL_KEYS if k not in acc.totals}},
            severity_counts={
                s.value: acc.severities.get(s.value, 0) for s in reversed(list(Severity))
            },
            warnings=warnings,
            slowest=[
                {"target": t, "duration_ms": round(d, 1)}
                for d, t in sorted(acc.slowest, reverse=True)
            ],
            dns_failures=acc.dns_failures,
            tls_failures=acc.tls_failures,
            probes=acc.probes,
            remediations={
                r: e for r in sorted(acc.rules) if (e := self.remediations.get(r)) is not None
            },
        )
