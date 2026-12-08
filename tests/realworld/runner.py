"""Run ShorSighted and the oracle side by side over many targets."""

from __future__ import annotations

import asyncio
import concurrent.futures as cf
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from shorsighted.checks.ssh import MLKEM_KEX, SNTRUP_KEX
from shorsighted.models import (
    ProbeResult,
    ProbeStatus,
    RawInput,
    Report,
    ScoredFinding,
    Severity,
)
from shorsighted.pipeline import Scan, ScanOptions
from shorsighted.probe.interception import detect as detect_interception
from shorsighted.targets.normalize import normalize
from tests.realworld import oracle as O
from tests.realworld.compare import Disagreement, compare, observe

TARGETS_DIR = Path(__file__).with_name("targets")


@dataclass
class Entry:
    target: str
    group: str
    why: str = ""


@dataclass
class Outcome:
    entry: Entry
    display: str
    probe: ProbeResult | None
    disagreements: list[Disagreement] = field(default_factory=list)
    flaky: list[Disagreement] = field(default_factory=list)  # seen once, gone on retry
    limits: list[str] = field(default_factory=list)
    unreachable: bool = False


def load_groups(path: Path = TARGETS_DIR) -> dict[str, list[dict[str, Any]]]:
    """Category -> entries. A directory holds one list per file, named for its
    category; a single file maps categories to lists."""
    if path.is_dir():
        return {
            p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) or []
            for p in sorted(path.glob("*.yaml"))
        }
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def load_entries(path: Path = TARGETS_DIR) -> list[Entry]:
    out = [
        Entry(str(item["target"]), group, item.get("why", ""))
        for group, items in load_groups(path).items()
        for item in items or []
    ]
    extra = os.environ.get("SHORSIGHTED_REALWORLD_TARGETS")
    if extra:
        p = Path(extra)
        if p.is_dir() or p.suffix in (".yaml", ".yml"):
            out += load_entries(p)
        else:
            for line in p.read_text().splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    out.append(Entry(line, "extra"))
    return out


async def _scan(values: list[str]) -> tuple[list[ProbeResult], Report]:
    targets = [t for v in values for t in normalize(RawInput(value=v))]
    opts = ScanOptions(
        include_probes=True,
        ipv4=True,
        ipv6=os.environ.get("SHORSIGHTED_REALWORLD_IPV6") == "1",
        concurrency=16,
        per_ip=1,  # shared hosts (badssl.com) reset connections under load
        timeout=float(os.environ.get("SHORSIGHTED_REALWORLD_TIMEOUT", "10")),
    )
    report, _ = await Scan(opts).run(targets)
    return report.probes, report


RETRY_DELAY = float(os.environ.get("SHORSIGHTED_REALWORLD_RETRY_DELAY", "60"))


def run(
    entries: list[Entry], workers: int = 12, retry_delay: float = RETRY_DELAY
) -> tuple[list[Outcome], Report]:
    probes, report = asyncio.run(_scan([e.target for e in entries]))
    by_raw = _index(entries, probes)
    with cf.ThreadPoolExecutor(workers) as ex:
        observed = dict(zip(by_raw, ex.map(lambda k: _observe(by_raw[k]), by_raw), strict=True))

    outcomes: list[Outcome] = []
    for e in entries:
        p = by_raw.get(e.target)
        if p is None:
            outcomes.append(Outcome(e, e.target, None, unreachable=True))
            continue
        o = observed[e.target]
        outcomes.append(
            Outcome(
                e,
                p.target.display,
                p,
                compare(p, o) if o else [],
                limits=list(o.limits) if o else [],
                unreachable=o is None or not o.reachable,
            )
        )

    # Retry anything that disagreed, once, on both sides: a real bug reproduces.
    # The wait gives a server that throttled the runner time to recover.
    retry = [oc for oc in outcomes if oc.disagreements]
    if retry:
        time.sleep(retry_delay)
        again, _ = asyncio.run(_scan([oc.entry.target for oc in retry]))
        again_by = _index([oc.entry for oc in retry], again)
        for oc in retry:
            p2 = again_by.get(oc.entry.target)
            o2 = _observe(p2) if p2 else None
            if p2 is None or o2 is None or not o2.reachable or p2.status != ProbeStatus.OK:
                # The retry measured nothing, so it can't clear the first result.
                continue
            still = {d.what for d in compare(p2, o2)}
            oc.flaky = [d for d in oc.disagreements if d.what not in still]
            oc.disagreements = [d for d in oc.disagreements if d.what in still]
    return outcomes, report


def _index(entries: list[Entry], probes: list[ProbeResult]) -> dict[str, ProbeResult]:
    """Map each entry's raw value to its probe (normalize may rename the display)."""
    by_display = {p.target.display: p for p in probes}
    out: dict[str, ProbeResult] = {}
    for e in entries:
        for t in normalize(RawInput(value=e.target)):
            if t.display in by_display:
                out[e.target] = by_display[t.display]
                break
    return out


def _observe(p: ProbeResult) -> O.Oracle | None:
    try:
        return observe(p)
    except Exception as exc:  # an oracle crash must not hide the other results
        # Not "reachable": with no oracle verdict, compare() would find nothing
        # and the target would be published as agreeing.
        o = O.Oracle(reachable=False)
        o.limits.append(f"{ORACLE_CRASHED}: {type(exc).__name__}: {exc}")
        return o


ORACLE_CRASHED = "oracle crashed"

SSH_PQ_KEX = MLKEM_KEX | SNTRUP_KEX
RESULTS = ("agree", "disagree", "unreachable", "intercepted")


def _verdict(p: ProbeResult | None) -> tuple[str, str]:
    """(key-exchange status, negotiated group) as the published summary shows it."""
    if p is None:
        return "-", ""
    if p.ssh:
        offered = {a for s in p.ssh for a in s.kex_algorithms}
        if not offered:
            return "-", ""
        pq = sorted(offered & SSH_PQ_KEX)
        return ("pq_hybrid", pq[0]) if pq else ("classical_only", "")
    if p.kex:
        k = p.kex[0]
        return k.status.value, k.group_name or ""
    return "-", ""


def _grade_rules(findings: list[ScoredFinding]) -> list[str]:
    """Rules at the worst severity, i.e. the ones that set the grade.

    Info findings never lower a grade (A means "nothing above info"), so an
    A has no driving rules.
    """
    graded = [f for f in findings if f.severity.rank > Severity.INFO.rank]
    if not graded:
        return []
    worst = Severity.max(*(f.severity for f in graded))
    return sorted({f.rule or f.id for f in graded if f.severity == worst})


def _grade_deadline(findings: list[ScoredFinding]) -> str | None:
    """Earliest deadline among the findings that set the grade, as YYYY-MM-DD."""
    graded = [f for f in findings if f.severity.rank > Severity.INFO.rank]
    if not graded:
        return None
    worst = Severity.max(*(f.severity for f in graded))
    dates = [f.deadline_date for f in graded if f.severity == worst and f.deadline_date]
    return min(dates).isoformat() if dates else None


def summarize(outcomes: list[Outcome], report: Report) -> dict[str, Any]:
    """A small, publishable record of one run (the docs site renders it)."""
    grades = {s.target: s.grade for s in report.targets}
    failing: dict[str, list[ScoredFinding]] = {}
    for f in report.findings:
        if not f.passed:
            failing.setdefault(f.target, []).append(f)
    rows = []
    for oc in outcomes:
        status, group = _verdict(oc.probe)
        # Behind a TLS-inspecting proxy both tools see the proxy, so "agree" says
        # nothing about the real server; publish it as not measured instead.
        proxy = detect_interception(oc.probe) if oc.probe else None
        if oc.disagreements:
            result = "disagree"
        elif oc.unreachable:
            result = "unreachable"
        elif proxy:
            result, status, group = "intercepted", "-", ""
        else:
            result = "agree"
        rows.append(
            {
                "target": oc.entry.target,
                "category": oc.entry.group,
                "why": oc.entry.why,
                "grade": "-" if proxy else grades.get(oc.display, "-"),
                # The rules at the worst severity: they alone set the grade.
                "grade_rules": [] if proxy else _grade_rules(failing.get(oc.display, [])),
                "grade_deadline": None if proxy else _grade_deadline(failing.get(oc.display, [])),
                "kex": status,
                "group": group,
                "result": result,
                "notes": [str(d) for d in oc.disagreements]
                + [f"flaky: {d}" for d in oc.flaky]
                + ([oc.probe.error] if oc.unreachable and oc.probe and oc.probe.error else [])
                + [lim for lim in oc.limits if lim.startswith(ORACLE_CRASHED)]
                + ([f"TLS interception by {proxy[0]}"] if proxy else []),
            }
        )
    counts = {r: sum(row["result"] == r for row in rows) for r in RESULTS}
    return {
        "generated_at": report.generated_at.isoformat(timespec="seconds"),
        "tool_version": report.tool_version,
        "oracles": O.describe(),
        "probed_from": os.environ.get("SHORSIGHTED_REALWORLD_FROM", "a maintainer's machine"),
        "totals": {"targets": len(rows), **counts, "flaky": sum(bool(oc.flaky) for oc in outcomes)},
        "targets": rows,
    }
