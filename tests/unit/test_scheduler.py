"""Scheduler limits, failure isolation, rate limiting, resume, and the 10k streaming run."""

from __future__ import annotations

import asyncio
import os
import tracemalloc
from collections import defaultdict
from pathlib import Path

import pytest

from shorsighted.engine import clock
from shorsighted.models import KexStatus, ProbeResult, ProbeStatus, Target
from shorsighted.pipeline import Scan, ScanOptions
from shorsighted.probe.scheduler import Gate, ResumeState, Scheduler
from shorsighted.probe.truststore import TrustStore
from tests.fixtures.builders import stub_probe
from tests.fixtures.certs import NOW


@pytest.fixture(autouse=True)
def frozen_clock():  # type: ignore[no-untyped-def]
    clock.set_clock(lambda: NOW)
    yield
    clock.set_clock(None)


def targets(n: int, hosts: int | None = None) -> list[Target]:
    return [
        Target(host=f"h{i % (hosts or n)}.example", port=443 + i // (hosts or n)) for i in range(n)
    ]


async def test_global_and_per_host_limits() -> None:
    in_flight: dict[str, int] = defaultdict(int)
    peak: dict[str, int] = defaultdict(int)
    ip_flight: dict[str, int] = defaultdict(int)
    ip_peak: dict[str, int] = defaultdict(int)

    async def probe(t: Target, gate: Gate) -> ProbeResult:
        in_flight[t.host] += 1
        peak[t.host] = max(peak[t.host], in_flight[t.host])
        ip = "192.0.2.1"  # every host shares one IP
        async with gate(ip):
            ip_flight[ip] += 1
            ip_peak[ip] = max(ip_peak[ip], ip_flight[ip])
            await asyncio.sleep(0.005)
            ip_flight[ip] -= 1
        in_flight[t.host] -= 1
        return ProbeResult(target=t)

    s = Scheduler(probe, concurrency=8, per_host=2, per_ip=3)
    got: list[ProbeResult] = []
    stats = await s.run(targets(60, hosts=4), got.append)
    assert len(got) == 60 and stats.finished == 60
    assert stats.max_in_flight <= 8
    assert max(peak.values()) <= 2
    assert ip_peak["192.0.2.1"] <= 3
    assert not s.hosts._sems and not s.ips._sems  # limiters cleaned up


async def test_failure_isolation() -> None:
    async def probe(t: Target, gate: Gate) -> ProbeResult:
        if t.host == "h3.example":
            raise RuntimeError("boom")
        return ProbeResult(target=t)

    got: list[ProbeResult] = []
    await Scheduler(probe, concurrency=4).run(targets(10), got.append)
    assert len(got) == 10
    bad = [r for r in got if r.status != ProbeStatus.OK]
    assert len(bad) == 1 and "boom" in (bad[0].error or "")


async def test_rate_limit_spaces_probe_starts() -> None:
    fake_now = 1000.0
    real_sleep = asyncio.sleep

    async def fake_sleep(delay: float) -> None:
        nonlocal fake_now
        fake_now += delay
        await real_sleep(0)

    starts: list[float] = []

    async def probe(t: Target, gate: Gate) -> ProbeResult:
        starts.append(fake_now)
        return ProbeResult(target=t)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(asyncio.get_running_loop(), "time", lambda: fake_now)
        mp.setattr(asyncio, "sleep", fake_sleep)
        await Scheduler(probe, concurrency=10, rate=50).run(targets(11), lambda r: None)
    assert starts == pytest.approx([1000.0 + 0.02 * i for i in range(11)])


def test_resume_state(tmp_path: Path) -> None:
    path = tmp_path / "state.jsonl"
    st = ResumeState(path)
    t1, t2 = targets(2)
    st.mark(ProbeResult(target=t1))
    st.close()
    with path.open("a") as fh:
        fh.write('{"key": "torn')  # crash mid-write
    st2 = ResumeState(path)
    assert st2.is_done(t1) and not st2.is_done(t2)
    st2.close()


def make_scan(**kw: object) -> Scan:
    return Scan(ScanOptions(**kw), trust=TrustStore("test", []))  # type: ignore[arg-type]


async def test_scan_fail_on_and_resume(tmp_path: Path) -> None:
    ts = targets(5)
    report, failed = await make_scan(fail_on="high").run(ts, probe=stub_probe())
    assert failed and report.totals["fail"] == 5
    report, failed = await make_scan(fail_on="critical").run(ts, probe=stub_probe())
    assert not failed
    report, failed = await make_scan(fail_on="high").run(ts, probe=stub_probe(KexStatus.PQ_HYBRID))
    assert not failed and report.totals["pass"] == 5

    state = tmp_path / "resume.jsonl"
    await make_scan(resume=state).run(ts[:3], probe=stub_probe())
    report, _ = await make_scan(resume=state).run(ts, probe=stub_probe())
    assert len(report.targets) == 2
    assert any("skipped 3" in w for w in report.warnings)


async def test_streaming_does_not_retain() -> None:
    seen: list[str] = []

    class Sink:
        def target_done(self, probe, summary, findings):  # type: ignore[no-untyped-def]
            seen.append(summary.target)

    report, _ = await make_scan().run(targets(20), sinks=[Sink()], retain=False, probe=stub_probe())
    assert len(seen) == 20
    assert report.targets == [] and report.findings == []
    assert sum(report.totals.values()) == 20 and report.severity_counts["high"] == 20


@pytest.mark.perf
async def test_10k_synthetic_targets_flat_memory() -> None:
    ts = targets(10_000, hosts=2_000)
    count = 0

    class Sink:
        def target_done(self, probe, summary, findings):  # type: ignore[no-untyped-def]
            nonlocal count
            count += 1

    tracemalloc.start()
    scan = make_scan(concurrency=200, per_host=2)
    report, _ = await scan.run(ts, sinks=[Sink()], retain=False, probe=stub_probe())
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert count == 10_000 and sum(report.totals.values()) == 10_000
    assert report.targets == [] and report.findings == []
    assert peak < 200 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_resume_journal_is_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "scan.state.json"
    ResumeState(path).close()
    assert path.stat().st_mode & 0o777 == 0o600
