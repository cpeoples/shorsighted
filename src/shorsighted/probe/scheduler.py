"""Async scheduler: global concurrency, per-host and per-IP limits, --rate, --resume.

Targets are pulled lazily by a fixed pool of workers, and each result is handed
to ``on_result`` as soon as it finishes, so memory stays flat for huge runs
(nothing is retained unless the caller keeps it).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from shorsighted.models import ProbeResult, ProbeStatus, Target

Gate = Callable[[str], contextlib.AbstractAsyncContextManager[None]]


class AddressRefused(Exception):
    """Raised by a gate that will not let the probe connect to this address."""


ProbeFn = Callable[[Target, Gate], Awaitable[ProbeResult]]
ResultFn = Callable[[ProbeResult], None]


class _KeyedLimiter:
    """Lazily created semaphores per key, dropped when idle."""

    def __init__(self, limit: int) -> None:
        self.limit = max(1, limit)
        self._sems: dict[str, asyncio.Semaphore] = {}
        self._users: dict[str, int] = {}

    @contextlib.asynccontextmanager
    async def hold(self, key: str) -> AsyncIterator[None]:
        sem = self._sems.get(key)
        if sem is None:
            sem = self._sems[key] = asyncio.Semaphore(self.limit)
        self._users[key] = self._users.get(key, 0) + 1
        try:
            async with sem:
                yield
        finally:
            self._users[key] -= 1
            if self._users[key] == 0:
                del self._users[key]
                self._sems.pop(key, None)


class _RateLimiter:
    def __init__(self, rate: float | None) -> None:
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if not self.interval:
            return
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            if self._next > now:
                await asyncio.sleep(self._next - now)
                now = self._next
            self._next = max(now, self._next) + self.interval


@dataclass
class SchedulerStats:
    started: int = 0
    finished: int = 0
    max_in_flight: int = 0
    in_flight: int = 0


class Scheduler:
    def __init__(
        self,
        probe: ProbeFn,
        concurrency: int = 20,
        per_host: int = 2,
        per_ip: int = 2,
        rate: float | None = None,
    ) -> None:
        self.probe = probe
        self.concurrency = max(1, concurrency)
        self.hosts = _KeyedLimiter(per_host)
        self.ips = _KeyedLimiter(per_ip)
        self.rate = _RateLimiter(rate)
        self.stats = SchedulerStats()

    def gate(self, ip: str) -> contextlib.AbstractAsyncContextManager[None]:
        return self.ips.hold(ip)

    async def _one(self, target: Target) -> ProbeResult:
        await self.rate.wait()
        async with self.hosts.hold(target.host):
            self.stats.started += 1
            self.stats.in_flight += 1
            self.stats.max_in_flight = max(self.stats.max_in_flight, self.stats.in_flight)
            try:
                return await self.probe(target, self.gate)
            except AddressRefused as exc:
                return ProbeResult(
                    target=target,
                    status=ProbeStatus.SKIPPED,
                    error=f"refused by scan policy: {exc}",
                )
            except Exception as exc:  # failure isolation
                return ProbeResult(
                    target=target,
                    status=ProbeStatus.TLS_ERROR,
                    error=f"{type(exc).__name__}: {exc}",
                )
            finally:
                self.stats.in_flight -= 1
                self.stats.finished += 1

    async def run(self, targets: Iterable[Target], on_result: ResultFn) -> SchedulerStats:
        # Workers share one iterator; next() never awaits, so no lock is needed.
        it = iter(targets)

        async def worker() -> None:
            for target in it:
                on_result(await self._one(target))

        workers = [asyncio.create_task(worker()) for _ in range(self.concurrency)]
        try:
            await asyncio.gather(*workers)
        finally:
            # If one worker fails (on_result raised), stop the rest instead of leaving them running.
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
        return self.stats


def target_key(t: Target) -> str:
    return json.dumps([t.protocol, *t.key])


class ResumeState:
    """Completed-target journal (JSON Lines), appended as each target finishes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.done: set[str] = set()
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue  # tolerate a torn final line after a crash
                if isinstance(rec, dict) and "key" in rec:
                    self.done.add(str(rec["key"]))
        # Owner-only: the journal lists every host scanned.
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._fh = os.fdopen(fd, "a", encoding="utf-8", newline="\n")

    def is_done(self, t: Target) -> bool:
        return target_key(t) in self.done

    def mark(self, result: ProbeResult) -> None:
        key = target_key(result.target)
        self.done.add(key)
        self._fh.write(json.dumps({"key": key, "status": result.status.value}) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()
