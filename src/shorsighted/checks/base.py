"""Check protocol and registry.

Checks are pure: ``(ProbeResult, CheckContext) -> list[Finding]``. They do no
I/O and never read the clock; "now" arrives in the context from the engine.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.models import Finding, ProbeResult
from shorsighted.sources.inventory import Inventory


@dataclass(frozen=True)
class CheckContext:
    deadlines: DeadlineSet
    now: dt.datetime
    expiry_warn_days: int = 30


ProbeCheck = Callable[[ProbeResult, CheckContext], list[Finding]]
# Config checks read source inventories (cloud configs, MCP client configs).
ConfigCheck = Callable[[Inventory, CheckContext], list[Finding]]


@dataclass(frozen=True)
class CheckInfo:
    id: str
    title: str
    summary: str
    func: ProbeCheck | None = None
    config_func: ConfigCheck | None = None


_REGISTRY: dict[str, CheckInfo] = {}


def register(check_id: str, title: str, summary: str) -> Callable[[ProbeCheck], ProbeCheck]:
    def deco(func: ProbeCheck) -> ProbeCheck:
        _REGISTRY[check_id] = CheckInfo(check_id, title, summary, func)
        return func

    return deco


def register_config(
    check_id: str, title: str, summary: str
) -> Callable[[ConfigCheck], ConfigCheck]:
    def deco(func: ConfigCheck) -> ConfigCheck:
        _REGISTRY[check_id] = CheckInfo(check_id, title, summary, config_func=func)
        return func

    return deco


def all_checks() -> dict[str, CheckInfo]:
    _load_builtin()
    return dict(_REGISTRY)


def probe_checks() -> list[CheckInfo]:
    """Probe checks in id order, so output never depends on import order."""
    return sorted((c for c in all_checks().values() if c.func is not None), key=lambda c: c.id)


def run_probe_checks(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    findings: list[Finding] = []
    for info in probe_checks():
        assert info.func is not None
        for f in info.func(result, ctx):
            if not f.tags:
                f.tags = list(result.target.tags)
            if f.owner is None:
                f.owner = result.target.owner
            findings.append(f)
    return findings


def run_config_checks(inventories: Iterable[Inventory], ctx: CheckContext) -> list[Finding]:
    checks = sorted(
        (c for c in all_checks().values() if c.config_func is not None), key=lambda c: c.id
    )
    return [f for inv in inventories for c in checks for f in c.config_func(inv, ctx)]  # type: ignore[misc]


_loaded = False


def _load_builtin() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    from shorsighted.checks import (  # noqa: F401
        aws_config,
        chain,
        cloud_config,
        kex,
        lifetime,
        mcp_config,
        ssh,
        tls,
    )
