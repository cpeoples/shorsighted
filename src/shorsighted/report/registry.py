"""Reporter plugins, registered by format name.

A new format is a module that calls :func:`register` and is imported by ``_load``.
"""

from __future__ import annotations

import importlib
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Protocol, TextIO

from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.engine.remediations import Catalog
from shorsighted.models import ProbeResult, Report, ScoredFinding, Severity, TargetSummary

# Column order for per-severity counts, most severe first.
SEVERITIES = tuple(s.value for s in sorted(Severity, key=lambda s: s.rank, reverse=True))


@dataclass
class ReportContext:
    deadlines: DeadlineSet
    color: bool = True
    width: int | None = None
    input_uri: str | None = None  # file the targets came from (SARIF locations)
    show_passed: bool = False
    remediations: Catalog = field(default_factory=Catalog.bundled)

    def shown(self, findings: Iterable[ScoredFinding]) -> list[ScoredFinding]:
        """Findings a reporter lists: passes only with --show-passed."""
        return [f for f in findings if self.show_passed or not f.passed]

    def by_target(self, findings: Iterable[ScoredFinding]) -> dict[str, list[ScoredFinding]]:
        groups: dict[str, list[ScoredFinding]] = defaultdict(list)
        for f in self.shown(findings):
            groups[f.target].append(f)
        return groups


class Reporter(Protocol):
    name: str
    streaming: bool

    def start(self, out: TextIO, ctx: ReportContext) -> None: ...

    def target_done(
        self, probe: ProbeResult, summary: TargetSummary, findings: list[ScoredFinding]
    ) -> None: ...

    def finish(self, report: Report) -> None: ...


class BaseReporter:
    """Non-streaming reporters render everything in :meth:`finish`."""

    name = "base"
    streaming = False

    def start(self, out: TextIO, ctx: ReportContext) -> None:
        self.out = out
        self.ctx = ctx

    def target_done(
        self, probe: ProbeResult, summary: TargetSummary, findings: list[ScoredFinding]
    ) -> None:
        return None

    def finish(self, report: Report) -> None:
        raise NotImplementedError


_REGISTRY: dict[str, Callable[[], Reporter]] = {}
_BUILTIN = ("table", "json", "sarif", "csv", "markdown", "html")  # json.py also registers jsonl

# Deadline source links rendered as hyperlinks (markdown, html) must match this.
SAFE_URL = re.compile(r"https?://[^\s()<>\[\]`|\\\"']+", re.IGNORECASE)

# --output extensions that pick a format when --format is not given.
BY_SUFFIX = {
    ".json": "json",
    ".jsonl": "jsonl",
    ".sarif": "sarif",
    ".csv": "csv",
    ".md": "markdown",
    ".markdown": "markdown",
    ".html": "html",
    ".htm": "html",
}


def register(name: str) -> Callable[[type], type]:
    def deco(cls: type) -> type:
        _REGISTRY[name] = cls
        return cls

    return deco


def _load() -> None:
    for mod in _BUILTIN:
        importlib.import_module(f"shorsighted.report.{mod}")


def formats() -> list[str]:
    _load()
    return sorted(_REGISTRY)


def get(name: str) -> Reporter:
    _load()
    try:
        return _REGISTRY[name]()
    except KeyError as exc:
        raise ValueError(f"unknown format {name!r}; choose from {', '.join(formats())}") from exc


def deadline_label(ctx: ReportContext, f: ScoredFinding) -> str:
    if not f.deadline_id:
        return ""
    d = ctx.deadlines.get(f.deadline_id)
    label = d.label if d else f.deadline_id
    if f.deadline_date is not None and f.days_until is not None:
        when = f"in {f.days_until}d" if f.days_until >= 0 else f"{-f.days_until}d ago"
        return f"{label} {f.deadline_date} ({when})"
    return label
