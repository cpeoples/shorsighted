"""Rich progress bar on stderr; automatically off when stderr isn't a TTY."""

from __future__ import annotations

import sys
from typing import TextIO

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from shorsighted.models import ProbeResult, ScoredFinding, TargetSummary


class ProgressSink:
    def __init__(
        self, total: int, enabled: bool, stream: TextIO | None = None, color: bool = True
    ) -> None:
        self.enabled = enabled and total > 0
        self._progress: Progress | None = None
        if self.enabled:
            console = Console(file=stream or sys.stderr, no_color=not color)
            self._progress = Progress(
                TextColumn("[bold]scanning"),
                BarColumn(),
                MofNCompleteColumn(),
                TextColumn("{task.fields[last]}"),
                TimeElapsedColumn(),
                console=console,
                transient=True,
            )
            self._task = self._progress.add_task("scan", total=total, last="")

    def __enter__(self) -> ProgressSink:
        if self._progress:
            self._progress.start()
        return self

    def __exit__(self, *exc: object) -> None:
        if self._progress:
            self._progress.stop()

    def target_done(
        self, probe: ProbeResult, summary: TargetSummary, findings: list[ScoredFinding]
    ) -> None:
        if self._progress:
            self._progress.update(self._task, advance=1, last=summary.target[:40])


def is_tty(stream: TextIO | None = None) -> bool:
    s = stream or sys.stderr
    try:
        return bool(s.isatty())
    except (AttributeError, ValueError):
        return False
