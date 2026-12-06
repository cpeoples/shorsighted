"""Exit codes, target collection and output files shared by the CLI commands."""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from shorsighted.models import RawInput, Target
from shorsighted.sources.files import Parsed, ParseIssue
from shorsighted.targets.dedupe import dedupe
from shorsighted.targets.normalize import NormalizeError, display_target, normalize

WARN_TARGETS = 5_000
HARD_TARGETS = 50_000

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_CRASH = 0, 1, 2, 3


class UsageError(Exception):
    """Bad input or configuration: exit code 2."""


@dataclass
class Collected:
    targets: list[Target] = field(default_factory=list)
    issues: list[ParseIssue] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def build_targets(
    parsed: Parsed,
    ports: Sequence[int],
    strict: bool,
    max_targets: int | None,
    yes: bool,
    extra: Sequence[RawInput] = (),
) -> Collected:
    out = Collected(issues=list(parsed.issues))
    if strict and out.issues:
        raise UsageError("invalid input (--strict):\n  " + "\n  ".join(map(str, out.issues)))
    targets: list[Target] = []
    for raw in [*parsed.inputs, *extra]:
        try:
            targets += normalize(raw, ports)
        except NormalizeError as exc:  # pragma: no cover - validated by sources
            out.issues.append(ParseIssue(raw.location or display_target(raw.value), str(exc)))
    out.targets = dedupe(targets)
    n = len(out.targets)
    limit = max_targets if max_targets is not None else (None if yes else HARD_TARGETS)
    if limit is not None and n > limit:
        if max_targets is not None:
            raise UsageError(f"{n} targets exceeds --max-targets {max_targets}")
        raise UsageError(
            f"{n} targets is more than {HARD_TARGETS:,}; pass --yes or --max-targets N to continue"
        )
    if n > WARN_TARGETS:
        out.warnings.append(f"scanning {n:,} targets; this may take a while")
    for issue in out.issues:
        out.warnings.append(f"skipped invalid target: {issue}")
    return out


def color_enabled(no_color: bool) -> bool:
    return not no_color and "NO_COLOR" not in os.environ


def open_output(path: Path | None, flag: str = "--output") -> TextIO:
    if path is None:
        return sys.stdout
    try:
        return path.open("w", encoding="utf-8", newline="\n")
    except OSError as exc:
        raise UsageError(f"cannot write {flag} {path}: {exc.strerror or exc}") from exc
