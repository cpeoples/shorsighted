"""Targets given as positional arguments or ``--domains a,b,c``."""

from __future__ import annotations

from collections.abc import Sequence

from shorsighted.models import RawInput
from shorsighted.sources.files import Parsed, ParseIssue
from shorsighted.targets.normalize import NormalizeError, display_target, normalize


def from_args(values: Sequence[str], domains: Sequence[str] = ()) -> Parsed:
    out = Parsed()
    items: list[tuple[str, str]] = [(v, f"arg[{i}]") for i, v in enumerate(values, start=1)]
    for d in domains:
        items += [(part.strip(), "--domains") for part in d.split(",") if part.strip()]
    for value, loc in items:
        raw = RawInput(value=value, source="arg", location=loc)
        try:
            normalize(raw)
        except NormalizeError as exc:
            out.issues.append(ParseIssue(f"{loc} {display_target(value)!r}", str(exc)))
            continue
        out.inputs.append(raw)
    return out
