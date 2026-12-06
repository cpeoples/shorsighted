"""De-duplicate targets on (host, port, sni), merging tags and provenance."""

from __future__ import annotations

from collections.abc import Iterable

from shorsighted.models import Target


def merge_into(base: Target, other: Target) -> None:
    base.tags = list(dict.fromkeys([*base.tags, *other.tags]))
    base.provenance = list(dict.fromkeys([*base.provenance, *other.provenance]))
    base.resources = list(dict.fromkeys([*base.resources, *other.resources]))
    if base.owner is None:
        base.owner = other.owner
    # Only skip probing if every source says so (e.g. internal-only).
    if base.probe_skipped and not other.probe_skipped:
        base.probe_skipped = None


def dedupe(targets: Iterable[Target]) -> list[Target]:
    seen: dict[tuple[str, int, str], Target] = {}
    for t in targets:
        existing = seen.get(t.key)
        if existing is None:
            seen[t.key] = t.model_copy(deep=True)
        else:
            merge_into(existing, t)
    return list(seen.values())
