"""Load, validate and merge deadline data, and match findings to deadlines."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import TypeAdapter, ValidationError

from shorsighted.models import Deadline, DeadlineCategory, DeadlineKind, Finding


class DeadlineError(Exception):
    """Raised for unreadable or invalid deadline files (exit code 2)."""


_ADAPTER = TypeAdapter(list[Deadline])


def read_text(path: Path) -> str:
    """Read UTF-8 text, tolerating a BOM and CRLF line endings."""
    text = path.read_bytes().decode("utf-8-sig")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def parse_deadlines(text: str, origin: str = "<string>") -> list[Deadline]:
    try:
        raw: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise DeadlineError(f"{origin}: invalid YAML: {exc}") from exc
    if raw is None:
        return []
    if isinstance(raw, dict) and "deadlines" in raw:
        raw = raw["deadlines"]
    if not isinstance(raw, list):
        raise DeadlineError(f"{origin}: expected a list of deadlines")
    try:
        deadlines = _ADAPTER.validate_python(raw)
    except ValidationError as exc:
        raise DeadlineError(f"{origin}: invalid deadline entry: {exc}") from exc
    seen: set[str] = set()
    for d in deadlines:
        if d.id in seen:
            raise DeadlineError(f"{origin}: duplicate deadline id {d.id!r}")
        seen.add(d.id)
    return deadlines


def load_bundled() -> list[Deadline]:
    text = (
        resources.files("shorsighted.data").joinpath("deadlines.yaml").read_text(encoding="utf-8")
    )
    return parse_deadlines(text, "bundled deadlines.yaml")


def load_file(path: Path) -> list[Deadline]:
    try:
        text = read_text(path)
    except OSError as exc:
        raise DeadlineError(f"cannot read deadlines file {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise DeadlineError(f"deadlines file {path}: not valid UTF-8 ({exc})") from exc
    return parse_deadlines(text, str(path))


def merge(base: list[Deadline], override: list[Deadline]) -> list[Deadline]:
    """Override entries replace bundled entries with the same id; new ids are appended."""
    by_id = {d.id: d for d in base}
    order = [d.id for d in base]
    for d in override:
        if d.id not in by_id:
            order.append(d.id)
        by_id[d.id] = d
    return [by_id[i] for i in order]


class DeadlineSet:
    """An immutable view of the deadlines in effect for one run."""

    def __init__(self, deadlines: list[Deadline], sources: list[str] | None = None) -> None:
        self._items = sorted(deadlines, key=lambda d: (d.date, d.id))
        self._by_id = {d.id: d for d in self._items}
        self.sources = sources or []

    @classmethod
    def load(cls, override: Path | None = None, replace: bool = False) -> DeadlineSet:
        if override is None:
            return cls(load_bundled(), ["bundled"])
        user = load_file(override)
        if replace:
            return cls(user, [str(override)])
        return cls(merge(load_bundled(), user), ["bundled", str(override)])

    def __iter__(self) -> Iterator[Deadline]:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def get(self, deadline_id: str) -> Deadline | None:
        return self._by_id.get(deadline_id)

    def by_category(self, category: DeadlineCategory) -> list[Deadline]:
        return [
            d for d in self._items if d.applies_to == category and d.kind == DeadlineKind.DEADLINE
        ]

    def matching_ca_key(
        self, key_type: str, curve: str | None, key_size: int | None
    ) -> list[Deadline]:
        return [
            d
            for d in self.by_category(DeadlineCategory.CA_KEY_ALGO)
            if rule_matches_key(d.rule, key_type, curve, key_size)
        ]

    def nearest(
        self, category: DeadlineCategory, on: dt.date, evidence: dict[str, Any] | None = None
    ) -> Deadline | None:
        """Nearest upcoming (or most recently passed) deadline in a category.

        Verified deadlines win over unverified ones at the same distance.
        """
        candidates = [
            d for d in self.by_category(category) if rule_matches_evidence(d.rule, evidence or {})
        ]
        if not candidates:
            return None
        upcoming = [d for d in candidates if d.date >= on]
        if upcoming:
            return min(upcoming, key=lambda d: (d.date, not d.verified, d.id))
        return max(candidates, key=lambda d: (d.date, d.verified, d.id))

    def attach(self, finding: Finding, on: dt.date) -> Deadline | None:
        """The finding's explicit ``deadline_id`` if loaded, else the nearest in its category."""
        if finding.deadline_id and (pinned := self.get(finding.deadline_id)):
            return pinned
        if finding.applies_to is None:
            return None
        return self.nearest(finding.applies_to, on, finding.evidence)


def rule_matches_key(
    rule: dict[str, Any], key_type: str, curve: str | None, key_size: int | None
) -> bool:
    if "key_type" in rule and str(rule["key_type"]).lower() != key_type.lower():
        return False
    if "curve" in rule and (curve or "").lower() != str(rule["curve"]).lower():
        return False
    return not (
        "max_key_size" in rule and (key_size is None or key_size > int(rule["max_key_size"]))
    )


def rule_matches_evidence(rule: dict[str, Any], evidence: dict[str, Any]) -> bool:
    """``requires: tls13`` deadlines only attach to findings whose evidence says TLS 1.3 is missing."""
    requires = rule.get("requires")
    if requires == "tls13":
        return evidence.get("tls13") is False
    return True


def issuance_cutoffs(deadline: Deadline) -> dict[int, dt.date]:
    """Map each certificate lifetime to the last safe issuance date before a distrust date.

    A certificate with an N-day lifetime issued on or after ``date - N`` days
    is still valid on the distrust date, so it stops working mid-life.
    """
    lifetimes = deadline.rule.get("cutoff_lifetimes_days") or []
    return {int(n): deadline.date - dt.timedelta(days=int(n)) for n in lifetimes}
