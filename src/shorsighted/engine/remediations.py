"""Remediation catalog: bundled guidance per rule id, plus user overrides.

The bundled ``data/remediations.yaml`` describes every rule a check can emit
(kind, how-to steps, config snippets, references). A user file can override or
extend entries, e.g. to point at an internal runbook or replace the fix text
with an organisation-specific instruction:

    remediations:
      kex.classical-only:
        remediation: Follow the PQ TLS rollout runbook; open a ticket in NETOPS.
        runbook: https://wiki.example.com/pq-tls
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from shorsighted.engine.deadlines import read_text
from shorsighted.models import Kind, Remediation, ScoredFinding, check_urls

__all__ = ["Catalog", "Kind", "Override", "Remediation", "RemediationError"]


class RemediationError(Exception):
    """Unreadable or invalid remediation file (exit code 2)."""


_RULE = re.compile(r"[a-z0-9]+(\.[a-z0-9]+(-[a-z0-9]+)*)+$")


class Override(BaseModel):
    """A user entry: any field may be given; lists are appended, the rest replace."""

    model_config = ConfigDict(extra="forbid")

    kind: Kind | None = None
    title: str | None = None
    why: str | None = None
    steps: list[str] | None = None
    snippets: dict[str, str] | None = None
    references: list[str] = Field(default_factory=list)
    remediation: str | None = None
    runbook: str | None = None
    replace: bool = False  # replace steps/snippets/references instead of extending

    @field_validator("references")
    @classmethod
    def _refs(cls, v: list[str]) -> list[str]:
        return check_urls(v)

    @field_validator("runbook")
    @classmethod
    def _runbook(cls, v: str | None) -> str | None:
        if v is not None:
            check_urls([v])
        return v


def _load_yaml(text: str, origin: str) -> dict[str, Any]:
    try:
        raw: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RemediationError(f"{origin}: invalid YAML: {exc}") from exc
    if raw is None:
        return {}
    if isinstance(raw, dict) and set(raw) == {"remediations"}:
        raw = raw["remediations"] or {}
    if not isinstance(raw, dict):
        raise RemediationError(f"{origin}: expected a mapping of rule id to remediation")
    bad = [k for k in raw if not isinstance(k, str) or not _RULE.match(k)]
    if bad:
        raise RemediationError(f"{origin}: invalid rule id(s) {', '.join(map(repr, bad))}")
    return raw


def parse_catalog(text: str, origin: str = "<string>") -> dict[str, Remediation]:
    raw = _load_yaml(text, origin)
    try:
        return {k: Remediation.model_validate(v) for k, v in raw.items()}
    except ValidationError as exc:
        raise RemediationError(f"{origin}: {exc}") from exc


def parse_overrides(text: str, origin: str = "<string>") -> dict[str, Override]:
    raw = _load_yaml(text, origin)
    try:
        return {k: Override.model_validate(v or {}) for k, v in raw.items()}
    except ValidationError as exc:
        raise RemediationError(f"{origin}: {exc}") from exc


def _merge(base: Remediation, o: Override) -> Remediation:
    if o.replace:
        steps = tuple(o.steps or ())
        snippets = dict(o.snippets or {})
        refs = tuple(o.references)
    else:
        steps = base.steps + tuple(o.steps or ())
        snippets = {**base.snippets, **(o.snippets or {})}
        refs = base.references + tuple(r for r in o.references if r not in base.references)
    return base.model_copy(
        update={
            "kind": o.kind or base.kind,
            "title": o.title or base.title,
            "why": base.why if o.why is None else o.why,
            "steps": steps,
            "snippets": snippets,
            "references": refs,
            "remediation": o.remediation or base.remediation,
            "runbook": o.runbook or base.runbook,
        }
    )


class Catalog:
    def __init__(self, entries: dict[str, Remediation]) -> None:
        self.entries = entries

    @classmethod
    def bundled(cls) -> Catalog:
        text = (
            resources.files("shorsighted.data")
            .joinpath("remediations.yaml")
            .read_text(encoding="utf-8")
        )
        return cls(parse_catalog(text, "bundled remediations.yaml"))

    @classmethod
    def load(cls, path: Path | None = None) -> Catalog:
        cat = cls.bundled()
        if path is not None:
            try:
                text = read_text(path)
            except OSError as exc:
                raise RemediationError(
                    f"cannot read remediations file {path}: {exc.strerror or exc}"
                ) from exc
            except UnicodeDecodeError as exc:
                raise RemediationError(
                    f"remediations file {path}: not valid UTF-8 ({exc})"
                ) from exc
            cat = cat.with_overrides(parse_overrides(text, path.name))
        return cat

    def with_overrides(self, overrides: dict[str, Override]) -> Catalog:
        unknown = sorted(set(overrides) - set(self.entries))
        if unknown:
            raise RemediationError(
                f"unknown rule id(s) {', '.join(unknown)} (list them with `shorsighted explain --rules`)"
            )
        merged = dict(self.entries)
        for rule, o in overrides.items():
            merged[rule] = _merge(merged[rule], o)
        return Catalog(merged)

    def get(self, rule: str | None) -> Remediation | None:
        return self.entries.get(rule) if rule else None

    def kind(self, f: ScoredFinding) -> Kind:
        if f.passed:
            return Kind.PASS
        entry = self.get(f.rule)
        return entry.kind if entry else Kind.FIX

    def apply(self, findings: Iterable[ScoredFinding]) -> None:
        """Apply user-level text overrides so every output format carries them."""
        for f in findings:
            entry = self.get(f.rule)
            if entry is None:
                continue
            if entry.remediation:
                f.remediation = entry.remediation
            if entry.runbook:
                f.runbook = entry.runbook
