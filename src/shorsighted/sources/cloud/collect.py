"""Service selection, failure isolation and RawInput shape shared by the cloud collectors."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from shorsighted.models import RawInput
from shorsighted.sources.cloud.http import CloudApiError
from shorsighted.sources.errors import SourceError
from shorsighted.sources.inventory import Inventory

DNS_PROBE_TYPES = frozenset({"A", "AAAA", "CNAME"})
SSH_PORT = 22


def select_services(
    cloud: str, requested: Iterable[str] | None, available: Iterable[str]
) -> set[str]:
    """The requested services (default: all), rejecting names the collector doesn't know."""
    known = set(available)
    services = set(requested or ()) or known
    unknown = services - known
    if unknown:
        raise SourceError(f"unknown {cloud} service(s): {', '.join(sorted(unknown))}")
    return services


def safe_step(
    inv: Inventory, label: str, denied: str, step: Callable[..., object], *args: Any
) -> None:
    """Run one collection step; API errors become warnings, never crashes.

    ``denied`` is the hint shown on 403s (which role is missing). An API or
    resource provider that isn't enabled means nothing of that kind exists, so
    it is skipped silently.
    """
    try:
        step(*args)
    except CloudApiError as exc:
        if exc.not_enabled:
            return
        why = f"access denied ({denied})" if exc.denied else str(exc)
        inv.warnings.append(f"{label}: {why}; skipped")


def add_input(
    inv: Inventory,
    cloud: str,
    scope: str,
    value: str,
    rid: str,
    location: str,
    kind: str,
    **kw: Any,
) -> None:
    """Queue a hostname/IP to probe; wildcard names only produce a warning.

    ``scope`` is the account-level tag suffix, e.g. ``subscription:<id>`` or
    ``project:<id>``.
    """
    value = value.strip().rstrip(".").lower()
    if not value:
        return
    if value.startswith("*"):
        inv.warnings.append(f"{cloud} {kind}: wildcard name {value} skipped (probe concrete hosts)")
        return
    inv.inputs.append(
        RawInput(
            value=value,
            source=f"{cloud}:{kind}",
            resource=rid,
            location=location,
            tags=[f"{cloud}:{scope}", f"{cloud}:{kind}"],
            **kw,
        )
    )


def covers_port(port_range: str, port: int) -> bool:
    """True if a rule's port spec ("22", "1-1024" or "*") includes ``port``."""
    if port_range == "*":
        return True
    lo, _, hi = port_range.partition("-")
    try:
        return int(lo) <= port <= int(hi or lo)
    except ValueError:
        return False
