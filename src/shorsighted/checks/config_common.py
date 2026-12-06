"""Finding construction and parsing shared by SSD-AWS-CONFIG and SSD-CLOUD-CONFIG."""

from __future__ import annotations

import datetime as dt
from typing import Any

from shorsighted.checks.base import CheckContext
from shorsighted.models import Finding, Severity
from shorsighted.sources.inventory import Fact

# Used only in remediation text, when a deadline isn't loaded (e.g. the user
# replaced the bundled deadlines file). deadlines.yaml is the source of truth.
_FALLBACK_DATES = {
    "cabf-lifetime-100d": dt.date(2027, 3, 15),
    "cabf-lifetime-47d": dt.date(2029, 3, 15),
    "chrome-p256-ca-distrust": dt.date(2027, 3, 15),
}


def deadline_date(ctx: CheckContext, deadline_id: str) -> dt.date:
    """The date of a deadline in effect for this run, or its bundled date if it isn't loaded."""
    deadline = ctx.deadlines.get(deadline_id)
    return deadline.date if deadline else _FALLBACK_DATES[deadline_id]


def parse_expiry(value: Any) -> dt.datetime | None:
    """A certificate ``not_after`` as an aware datetime; None if missing or unparseable.

    Accepts ISO 8601 with a ``Z`` suffix (GCP, Azure) and naive timestamps (taken as UTC).
    """
    if not value:
        return None
    try:
        expiry = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return expiry if expiry.tzinfo else expiry.replace(tzinfo=dt.UTC)


def allows_legacy_tls(version: Any) -> bool:
    """True for a TLS 1.0/1.1 minimum in any provider spelling (TLS1_0, TLSv1_1, TLS_1_0, 1.0)."""
    s = str(version or "").upper().replace("TLSV", "").replace("TLS", "").replace(".", "_")
    return s.strip("_") in ("1_0", "10", "1_1", "11")


def config_finding(
    check_id: str,
    fact: Fact,
    severity: Severity,
    title: str,
    remediation: str,
    *,
    cloud: str,
    scope: str,
    **kw: Any,
) -> Finding:
    """A finding about one cloud resource fact.

    ``scope`` names the account level (``account``, ``subscription``, ``project``);
    it keys the evidence and forms the ``<cloud>:<scope>:<id>`` tag.
    """
    evidence = {"resource": fact.resource, scope: fact.account, "region": fact.region, **fact.data}
    if fact.internal:
        evidence["probe_skipped"] = "internal"
    tags = [
        tag
        for tag in (
            f"{cloud}:{scope}:{fact.account}" if fact.account else "",
            f"{cloud}:region:{fact.region}" if fact.region else "",
        )
        if tag
    ]
    return Finding(
        id=check_id,
        severity=severity,
        target=fact.name or fact.resource,
        title=title,
        evidence=evidence,
        remediation=remediation,
        tags=tags,
        **kw,
    )
