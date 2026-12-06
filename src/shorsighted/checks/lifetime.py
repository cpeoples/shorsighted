"""SSD-LIFE: certificate lifetime and expiry versus deadlines."""

from __future__ import annotations

import datetime as dt
import ipaddress
import math

from shorsighted.checks.base import CheckContext, register
from shorsighted.models import CertInfo, DeadlineCategory, Finding, ProbeResult, Severity

CHECK_ID = "SSD-LIFE"

# Short-lived certs are renewed with weeks to spare (certbot: 30 of 90 days), so the
# expiry warning starts when under a sixth of the lifetime remains, bounded to at
# least 7 days and at most --expiry-days.
_WARN_LIFETIME_FRACTION = 6
_MIN_WARN_DAYS = 7


def days_left(not_after: dt.datetime, now: dt.datetime) -> float:
    """Days until ``not_after``; negative once it has passed."""
    return (not_after - now).total_seconds() / 86400


def validity_days(c: CertInfo) -> int:
    """Validity period in days as the CA/B Forum BRs count it.

    The period is inclusive of both notBefore and notAfter, and any part of a
    day counts as a whole day (TLS BR 6.3.2 / 1.6.4 "Validity Period").
    """
    seconds = (c.not_after - c.not_before).total_seconds() + 1
    return math.ceil(seconds / 86400)


def hostname_matches(name: str, sans: list[str]) -> bool:
    name = name.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        ip = None
    for san in sans:
        s = san.lower().rstrip(".")
        if ip is not None:
            try:
                if ipaddress.ip_address(s) == ip:
                    return True
            except ValueError:
                continue
            continue
        if s == name:
            return True
        # A wildcard covers exactly one left-most label.
        if (
            s.startswith("*.")
            and "." in name
            and name.split(".", 1)[1] == s[2:]
            and name.split(".", 1)[0]
        ):
            return True
    return False


def _leaf_evidence(c: CertInfo, **extra: object) -> dict[str, object]:
    out: dict[str, object] = {
        "subject": c.subject,
        "issuer": c.issuer,
        "not_before": c.not_before.isoformat(),
        "not_after": c.not_after.isoformat(),
        "validity_days": validity_days(c),
        "sha256": c.sha256,
    }
    out.update(extra)
    return out


@register(
    CHECK_ID,
    "Certificate lifetime and expiry",
    "Compares the leaf's lifetime and expiry to the CA/B Forum schedule and distrust dates.",
)
def check_lifetime(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    if not result.chain:
        return []
    target = result.target.display
    leaf = result.chain[0]
    now = ctx.now
    days = validity_days(leaf)
    findings: list[Finding] = []

    warn_days = min(
        ctx.expiry_warn_days, max(_MIN_WARN_DAYS, math.ceil(days / _WARN_LIFETIME_FRACTION))
    )
    remaining = days_left(leaf.not_after, now)
    if remaining < 0:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="life.expired",
                severity=Severity.CRITICAL,
                target=target,
                title=f"Certificate expired on {leaf.not_after.date()}",
                evidence=_leaf_evidence(leaf),
                remediation="Renew the certificate now and automate renewal (ACME).",
            )
        )
    elif remaining <= warn_days:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="life.expiring",
                severity=Severity.HIGH,
                target=target,
                title=f"Certificate expires in {int(remaining)} days ({leaf.not_after.date()})",
                detail=(
                    f"Less than {warn_days} days remain on a {days}-day certificate; automated "
                    "renewal would normally have replaced it by now."
                ),
                evidence=_leaf_evidence(leaf, days_remaining=int(remaining), warn_days=warn_days),
                remediation="Renew now; check that automated renewal is working.",
            )
        )
    if leaf.not_before > now:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="life.not-yet-valid",
                severity=Severity.HIGH,
                target=target,
                title=f"Certificate not valid until {leaf.not_before.date()}",
                evidence=_leaf_evidence(leaf),
                remediation="Check the server clock and the certificate's notBefore date.",
            )
        )

    name = result.target.server_name
    if leaf.san and not hostname_matches(name, leaf.san):
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="life.hostname-mismatch",
                severity=Severity.HIGH,
                target=target,
                title=f"Certificate does not cover {name}",
                evidence=_leaf_evidence(leaf, san=leaf.san, server_name=name),
                remediation="Serve a certificate whose subjectAltName includes this hostname.",
            )
        )
    elif result.hostname_match is False and not leaf.san:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="life.no-san",
                severity=Severity.HIGH,
                target=target,
                title=f"Certificate has no subjectAltName for {name}",
                evidence=_leaf_evidence(leaf, server_name=name),
                remediation="Reissue with the hostname in subjectAltName.",
            )
        )

    # The Baseline Requirements bind publicly trusted CAs only, so private chains skip the schedule.
    public = result.chain_anchored is not False
    schedule = ctx.deadlines.by_category(DeadlineCategory.LEAF_LIFETIME) if public else []
    in_force = [d for d in schedule if d.date <= leaf.not_before.date()]
    if in_force:
        rule = max(in_force, key=lambda d: d.date)
        limit = int(rule.rule.get("max_validity_days", 0))
        if limit and days > limit:
            findings.append(
                Finding(
                    id=CHECK_ID,
                    rule="life.over-max-lifetime",
                    severity=Severity.HIGH,
                    target=target,
                    title=f"Leaf lifetime {days} days exceeds the {limit}-day maximum in force at issuance",
                    detail=(
                        f"Issued {leaf.not_before.date()}, after {rule.label} took effect on "
                        f"{rule.date}. Publicly trusted CAs cannot issue this; it is likely from "
                        "a private CA or will be rejected by browsers."
                    ),
                    evidence=_leaf_evidence(leaf, max_validity_days=limit),
                    deadline_id=rule.id,
                    remediation=f"Reissue with a lifetime of at most {limit} days.",
                )
            )
    upcoming = [d for d in schedule if d.date > now.date()]
    if upcoming:
        nxt = min(upcoming, key=lambda d: d.date)
        limit = int(nxt.rule.get("max_validity_days", 0))
        if limit and days > limit:
            findings.append(
                Finding(
                    id=CHECK_ID,
                    rule="life.next-max-lifetime",
                    severity=Severity.LOW,
                    # Nothing breaks on this date; the CA just issues shorter certificates.
                    max_severity=Severity.LOW,
                    target=target,
                    title=f"Renewals after {nxt.date} must be at most {limit} days (current: {days})",
                    detail=(
                        f"{nxt.label}: certificates issued on or after {nxt.date} can be valid for "
                        f"at most {limit} days. Your CA enforces this at issuance; the deployed "
                        "certificate keeps working, but manual renewal processes will not keep up."
                    ),
                    evidence=_leaf_evidence(leaf, next_max_validity_days=limit),
                    deadline_id=nxt.id,
                    remediation="Automate issuance and renewal (ACME or ACM) before the limit drops.",
                )
            )

    return findings
