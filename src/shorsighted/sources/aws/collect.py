"""Run every requested collector for every account and region, isolating failures."""

from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from shorsighted.sources.aws import ALL_SERVICES
from shorsighted.sources.aws.acm import collect_acm
from shorsighted.sources.aws.apigw import collect_apigw
from shorsighted.sources.aws.cloudfront import collect_cloudfront
from shorsighted.sources.aws.ec2 import collect_ec2
from shorsighted.sources.aws.elb import collect_classic, collect_elbv2
from shorsighted.sources.aws.route53 import alias_kind, collect_route53
from shorsighted.sources.aws.session import (
    ACCESS_DENIED,
    Account,
    ReadOnlyViolation,
    SessionFactory,
    accounts,
    client,
    default_factory,
    error_code,
)
from shorsighted.sources.cloud.collect import select_services
from shorsighted.sources.errors import SourceError
from shorsighted.sources.inventory import Inventory

__all__ = ["ALL_SERVICES", "AwsOptions", "collect", "link_aliases"]

Collector = Callable[[Account, str], Inventory]
# Per-region steps: (service, warning label, collector).
REGIONAL_STEPS: tuple[tuple[str, str, Collector], ...] = (
    ("elb", "elbv2", collect_elbv2),
    ("elb", "elb (classic)", collect_classic),
    ("apigw", "apigateway", collect_apigw),
    ("acm", "acm", collect_acm),
    ("ec2", "ec2", collect_ec2),
)


@dataclass
class AwsOptions:
    profiles: list[str | None] = field(default_factory=lambda: [None])
    regions: list[str] = field(default_factory=list)
    services: Collection[str] | None = None  # default: all
    assume_role: str | None = None
    accounts_file: Path | None = None
    include_private: bool = False
    factory: SessionFactory = default_factory


def _safe(inv: Inventory, label: str, fn: Callable[..., Inventory], *args: Any) -> None:
    """Run one collector; access-denied/throttling/etc. become warnings, never crashes."""
    try:
        inv.extend(fn(*args))
    except ReadOnlyViolation:
        raise
    except ClientError as exc:
        code = error_code(exc)
        why = "access denied" if code in ACCESS_DENIED else code
        inv.warnings.append(
            f"{label}: {why}; skipped ({exc.response.get('Error', {}).get('Message', '')})".strip()
        )
    except BotoCoreError as exc:
        inv.warnings.append(f"{label}: {type(exc).__name__}: {exc}; skipped")


def _regions(acct: Account, opts: AwsOptions, inv: Inventory) -> list[str]:
    """Regions to scan for this account.

    Explicit regions (accounts file, then --regions) win. ``all`` or nothing
    means every region enabled for the account, not just the profile's default.
    """
    wanted = acct.regions or opts.regions
    if wanted and "all" not in wanted:
        return list(dict.fromkeys(wanted))
    fallback = acct.session.region_name or "us-east-1"
    try:
        ec2 = client(acct.session, "ec2", fallback)
        found = sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
    except (ClientError, BotoCoreError) as exc:
        inv.warnings.append(
            f"[{acct.account_id or acct.label}] ec2:DescribeRegions failed ({error_code(exc)}); "
            f"scanning only {fallback}. Pass --regions to choose regions explicitly."
        )
        return [fallback]
    return found or [fallback]


def _cloudfront_cert_regions(inv: Inventory, scanned: set[str]) -> set[str]:
    """Regions holding ACM certificates CloudFront uses that we haven't scanned.

    CloudFront only accepts ACM certificates from us-east-1 (or the partition's
    equivalent), so a scan of eu-west-1 alone would never see them.
    """
    out: set[str] = set()
    for f in inv.facts:
        arn = f.data.get("acm_certificate_arn") if f.kind == "cloudfront" else None
        if arn and arn.count(":") >= 5:
            region = arn.split(":")[3]
            if region and region not in scanned:
                out.add(region)
    return out


def collect(opts: AwsOptions) -> Inventory:
    services = select_services("AWS", opts.services, ALL_SERVICES)
    inv = Inventory()

    def account_failed(label: str, exc: ClientError | BotoCoreError) -> None:
        code = error_code(exc)
        why = "access denied" if code in ACCESS_DENIED else code
        detail = (
            exc.response.get("Error", {}).get("Message", "")
            if isinstance(exc, ClientError)
            else exc
        )
        inv.warnings.append(f"[{label}] accounts file: {why} ({detail}); account skipped")

    try:
        accts = list(
            accounts(
                opts.profiles, opts.assume_role, opts.accounts_file, opts.factory, account_failed
            )
        )
    except (ClientError, BotoCoreError) as exc:
        raise SourceError(f"AWS credentials: {error_code(exc)}: {exc}") from exc
    for acct in accts:
        who = acct.account_id or acct.label
        acct_inv = Inventory()
        if "route53" in services:
            _safe(acct_inv, f"[{who}] route53", collect_route53, acct, opts.include_private)
        if "cloudfront" in services:
            _safe(acct_inv, f"[{who}] cloudfront", collect_cloudfront, acct)
        regions = _regions(acct, opts, acct_inv)
        acct_inv.scope[who] = regions
        for region in regions:
            for service, label, fn in REGIONAL_STEPS:
                if service in services:
                    _safe(acct_inv, f"[{who} {region}] {label}", fn, acct, region)
        if "acm" in services:
            for region in sorted(_cloudfront_cert_regions(acct_inv, set(regions))):
                _safe(
                    acct_inv, f"[{who} {region}] acm (CloudFront certs)", collect_acm, acct, region
                )
                acct_inv.scope[who].append(region)
        inv.extend(acct_inv)
    link_aliases(inv)
    return inv


def link_aliases(inv: Inventory) -> None:
    """Resolve Route53 alias records to the owning ELB / CloudFront / API GW resource."""
    by_dns: dict[str, tuple[str, bool]] = {}
    for f in inv.facts:
        dns = str(f.data.get("dns_name") or f.data.get("domain_name") or "").lower()
        if not dns:
            continue
        # Listener facts carry the owning load balancer's ARN; point at that.
        # Classic ELB facts have none, so their own resource (the LB ARN) is used.
        owner = str(f.data.get("load_balancer_arn") or f.resource)
        by_dns.setdefault(dns.removeprefix("dualstack."), (owner, f.internal))
    for raw in inv.inputs:
        if raw.source != "aws:route53" or not raw.resource or not raw.resource.startswith("alias:"):
            continue
        dns = raw.resource.removeprefix("alias:").removeprefix("dualstack.")
        hit = by_dns.get(dns)
        kind = alias_kind(dns)
        if hit:
            raw.resource = hit[0]
            if hit[1]:
                raw.probe_skipped = "internal"
        elif kind:
            raw.resource = f"{kind}:{dns}"
