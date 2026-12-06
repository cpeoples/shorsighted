"""SSD-AWS-CONFIG: AWS-side configuration (no network needed)."""

from __future__ import annotations

import re
from collections.abc import Callable
from functools import partial
from typing import Any

from shorsighted.checks.base import CheckContext, register_config
from shorsighted.checks.chain import MIN_RSA_BITS
from shorsighted.checks.config_common import (
    allows_legacy_tls,
    config_finding,
    deadline_date,
    parse_expiry,
)
from shorsighted.checks.lifetime import days_left
from shorsighted.models import DeadlineCategory, Finding, Severity
from shorsighted.sources.inventory import Fact, Inventory

CHECK_ID = "SSD-AWS-CONFIG"


LEGACY_CF_PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
_DATE_RE = re.compile(r"(\d{4})-(\d{2})$")
_ACM_RSA_RE = re.compile(r"RSA_(\d+)$")


def recommend_pq_policy(current: str | None, available: list[str]) -> str | None:
    """Pick a PQ policy from what DescribeSSLPolicies returned (newest first).

    Keeps FIPS-ness of the current policy, prefers TLS 1.2+1.3 ("TLS13-1-2") and
    the plain variant over Res/Ext/CNSA ones.
    """
    if not available:
        return None
    fips = bool(current and "FIPS" in current.upper())

    def score(name: str) -> tuple[int, int, int, str]:
        u = name.upper()
        m = _DATE_RE.search(name)
        date = int(m.group(1)) * 100 + int(m.group(2)) if m else 0
        plain = not any(x in u for x in ("-RES-", "-EXT", "CNSA"))
        return (int(("FIPS" in u) == fips), int("TLS13-1-2" in u), int(plain), f"{date:06d}{name}")

    return max(available, key=score)


def _finding(
    fact: Fact, rule: str, severity: Severity, title: str, remediation: str, **kw: Any
) -> Finding:
    return config_finding(
        CHECK_ID, fact, severity, title, remediation, cloud="aws", scope="account", rule=rule, **kw
    )


def _listener(
    fact: Fact, ctx: CheckContext, pq_by_region: dict[str | None, list[str]]
) -> list[Finding]:
    policy = fact.data.get("ssl_policy") or ""
    available = pq_by_region.get(fact.region, [])
    if policy and policy in available:
        return [
            _finding(
                fact,
                "aws.listener-pq",
                Severity.INFO,
                f"Listener uses post-quantum SSL policy {policy}",
                "None needed.",
                passed=True,
            )
        ]
    rec = recommend_pq_policy(policy, available)
    remediation = (
        f"Switch the listener to {rec} (post-quantum, from DescribeSSLPolicies)."
        if rec
        else "No PQ policy was returned by DescribeSSLPolicies in this region; "
        "check AWS docs for regional availability."
    )
    return [
        _finding(
            fact,
            "aws.listener-not-pq",
            Severity.HIGH,
            f"Listener SSL policy {policy or '(none)'} is not post-quantum",
            remediation,
            applies_to=DeadlineCategory.KEX,
            detail="AWS publishes post-quantum ELB policies (names contain -PQ-).",
        )
    ]


def _classic_elb(fact: Fact, ctx: CheckContext) -> list[Finding]:
    return [
        _finding(
            fact,
            "aws.classic-elb",
            Severity.HIGH,
            "Classic Load Balancer cannot negotiate post-quantum key exchange",
            "Migrate to an Application or Network Load Balancer with a PQ SSL policy.",
            applies_to=DeadlineCategory.KEX,
        )
    ]


def _cloudfront(fact: Fact, ctx: CheckContext) -> list[Finding]:
    minimum = fact.data.get("minimum_protocol_version")
    source = fact.data.get("certificate_source")
    out: list[Finding] = []
    # The default *.cloudfront.net certificate pins TLSv1, so only custom certificates can fix it.
    if minimum in LEGACY_CF_PROTOCOLS and source != "default":
        out.append(
            _finding(
                fact,
                "aws.cloudfront-legacy-tls",
                Severity.MEDIUM,
                f"CloudFront allows legacy TLS (minimum {minimum})",
                "Set the security policy to TLSv1.2_2021 or newer.",
            )
        )
    out.append(
        _finding(
            fact,
            "aws.cloudfront-info",
            Severity.INFO,
            f"CloudFront viewer certificate: {source}, minimum {minimum}",
            "Confirm the PQ verdict with the live SSD-KEX probe of its aliases.",
            passed=True,
        )
    )
    return out


def _apigw_domain(fact: Fact, ctx: CheckContext) -> list[Finding]:
    policy = str(fact.data.get("security_policy") or "")
    if allows_legacy_tls(policy):
        return [
            _finding(
                fact,
                "aws.apigw-legacy-tls",
                Severity.MEDIUM,
                f"API Gateway domain allows TLS 1.0 ({policy})",
                "Set the domain's security policy to TLS_1_2 or a newer policy.",
            )
        ]
    return [
        _finding(
            fact,
            "aws.apigw-info",
            Severity.INFO,
            f"API Gateway domain security policy {policy or 'unknown'}",
            "Confirm the PQ verdict with the live SSD-KEX probe.",
            passed=True,
        )
    ]


def _ec2_ssh(fact: Fact, ctx: CheckContext) -> list[Finding]:
    groups = ", ".join(fact.data.get("security_groups", []))
    return [
        _finding(
            fact,
            "aws.ssh-open",
            Severity.LOW if fact.data.get("public_addresses") else Severity.INFO,
            f"SSH (22) open to the internet via {groups}",
            "Restrict SSH to known ranges or use SSM Session Manager; SSD-SSH probes the PQ status.",
        )
    ]


def _route53_private(fact: Fact, ctx: CheckContext) -> list[Finding]:
    return [
        _finding(
            fact,
            "aws.private-zone",
            Severity.INFO,
            "Private hosted zone (config only, not probed)",
            "None; run ShorSighted from inside the VPC to probe these names.",
            passed=True,
        )
    ]


def _acm_certificate(fact: Fact, ctx: CheckContext) -> list[Finding]:
    d = fact.data
    out: list[Finding] = []
    in_use = bool(d.get("in_use_by"))
    if d.get("type") == "IMPORTED":
        out.append(
            _finding(
                fact,
                "aws.acm-imported",
                Severity.HIGH if in_use else Severity.MEDIUM,
                "Imported ACM certificate does not auto-renew",
                "Replace with an ACM-issued certificate (auto-renews) or automate re-import; "
                f"lifetimes drop to 100 days on {deadline_date(ctx, 'cabf-lifetime-100d')}.",
                deadline_id="cabf-lifetime-100d",
            )
        )
    expiry = parse_expiry(d.get("not_after"))
    if expiry:
        days = days_left(expiry, ctx.now)
        if days < 0:
            out.append(
                _finding(
                    fact,
                    "aws.acm-expired",
                    Severity.CRITICAL if in_use else Severity.MEDIUM,
                    f"ACM certificate expired {expiry.date()}",
                    "Renew or replace it now.",
                )
            )
        elif days <= ctx.expiry_warn_days:
            out.append(
                _finding(
                    fact,
                    "aws.acm-expiring",
                    Severity.HIGH if in_use else Severity.LOW,
                    f"ACM certificate expires in {int(days)} days",
                    "Check renewal status / DNS validation.",
                )
            )
    if d.get("type") == "AMAZON_ISSUED" and d.get("renewal_eligibility") == "INELIGIBLE" and in_use:
        out.append(
            _finding(
                fact,
                "aws.acm-not-eligible",
                Severity.MEDIUM,
                "In-use ACM certificate is not eligible for managed renewal",
                "Check DNS validation records so ACM can renew it.",
            )
        )
    key = str(d.get("key_algorithm") or "")
    rsa = _ACM_RSA_RE.match(key)
    if rsa and int(rsa.group(1)) < MIN_RSA_BITS:
        out.append(
            _finding(
                fact,
                "aws.acm-rsa-weak",
                Severity.HIGH,
                f"ACM certificate uses RSA-{rsa.group(1)}",
                "Reissue with EC_secp384r1 or RSA_3072+.",
            )
        )
    if key == "EC_prime256v1":
        out.append(
            _finding(
                fact,
                "aws.acm-p256",
                Severity.LOW,
                "ACM certificate key is ECDSA P-256",
                "Prefer EC_secp384r1 keys; SSD-CHAIN on the live endpoint shows whether any CA in the chain "
                f"is P-256 (distrusted by Chrome and Edge on {deadline_date(ctx, 'chrome-p256-ca-distrust')}).",
            )
        )
    if not in_use and d.get("status") == "ISSUED":
        out.append(
            _finding(
                fact,
                "aws.acm-unused",
                Severity.INFO,
                "ACM certificate not in use",
                "Delete it if it's no longer needed.",
                passed=True,
            )
        )
    return out


_Handler = Callable[[Fact, CheckContext], list[Finding]]

_BY_KIND: dict[str, _Handler] = {
    "classic_elb": _classic_elb,
    "cloudfront": _cloudfront,
    "apigw_domain": _apigw_domain,
    "acm_certificate": _acm_certificate,
    "ec2_ssh": _ec2_ssh,
    "route53_private": _route53_private,
}


@register_config(
    CHECK_ID,
    "AWS configuration",
    "ELB SSL policies, Classic ELB, CloudFront, API Gateway, ACM and EC2 SSH exposure.",
)
def check_aws(inv: Inventory, ctx: CheckContext) -> list[Finding]:
    pq_by_region = {f.region: f.data["names"] for f in inv.facts if f.kind == "elbv2_pq_policies"}
    handlers: dict[str, _Handler] = {
        **_BY_KIND,
        "elbv2_listener": partial(_listener, pq_by_region=pq_by_region),
    }
    return [
        finding
        for fact in inv.facts
        if (handler := handlers.get(fact.kind))
        for finding in handler(fact, ctx)
    ]
