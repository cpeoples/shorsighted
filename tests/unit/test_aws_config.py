"""SSD-AWS-CONFIG: policy recommendation and per-resource findings."""

from __future__ import annotations

import datetime as dt

import boto3
import pytest

from shorsighted.checks.aws_config import check_aws, recommend_pq_policy
from shorsighted.checks.base import CheckContext
from shorsighted.checks.config_common import allows_legacy_tls
from shorsighted.engine.deadlines import DeadlineSet
from shorsighted.models import Finding, Severity
from shorsighted.sources.aws.collect import AwsOptions, collect
from shorsighted.sources.inventory import Fact, Inventory
from tests.fixtures.aws_seed import REGION, seed

NOW = dt.datetime(2026, 12, 5, tzinfo=dt.UTC)
AWS_PQ = [
    "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
]


def ctx() -> CheckContext:
    return CheckContext(DeadlineSet.load(), NOW)


def test_recommend_pq_policy() -> None:
    assert recommend_pq_policy("ELBSecurityPolicy-TLS13-1-2-2021-06", AWS_PQ) == (
        "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
    )
    assert recommend_pq_policy("ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04", AWS_PQ) == (
        "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09"
    )
    newer = [*AWS_PQ, "ELBSecurityPolicy-TLS13-1-2-PQ-2027-01"]
    assert recommend_pq_policy(None, newer) == "ELBSecurityPolicy-TLS13-1-2-PQ-2027-01"
    assert recommend_pq_policy("x", []) is None


def by_title(findings: list[Finding]) -> dict[str, Finding]:
    return {f.title: f for f in findings}


def test_check_on_moto_inventory(aws) -> None:  # type: ignore[no-untyped-def]
    seed(aws)
    inv = collect(AwsOptions(regions=[REGION], factory=lambda _p: aws))
    fs = check_aws(inv, ctx())
    titles = by_title(fs)

    listener = titles["Listener SSL policy ELBSecurityPolicy-TLS13-1-2-2021-06 is not post-quantum"]
    assert listener.severity == Severity.HIGH
    assert "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" in listener.remediation
    assert any(
        f.evidence.get("probe_skipped") == "internal" for f in fs if f.title == listener.title
    )

    assert (
        titles["Classic Load Balancer cannot negotiate post-quantum key exchange"].severity
        == Severity.HIGH
    )
    assert titles["CloudFront allows legacy TLS (minimum TLSv1)"].severity == Severity.MEDIUM
    assert titles["API Gateway domain allows TLS 1.0 (TLS_1_0)"].severity == Severity.MEDIUM
    imported = titles["Imported ACM certificate does not auto-renew"]
    assert imported.severity == Severity.HIGH  # in use by the ALB/CloudFront
    assert imported.deadline_id == "cabf-lifetime-100d"
    assert "ACM certificate key is ECDSA P-256" in titles
    ssh = next(f for f in fs if f.title.startswith("SSH (22) open to the internet"))
    assert ssh.severity == Severity.LOW


def fact(kind: str, **data: object) -> Fact:
    return Fact(
        kind=kind,
        account="123456789012",
        region=REGION,
        resource=f"arn:{kind}",
        name=kind,
        data=data,
    )


def test_pq_listener_passes() -> None:
    inv = Inventory(
        facts=[
            fact("elbv2_listener", ssl_policy="ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"),
            fact("elbv2_pq_policies", names=AWS_PQ),
        ],
    )
    (f,) = check_aws(inv, ctx())
    assert f.passed and f.severity == Severity.INFO


def test_no_pq_policies_in_region() -> None:
    inv = Inventory(facts=[fact("elbv2_listener", ssl_policy="ELBSecurityPolicy-2016-08")])
    (f,) = check_aws(inv, ctx())
    assert f.severity == Severity.HIGH and "No PQ policy was returned" in f.remediation


def test_acm_expiry_and_renewal() -> None:
    soon = (NOW + dt.timedelta(days=10)).isoformat()
    past = (NOW - dt.timedelta(days=1)).isoformat()
    inv = Inventory(
        facts=[
            fact(
                "acm_certificate",
                type="AMAZON_ISSUED",
                not_after=soon,
                in_use_by=["arn:lb"],
                renewal_eligibility="INELIGIBLE",
                key_algorithm="RSA_1024",
                status="ISSUED",
            ),
            fact(
                "acm_certificate",
                type="AMAZON_ISSUED",
                not_after=past,
                in_use_by=["arn:lb"],
                key_algorithm="RSA_2048",
                status="EXPIRED",
            ),
            fact(
                "acm_certificate",
                type="AMAZON_ISSUED",
                not_after=None,
                in_use_by=[],
                key_algorithm="EC_secp384r1",
                status="ISSUED",
            ),
        ]
    )
    t = {(f.title, f.severity) for f in check_aws(inv, ctx())}
    assert ("ACM certificate expires in 10 days", Severity.HIGH) in t
    assert ("In-use ACM certificate is not eligible for managed renewal", Severity.MEDIUM) in t
    assert ("ACM certificate uses RSA-1024", Severity.HIGH) in t
    assert any(s == Severity.CRITICAL and x.startswith("ACM certificate expired") for x, s in t)
    assert ("ACM certificate not in use", Severity.INFO) in t
    _ = boto3  # keep import for fixture typing


def test_acm_unparseable_expiry_keeps_other_checks() -> None:
    inv = Inventory(
        facts=[
            fact(
                "acm_certificate",
                type="IMPORTED",
                not_after="garbage",
                in_use_by=["arn:lb"],
                key_algorithm="EC_prime256v1",
                status="ISSUED",
            )
        ]
    )
    titles = {f.title for f in check_aws(inv, ctx())}
    assert "Imported ACM certificate does not auto-renew" in titles
    assert "ACM certificate key is ECDSA P-256" in titles
    assert not any(t.startswith("ACM certificate expire") for t in titles)


def test_acm_remediation_dates_come_from_deadlines() -> None:
    inv = Inventory(
        facts=[
            fact(
                "acm_certificate",
                type="IMPORTED",
                in_use_by=["arn:lb"],
                key_algorithm="EC_prime256v1",
                status="ISSUED",
            )
        ]
    )

    def texts(c: CheckContext) -> str:
        return " ".join(f.remediation for f in check_aws(inv, c))

    assert "100 days on 2027-03-15" in texts(ctx())
    assert "Chrome and Edge on 2027-03-15" in texts(ctx())
    moved = DeadlineSet(
        [
            d.model_copy(update={"date": dt.date(2027, 9, 1)})
            if d.id in ("cabf-lifetime-100d", "chrome-p256-ca-distrust")
            else d
            for d in DeadlineSet.load()
        ]
    )
    out = texts(CheckContext(moved, NOW))
    assert "100 days on 2027-09-01" in out and "Chrome and Edge on 2027-09-01" in out
    fallback = texts(CheckContext(DeadlineSet([]), NOW))
    assert "100 days on 2027-03-15" in fallback and "Chrome and Edge on 2027-03-15" in fallback


@pytest.mark.parametrize(
    ("version", "legacy"),
    [
        ("TLS_1_0", True),
        ("TLS1_1", True),
        ("TLSv1_0", True),
        ("1.0", True),
        ("1.1", True),
        ("TLS_1_2", False),
        ("TLS13_1_2_2021_06", False),
        ("1.2", False),
        (None, False),
    ],
)
def test_allows_legacy_tls(version: str | None, legacy: bool) -> None:
    assert allows_legacy_tls(version) is legacy


def test_acm_rsa_below_minimum_is_flagged() -> None:
    inv = Inventory(
        facts=[
            fact("acm_certificate", type="AMAZON_ISSUED", key_algorithm="RSA_1024", in_use_by=["x"])
        ]
    )
    assert "ACM certificate uses RSA-1024" in {f.title for f in check_aws(inv, ctx())}
    inv = Inventory(
        facts=[
            fact("acm_certificate", type="AMAZON_ISSUED", key_algorithm="RSA_2048", in_use_by=["x"])
        ]
    )
    assert not any("RSA" in f.title for f in check_aws(inv, ctx()))
