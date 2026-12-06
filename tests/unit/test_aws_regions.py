"""Multi-region and partition handling in the AWS collectors."""

from __future__ import annotations

from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError

from shorsighted.sources.aws import session as session_mod
from shorsighted.sources.aws.collect import AwsOptions, collect
from shorsighted.sources.aws.session import partition
from tests.fixtures.aws_seed import _pem
from tests.fixtures.certs import make_cert


def _alb(session: boto3.session.Session, region: str, name: str) -> dict[str, Any]:
    ec2 = session.client("ec2", region_name=region)
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.1.{i}.0/24", AvailabilityZone=f"{region}{z}")[
            "Subnet"
        ]["SubnetId"]
        for i, z in ((1, "a"), (2, "c"))
    ]
    elbv2 = session.client("elbv2", region_name=region)
    lb = elbv2.create_load_balancer(Name=name, Subnets=subnets, Scheme="internet-facing")[
        "LoadBalancers"
    ][0]
    tg = elbv2.create_target_group(Name=f"{name}-tg", Protocol="HTTP", Port=80, VpcId=vpc)[
        "TargetGroups"
    ][0]["TargetGroupArn"]
    elbv2.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"],
        Protocol="HTTPS",
        Port=443,
        SslPolicy="ELBSecurityPolicy-TLS13-1-2-2021-06",
        Certificates=[{"CertificateArn": _import_cert(session, region, f"{name}.example.org")}],
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )
    return dict(lb)


def _import_cert(session: boto3.session.Session, region: str, cn: str) -> str:
    root = make_cert("Region Root", "p384", ca=True, days=3650)
    leaf = make_cert(cn, "p256", root, days=90)
    cert, key = _pem(leaf)
    chain, _ = _pem(root)
    acm = session.client("acm", region_name=region)
    return str(
        acm.import_certificate(Certificate=cert, PrivateKey=key, CertificateChain=chain)[
            "CertificateArn"
        ]
    )


def _distribution(session: boto3.session.Session, cert_arn: str) -> None:
    session.client("cloudfront").create_distribution(
        DistributionConfig={
            "CallerReference": "r1",
            "Aliases": {"Quantity": 1, "Items": ["cdn.example.org"]},
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "o",
                        "DomainName": "origin.example.org",
                        "CustomOriginConfig": {
                            "HTTPPort": 80,
                            "HTTPSPort": 443,
                            "OriginProtocolPolicy": "https-only",
                        },
                    }
                ],
            },
            "DefaultCacheBehavior": {
                "TargetOriginId": "o",
                "ViewerProtocolPolicy": "redirect-to-https",
                "MinTTL": 0,
                "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                "TrustedSigners": {"Enabled": False, "Quantity": 0},
            },
            "Comment": "",
            "Enabled": True,
            "ViewerCertificate": {
                "ACMCertificateArn": cert_arn,
                "SSLSupportMethod": "sni-only",
                "MinimumProtocolVersion": "TLSv1.2_2021",
            },
        }
    )


def _run(session: boto3.session.Session, regions: list[str], **kw: Any):  # type: ignore[no-untyped-def]
    return collect(AwsOptions(regions=regions, factory=lambda _p: session, **kw))


def test_default_scans_every_enabled_region(aws) -> None:  # type: ignore[no-untyped-def]
    """Without --regions only the profile's region was scanned, so eu-west-1 was invisible."""
    east = _alb(aws, "us-east-1", "east")
    west = _alb(aws, "eu-west-1", "west")
    tokyo = _alb(aws, "ap-northeast-1", "tokyo")
    inv = _run(aws, [], services=["elb"])
    hosts = {i.value for i in inv.inputs}
    for lb in (east, west, tokyo):
        assert lb["DNSName"].lower() in hosts
    scanned = next(iter(inv.scope.values()))
    assert {"us-east-1", "eu-west-1", "ap-northeast-1"} <= set(scanned)


def test_all_keyword_means_every_region(aws) -> None:  # type: ignore[no-untyped-def]
    west = _alb(aws, "eu-west-1", "west")
    inv = _run(aws, ["all"], services=["elb"])
    assert west["DNSName"].lower() in {i.value for i in inv.inputs}


def test_explicit_regions_are_respected(aws) -> None:  # type: ignore[no-untyped-def]
    east = _alb(aws, "us-east-1", "east")
    west = _alb(aws, "eu-west-1", "west")
    inv = _run(aws, ["eu-west-1"], services=["elb"])
    hosts = {i.value for i in inv.inputs}
    assert west["DNSName"].lower() in hosts and east["DNSName"].lower() not in hosts
    assert next(iter(inv.scope.values())) == ["eu-west-1"]


def test_cloudfront_certificates_are_fetched_from_us_east_1(aws) -> None:  # type: ignore[no-untyped-def]
    """CloudFront only uses ACM certs from us-east-1, so a scan of eu-west-1 must still inventory them."""
    arn = _import_cert(aws, "us-east-1", "cdn.example.org")
    _distribution(aws, arn)
    inv = _run(aws, ["eu-west-1"], services=["cloudfront", "acm"])
    certs = [f for f in inv.facts if f.kind == "acm_certificate"]
    assert [c.resource for c in certs] == [arn]
    assert certs[0].region == "us-east-1"
    assert "us-east-1" in next(iter(inv.scope.values()))


def test_describe_regions_denied_falls_back_with_warning(aws, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    real = session_mod.client

    def deny(session, service, region=None):  # type: ignore[no-untyped-def]
        c = real(session, service, region)
        if service == "ec2":

            def boom(**_: Any) -> None:
                raise ClientError({"Error": {"Code": "UnauthorizedOperation"}}, "DescribeRegions")

            c.describe_regions = boom
        return c

    monkeypatch.setattr("shorsighted.sources.aws.collect.client", deny)
    inv = _run(aws, [], services=["elb"])
    assert any("DescribeRegions failed" in w and "--regions" in w for w in inv.warnings)
    assert next(iter(inv.scope.values())) == ["us-east-1"]


def test_region_discovery_is_read_only(aws, mutations) -> None:  # type: ignore[no-untyped-def]
    _alb(aws, "eu-west-1", "west")
    mutations.clear()  # only count calls made by the scan, not by seeding
    _run(aws, [], services=["elb", "acm", "apigw", "ec2"])
    assert mutations and all(m.startswith(("Describe", "List", "Get")) for m in mutations)


@pytest.mark.parametrize(
    ("region", "want"),
    [
        ("us-east-1", "aws"),
        ("eu-west-1", "aws"),
        ("us-gov-west-1", "aws-us-gov"),
        ("cn-north-1", "aws-cn"),
    ],
)
def test_arn_partition(region: str, want: str) -> None:
    assert partition(boto3.session.Session(), region) == want
