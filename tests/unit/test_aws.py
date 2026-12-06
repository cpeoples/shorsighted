"""AWS collectors under moto, and the read-only guarantee."""

from __future__ import annotations

from pathlib import Path

import boto3
import pytest

from shorsighted.sources.aws.collect import REGIONAL_STEPS, AwsOptions, collect, link_aliases
from shorsighted.sources.aws.session import ReadOnlyViolation, client, is_read_only
from shorsighted.sources.errors import SourceError
from shorsighted.sources.inventory import Inventory
from tests.fixtures.aws_seed import REGION, seed


@pytest.fixture
def seeded(aws: boto3.session.Session):  # type: ignore[no-untyped-def]
    return seed(aws)


def run(session: boto3.session.Session, **kw: object) -> Inventory:
    return collect(AwsOptions(regions=[REGION], factory=lambda _p: session, **kw))  # type: ignore[arg-type]


def test_inventory(aws, seeded, mutations) -> None:  # type: ignore[no-untyped-def]
    inv = run(aws)
    hosts = {(i.value, i.port, i.protocol) for i in inv.inputs}
    alb_dns = seeded["alb"]["DNSName"].lower()
    assert (alb_dns, 443, None) in hosts
    assert ("shop.example.com", None, None) in hosts
    assert ("www.example.com", None, None) in hosts
    assert ("cdn.example.com", None, None) in hosts
    assert ("api.example.com", None, None) in hosts and ("ws.example.com", None, None) in hosts
    assert not any(v.startswith("*") for v, _, _ in hosts)
    assert not any("corp.internal" in v for v, _, _ in hosts)  # private zone off by default
    assert any("wildcard" in w for w in inv.warnings)

    # Route53 alias resolved to the owning ALB.
    shop = next(i for i in inv.inputs if i.value == "shop.example.com")
    assert shop.resource == seeded["alb"]["LoadBalancerArn"]

    # Internal NLB is inventoried but marked config-only.
    internal = [i for i in inv.inputs if i.port == 8443]
    assert internal and all(i.probe_skipped == "internal" for i in internal)

    # Only HTTPS/TLS listeners become facts; HTTP:80 is ignored.
    listeners = [f for f in inv.facts if f.kind == "elbv2_listener"]
    assert sorted(f.data["port"] for f in listeners) == [443, 8443]

    # EC2: only the instance whose SG opens 22 to 0.0.0.0/0.
    ssh = [i for i in inv.inputs if i.protocol == "ssh"]
    assert len(ssh) == 1 and ssh[0].port == 22
    ec2_facts = [f for f in inv.facts if f.kind == "ec2_ssh"]
    assert [f.name for f in ec2_facts] == ["bastion"]

    # Route53 MX -> SMTP STARTTLS on 25; null MX ignored.
    mx = sorted((i.value, i.port) for i in inv.inputs if i.protocol == "smtp")
    assert mx == [("mx1.example.com", 25), ("mx2.example.net", 25)]
    assert all("mail:example.com" in i.tags for i in inv.inputs if i.protocol == "smtp")

    acm = [f for f in inv.facts if f.kind == "acm_certificate"]
    assert (
        acm
        and acm[0].data["type"] == "IMPORTED"
        and acm[0].data["key_algorithm"] == "EC_prime256v1"
    )

    # Read-only: every call the collectors made is Describe/List/Get.
    assert mutations, "expected AWS calls to be recorded"
    bad = sorted({c for c in mutations if not is_read_only(c)})
    assert bad == [], f"non-read-only AWS calls: {bad}"


def test_include_private(aws, seeded) -> None:  # type: ignore[no-untyped-def]
    inv = run(aws, include_private=True, services={"route53"})
    db = [i for i in inv.inputs if i.value == "db.corp.internal"]
    assert db and db[0].probe_skipped == "internal"
    assert any(f.kind == "route53_private" for f in inv.facts)


def test_service_selection(aws, seeded) -> None:  # type: ignore[no-untyped-def]
    inv = run(aws, services={"ec2"})
    assert {i.source for i in inv.inputs} == {"aws:ec2"}
    with pytest.raises(SourceError, match="unknown AWS service"):
        run(aws, services={"s3"})


def test_guard_blocks_mutations(aws) -> None:  # type: ignore[no-untyped-def]
    ec2 = client(aws, "ec2", REGION)
    with pytest.raises(ReadOnlyViolation, match="CreateVpc"):
        ec2.create_vpc(CidrBlock="10.1.0.0/16")
    elbv2 = client(aws, "elbv2", REGION)
    with pytest.raises(ReadOnlyViolation, match="ModifyListener"):
        elbv2.modify_listener(ListenerArn="arn:aws:elasticloadbalancing:x", SslPolicy="y")
    assert ec2.describe_vpcs()["Vpcs"] is not None


@pytest.mark.parametrize(
    ("op", "ok"),
    [
        ("DescribeLoadBalancers", True),
        ("ListHostedZones", True),
        ("GetDomainNames", True),
        ("AssumeRole", True),
        ("GetCallerIdentity", True),
        ("CreateListener", False),
        ("DeleteCertificate", False),
        ("PutRecord", False),
        ("ModifyListener", False),
        ("UpdateDistribution", False),
        ("ImportCertificate", False),
    ],
)
def test_is_read_only(op: str, ok: bool) -> None:
    assert is_read_only(op) is ok


def test_access_denied_is_a_warning(aws, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from botocore.exceptions import ClientError

    def denied(*_a: object, **_k: object) -> Inventory:
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "nope"}}, "ListCertificates"
        )

    monkeypatch.setattr("shorsighted.sources.aws.collect.collect_acm", denied)
    steps = tuple((s, label, denied if s == "acm" else fn) for s, label, fn in REGIONAL_STEPS)
    monkeypatch.setattr("shorsighted.sources.aws.collect.REGIONAL_STEPS", steps)
    inv = run(aws, services={"acm", "ec2"})
    assert any("acm: access denied" in w for w in inv.warnings)


def test_throttling_is_retried(aws, seeded, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Adaptive retries are configured on every client."""
    c = client(aws, "acm", REGION)
    assert c.meta.config.retries["mode"] == "adaptive"
    assert c.meta.config.retries["total_max_attempts"] >= 5


def test_accounts_file(aws, seeded, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    f = tmp_path / "accounts.yaml"
    f.write_text(
        "accounts:\n"
        "  - name: prod\n    role_arn: arn:aws:iam::123456789012:role/ShorSightedReadOnly\n"
        "    regions: [us-east-1]\n"
    )
    inv = collect(
        AwsOptions(profiles=[], accounts_file=f, services={"ec2"}, factory=lambda _p: aws)
    )
    # Default profile + the accounts-file role: the instance is found in both.
    assert len([i for i in inv.inputs if i.protocol == "ssh"]) == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("- role_arn: not-an-arn\n")
    with pytest.raises(SourceError, match="invalid role ARN"):
        collect(AwsOptions(accounts_file=bad, factory=lambda _p: aws))
    one_region = tmp_path / "one-region.yaml"
    one_region.write_text("- role_arn: arn:aws:iam::123456789012:role/R\n  regions: us-east-1\n")
    with pytest.raises(SourceError, match="regions must be a list"):
        collect(AwsOptions(accounts_file=one_region, factory=lambda _p: aws))
    broken = tmp_path / "broken.yaml"
    broken.write_text("accounts: [\n")
    with pytest.raises(SourceError, match="invalid YAML"):
        collect(AwsOptions(accounts_file=broken, factory=lambda _p: aws))


def test_accounts_file_denied_role_skips_only_that_account(  # type: ignore[no-untyped-def]
    aws,
    seeded,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from botocore.exceptions import ClientError

    from shorsighted.sources.aws import session as session_mod

    real = session_mod._assume

    def assume(base, role_arn, external_id=None):  # type: ignore[no-untyped-def]
        if "999999999999" in role_arn:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
        return real(base, role_arn, external_id)

    monkeypatch.setattr(session_mod, "_assume", assume)
    f = tmp_path / "accounts.yaml"
    f.write_text(
        "- name: locked\n  role_arn: arn:aws:iam::999999999999:role/ShorSightedReadOnly\n"
        "- name: prod\n  role_arn: arn:aws:iam::123456789012:role/ShorSightedReadOnly\n"
        "  regions: [us-east-1]\n"
    )
    inv = collect(AwsOptions(accounts_file=f, services={"ec2"}, factory=lambda _p: aws))
    assert len([i for i in inv.inputs if i.protocol == "ssh"]) == 2  # default profile + prod
    assert [w for w in inv.warnings if "locked" in w] == [
        "[locked] accounts file: access denied (no); account skipped"
    ]


def test_input_tags_share_one_shape(aws, seeded) -> None:  # type: ignore[no-untyped-def]
    inv = run(aws)
    assert inv.inputs
    for raw in inv.inputs:
        service = raw.source.removeprefix("aws:")
        assert raw.tags[0].startswith("aws:account:") and f"aws:{service}" in raw.tags, raw


def test_link_aliases_unknown_kind() -> None:
    from shorsighted.models import RawInput

    inv = Inventory(
        inputs=[
            RawInput(value="x.example", source="aws:route53", resource="alias:abc.cloudfront.net")
        ]
    )
    link_aliases(inv)
    assert inv.inputs[0].resource == "cloudfront:abc.cloudfront.net"


def test_link_aliases_classic_elb() -> None:
    """Route53 aliases to a Classic ELB (dualstack. prefix, trailing dot) link to its ARN."""
    from shorsighted.models import RawInput
    from shorsighted.sources.inventory import Fact

    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/legacy"
    dns = "legacy-123.us-east-1.elb.amazonaws.com"
    inv = Inventory(
        facts=[
            Fact(kind="classic_elb", resource=arn, name="legacy:443", data={"dns_name": dns}),
            Fact(kind="classic_elb", resource=arn, name="legacy:8443", data={"dns_name": dns}),
        ],
        inputs=[
            RawInput(value="old.example", source="aws:route53", resource=f"alias:dualstack.{dns}")
        ],
    )
    link_aliases(inv)
    assert inv.inputs[0].resource == arn


def test_pq_policies_and_v2_domains_follow_every_page() -> None:
    from botocore.stub import Stubber

    from shorsighted.sources.aws.apigw import _v2_domains
    from shorsighted.sources.aws.elb import pq_policies

    sess = boto3.session.Session(
        aws_access_key_id="x", aws_secret_access_key="x", region_name=REGION
    )
    elbv2 = sess.client("elbv2")
    with Stubber(elbv2) as stub:
        pq = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
        stub.add_response(
            "describe_ssl_policies",
            {"SslPolicies": [{"Name": "ELBSecurityPolicy-2016-08"}], "NextMarker": "m2"},
            {},
        )
        stub.add_response(
            "describe_ssl_policies", {"SslPolicies": [{"Name": pq}]}, {"Marker": "m2"}
        )
        assert pq_policies(elbv2) == [pq]
    v2 = sess.client("apigatewayv2")
    with Stubber(v2) as stub:
        stub.add_response(
            "get_domain_names", {"Items": [{"DomainName": "a.example"}], "NextToken": "t2"}, {}
        )
        stub.add_response(
            "get_domain_names", {"Items": [{"DomainName": "b.example"}]}, {"NextToken": "t2"}
        )
        assert [d["DomainName"] for d in _v2_domains(v2)] == ["a.example", "b.example"]


def test_wildcard_api_gateway_domain_is_a_warning_not_an_input(aws) -> None:  # type: ignore[no-untyped-def]
    from shorsighted.sources.aws.apigw import collect_apigw
    from shorsighted.sources.aws.session import Account

    aws.client("apigateway", region_name=REGION).create_domain_name(
        domainName="*.wild.example.com", endpointConfiguration={"types": ["REGIONAL"]}
    )
    inv = collect_apigw(Account(aws, "test", "123456789012"), REGION)
    assert [f.name for f in inv.facts] == ["*.wild.example.com"]
    assert inv.inputs == []
    assert inv.warnings == [
        "aws apigw: wildcard name *.wild.example.com skipped (probe concrete hosts)"
    ]
