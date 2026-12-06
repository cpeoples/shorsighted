"""docs/iam-policy.json must cover exactly what the collectors call (and nothing writable)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3

from shorsighted.sources.aws.collect import AwsOptions, collect
from tests.fixtures.aws_seed import REGION, seed

POLICY = json.loads((Path(__file__).parents[2] / "docs" / "iam-policy.json").read_text())

# botocore service name -> IAM action prefix
IAM_PREFIX = {
    "route53": "route53",
    "elbv2": "elasticloadbalancing",
    "elb": "elasticloadbalancing",
    "elasticloadbalancingv2": "elasticloadbalancing",
    "elasticloadbalancing": "elasticloadbalancing",
    "cloudfront": "cloudfront",
    "acm": "acm",
    "ec2": "ec2",
    "sts": "sts",
}


def _actions() -> set[str]:
    return {a for s in POLICY["Statement"] for a in s["Action"]}


def test_policy_is_read_only() -> None:
    for action in _actions():
        verb = action.split(":", 1)[1]
        assert verb == "GET" or verb.startswith(("Describe", "List", "Get")), action
    assert all(s["Effect"] == "Allow" for s in POLICY["Statement"])


def test_policy_covers_every_call(aws: boto3.session.Session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    seed(aws)
    calls: set[tuple[str, str]] = set()
    import botocore.session

    original = botocore.session.Session.create_client

    def create_client(self, *a, **k):  # type: ignore[no-untyped-def]
        c = original(self, *a, **k)
        svc = c.meta.service_model.service_name

        def rec(model, **_):  # type: ignore[no-untyped-def]
            calls.add((svc, model.name))

        c.meta.events.register("before-call.*.*", rec)
        return c

    monkeypatch.setattr(botocore.session.Session, "create_client", create_client)
    collect(AwsOptions(regions=[REGION], factory=lambda _p: aws, include_private=True))
    allowed = _actions()
    missing = []
    for svc, op in sorted(calls):
        if svc in ("apigateway", "apigatewayv2"):
            needed = "apigateway:GET"
        else:
            needed = f"{IAM_PREFIX[svc]}:{op}"
        if needed not in allowed:
            missing.append(needed)
    assert missing == [], f"docs/iam-policy.json is missing: {missing}"
