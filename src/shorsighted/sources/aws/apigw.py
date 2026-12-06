"""API Gateway (REST v1 and HTTP/WebSocket v2) custom domains."""

from __future__ import annotations

from typing import Any

from shorsighted.models import RawInput
from shorsighted.sources.aws.session import Account, client, partition, tags
from shorsighted.sources.inventory import Fact, Inventory


def _wildcard(inv: Inventory, name: str) -> bool:
    if name.startswith("*"):
        inv.warnings.append(f"aws apigw: wildcard name {name} skipped (probe concrete hosts)")
        return True
    return False


def _v2_domains(api: Any) -> list[dict[str, Any]]:
    return [
        d
        for page in api.get_paginator("get_domain_names").paginate()
        for d in page.get("Items", [])
    ]


def collect_apigw(acct: Account, region: str) -> Inventory:
    inv = Inventory()
    input_tags = tags(acct, "apigw", region)
    v1 = client(acct.session, "apigateway", region)
    for page in v1.get_paginator("get_domain_names").paginate():
        for d in page.get("items", []):
            name = d["domainName"].lower()
            types = d.get("endpointConfiguration", {}).get("types", [])
            private = "PRIVATE" in types
            arn = f"arn:{partition(acct.session, region)}:apigateway:{region}::/domainnames/{name}"
            inv.facts.append(
                Fact(
                    kind="apigw_domain",
                    account=acct.account_id,
                    region=region,
                    resource=arn,
                    name=name,
                    internal=private,
                    data={
                        "api": "rest",
                        "security_policy": d.get("securityPolicy"),
                        "endpoint_types": types,
                        "certificate_arn": d.get("regionalCertificateArn")
                        or d.get("certificateArn"),
                    },
                )
            )
            if _wildcard(inv, name):
                continue
            inv.inputs.append(
                RawInput(
                    value=name,
                    source="aws:apigw",
                    resource=arn,
                    location=f"{region} REST domain",
                    tags=input_tags,
                    probe_skipped="internal" if private else None,
                )
            )
    v2 = client(acct.session, "apigatewayv2", region)
    for d in _v2_domains(v2):
        name = d["DomainName"].lower()
        cfgs = d.get("DomainNameConfigurations", [])
        arn = f"arn:{partition(acct.session, region)}:apigateway:{region}::/domainnames/{name}"
        inv.facts.append(
            Fact(
                kind="apigw_domain",
                account=acct.account_id,
                region=region,
                resource=arn,
                name=name,
                data={
                    "api": "http",
                    "security_policy": cfgs[0].get("SecurityPolicy") if cfgs else None,
                    "endpoint_types": [c.get("EndpointType") for c in cfgs],
                    "certificate_arn": cfgs[0].get("CertificateArn") if cfgs else None,
                },
            )
        )
        if _wildcard(inv, name):
            continue
        inv.inputs.append(
            RawInput(
                value=name,
                source="aws:apigw",
                resource=arn,
                location=f"{region} HTTP domain",
                tags=input_tags,
            )
        )
    return inv
