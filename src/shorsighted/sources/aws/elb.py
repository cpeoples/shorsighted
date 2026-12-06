"""ELBv2 (ALB/NLB) and Classic ELB: listeners, SSL policies, targets."""

from __future__ import annotations

from typing import Any

from shorsighted.models import RawInput
from shorsighted.sources.aws.session import Account, client, partition, tags
from shorsighted.sources.inventory import Fact, Inventory

TLS_PROTOCOLS = {"HTTPS", "TLS"}
CLASSIC_TLS = {"HTTPS", "SSL"}


def is_pq_policy(name: str) -> bool:
    """AWS names its post-quantum policies with a "-PQ-" component."""
    return "-PQ-" in name.upper()


def pq_policies(elbv2: Any) -> list[str]:
    """PQ policy names, fetched at runtime from DescribeSSLPolicies (never hardcoded)."""
    names = [
        p["Name"]
        for page in elbv2.get_paginator("describe_ssl_policies").paginate()
        for p in page.get("SslPolicies", [])
        if is_pq_policy(p.get("Name", ""))
    ]
    return sorted(set(names))


def collect_elbv2(acct: Account, region: str) -> Inventory:
    inv = Inventory()
    elbv2 = client(acct.session, "elbv2", region)
    inv.facts.append(
        Fact(
            kind="elbv2_pq_policies",
            account=acct.account_id,
            region=region,
            resource=f"elbv2:{region}",
            data={"names": pq_policies(elbv2)},
        )
    )
    for page in elbv2.get_paginator("describe_load_balancers").paginate():
        for lb in page.get("LoadBalancers", []):
            arn, dns = lb["LoadBalancerArn"], lb.get("DNSName", "").lower()
            internal = lb.get("Scheme") == "internal"
            for lpage in elbv2.get_paginator("describe_listeners").paginate(LoadBalancerArn=arn):
                for lst in lpage.get("Listeners", []):
                    if lst.get("Protocol") not in TLS_PROTOCOLS:
                        continue
                    port = int(lst["Port"])
                    inv.facts.append(
                        Fact(
                            kind="elbv2_listener",
                            account=acct.account_id,
                            region=region,
                            resource=lst["ListenerArn"],
                            name=f"{lb.get('LoadBalancerName')}:{port}",
                            internal=internal,
                            data={
                                "load_balancer_arn": arn,
                                "dns_name": dns,
                                "type": lb.get("Type"),
                                "protocol": lst.get("Protocol"),
                                "port": port,
                                "ssl_policy": lst.get("SslPolicy"),
                                "certificates": [
                                    c.get("CertificateArn") for c in lst.get("Certificates", [])
                                ],
                            },
                        )
                    )
                    if dns:
                        inv.inputs.append(
                            RawInput(
                                value=dns,
                                port=port,
                                source="aws:elbv2",
                                resource=arn,
                                location=f"{region} {lb.get('LoadBalancerName')} listener {port}",
                                tags=tags(acct, "elbv2", region),
                                probe_skipped="internal" if internal else None,
                            )
                        )
    return inv


def collect_classic(acct: Account, region: str) -> Inventory:
    inv = Inventory()
    elb = client(acct.session, "elb", region)
    for page in elb.get_paginator("describe_load_balancers").paginate():
        for lb in page.get("LoadBalancerDescriptions", []):
            name, dns = lb["LoadBalancerName"], (lb.get("DNSName") or "").lower()
            internal = lb.get("Scheme") == "internal"
            for ld in lb.get("ListenerDescriptions", []):
                lst = ld.get("Listener", {})
                if lst.get("Protocol", "").upper() not in CLASSIC_TLS:
                    continue
                port = int(lst["LoadBalancerPort"])
                resource = f"arn:{partition(acct.session, region)}:elasticloadbalancing:{region}:{acct.account_id or ''}:loadbalancer/{name}"
                inv.facts.append(
                    Fact(
                        kind="classic_elb",
                        account=acct.account_id,
                        region=region,
                        resource=resource,
                        name=f"{name}:{port}",
                        internal=internal,
                        data={
                            "dns_name": dns,
                            "port": port,
                            "protocol": lst.get("Protocol"),
                            "certificate": lst.get("SSLCertificateId"),
                            "policies": ld.get("PolicyNames", []),
                        },
                    )
                )
                if dns:
                    inv.inputs.append(
                        RawInput(
                            value=dns,
                            port=port,
                            source="aws:elb",
                            resource=resource,
                            location=f"{region} classic {name} listener {port}",
                            tags=tags(acct, "elb", region),
                            probe_skipped="internal" if internal else None,
                        )
                    )
    return inv
