"""CloudFront: viewer certificate source, minimum protocol version, aliases."""

from __future__ import annotations

from shorsighted.models import RawInput
from shorsighted.sources.aws.session import Account, client, tags
from shorsighted.sources.inventory import Fact, Inventory


def collect_cloudfront(acct: Account) -> Inventory:
    inv = Inventory()
    cf = client(acct.session, "cloudfront")
    for page in cf.get_paginator("list_distributions").paginate():
        for d in page.get("DistributionList", {}).get("Items", []) or []:
            vc = d.get("ViewerCertificate", {})
            # A custom certificate wins: some API responses (and moto) also set
            # CloudFrontDefaultCertificate when an ACM/IAM cert is attached.
            if vc.get("ACMCertificateArn"):
                source = "acm"
            elif vc.get("IAMCertificateId"):
                source = "iam"
            elif vc.get("CloudFrontDefaultCertificate"):
                source = "default"
            else:
                source = vc.get("CertificateSource", "unknown")
            aliases = [a.lower() for a in (d.get("Aliases", {}).get("Items") or [])]
            arn = d.get("ARN") or d["Id"]
            inv.facts.append(
                Fact(
                    kind="cloudfront",
                    account=acct.account_id,
                    resource=arn,
                    name=d.get("DomainName", d["Id"]),
                    data={
                        "domain_name": d.get("DomainName"),
                        "aliases": aliases,
                        "certificate_source": source,
                        "acm_certificate_arn": vc.get("ACMCertificateArn"),
                        "iam_certificate_id": vc.get("IAMCertificateId"),
                        "minimum_protocol_version": vc.get("MinimumProtocolVersion"),
                        "ssl_support_method": vc.get("SSLSupportMethod"),
                        "enabled": d.get("Enabled", True),
                    },
                )
            )
            if not d.get("Enabled", True):
                continue
            for host in [*aliases, (d.get("DomainName") or "").lower()]:
                if not host:
                    continue
                if host.startswith("*"):
                    inv.warnings.append(
                        f"aws cloudfront: wildcard name {host} skipped (probe concrete hosts)"
                    )
                    continue
                inv.inputs.append(
                    RawInput(
                        value=host,
                        source="aws:cloudfront",
                        resource=arn,
                        location=f"distribution {d['Id']}",
                        tags=tags(acct, "cloudfront"),
                    )
                )
    return inv
