"""Route53: public zones -> A/AAAA/CNAME/alias records -> targets (with owning resource).

MX records in public zones become SMTP STARTTLS targets (port 25).
"""

from __future__ import annotations

from typing import Any

from shorsighted.models import RawInput
from shorsighted.sources.aws.session import Account, client, tags
from shorsighted.sources.cloud.collect import DNS_PROBE_TYPES
from shorsighted.sources.inventory import Fact, Inventory


def _name(raw: str) -> str:
    return raw.rstrip(".").replace("\\052", "*").lower()


def alias_kind(dns_name: str) -> str | None:
    d = dns_name.rstrip(".").lower()
    if d.endswith(".elb.amazonaws.com"):
        return "elb"
    if d.endswith(".cloudfront.net"):
        return "cloudfront"
    if ".execute-api." in d:
        return "apigw"
    if d.endswith(".awsglobalaccelerator.com"):
        return "globalaccelerator"
    if ".s3-website" in d:
        return "s3"
    return None


def collect_route53(acct: Account, include_private: bool) -> Inventory:
    inv = Inventory()
    r53 = client(acct.session, "route53")
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page.get("HostedZones", []):
            private = bool(zone.get("Config", {}).get("PrivateZone"))
            zname = _name(zone["Name"])
            zid = zone["Id"].rsplit("/", 1)[-1]
            if private and not include_private:
                continue
            if private:
                inv.facts.append(
                    Fact(
                        kind="route53_private",
                        account=acct.account_id,
                        resource=zid,
                        name=zname,
                        internal=True,
                    )
                )
            _records(r53, acct, zid, zname, private, inv)
    return inv


def _mx_records(rr: dict[str, Any], acct: Account, zid: str, zname: str, inv: Inventory) -> None:
    """MX values ("10 mx.example.com.") -> SMTP STARTTLS targets on port 25."""
    name = _name(rr["Name"])
    for value in rr.get("ResourceRecords", []):
        parts = str(value.get("Value", "")).split()
        if len(parts) != 2:
            continue
        pref, host = parts[0], _name(parts[1])
        if host in ("", "."):  # null MX (RFC 7505): accepts no mail
            continue
        inv.inputs.append(
            RawInput(
                value=host,
                port=25,
                protocol="smtp",
                source="aws:route53",
                location=f"zone {zname} ({zid}) MX {name} {pref} {host}",
                tags=[*tags(acct, "route53"), f"route53:{zname}", f"mail:{name}"],
            )
        )


def _records(r53: Any, acct: Account, zid: str, zname: str, private: bool, inv: Inventory) -> None:
    seen: set[str] = set()
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zid):
        for rr in page.get("ResourceRecordSets", []):
            rtype = rr.get("Type")
            if rtype == "MX" and not private:
                _mx_records(rr, acct, zid, zname, inv)
                continue
            if rtype not in DNS_PROBE_TYPES:
                continue
            name = _name(rr["Name"])
            if name.startswith("*"):
                inv.warnings.append(f"route53: skipping wildcard record {name} in zone {zname}")
                continue
            alias = rr.get("AliasTarget", {}).get("DNSName")
            key = f"{name}|{alias or ''}"
            if key in seen:
                continue  # weighted/latency/geo sets repeat the name
            seen.add(key)
            detail = f"zone {zname} ({zid}) {rtype} {name}"
            resource = None
            if alias:
                detail += f" alias-> {alias.rstrip('.')}"
                resource = f"alias:{alias.rstrip('.').lower()}"
            inv.inputs.append(
                RawInput(
                    value=name,
                    source="aws:route53",
                    location=detail,
                    resource=resource,
                    tags=[*tags(acct, "route53"), f"route53:{zname}"],
                    probe_skipped="internal" if private else None,
                )
            )
