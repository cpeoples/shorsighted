"""EC2: instances reachable on SSH (port 22) from the internet -> SSD-SSH targets."""

from __future__ import annotations

from typing import Any

from shorsighted.models import RawInput
from shorsighted.sources.aws.session import Account, client, partition, tags
from shorsighted.sources.cloud.collect import SSH_PORT
from shorsighted.sources.inventory import Fact, Inventory

OPEN_V4, OPEN_V6 = "0.0.0.0/0", "::/0"


def _rule_opens_ssh(perm: dict[str, Any]) -> bool:
    proto = str(perm.get("IpProtocol", ""))
    if proto not in ("-1", "tcp", "6"):
        return False
    if proto != "-1":
        lo, hi = perm.get("FromPort"), perm.get("ToPort")
        if lo is None or hi is None or not (int(lo) <= SSH_PORT <= int(hi)):
            return False
    v4 = any(r.get("CidrIp") == OPEN_V4 for r in perm.get("IpRanges", []))
    v6 = any(r.get("CidrIpv6") == OPEN_V6 for r in perm.get("Ipv6Ranges", []))
    return v4 or v6


def open_ssh_groups(ec2: Any) -> set[str]:
    out: set[str] = set()
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page.get("SecurityGroups", []):
            if any(_rule_opens_ssh(p) for p in sg.get("IpPermissions", [])):
                out.add(sg["GroupId"])
    return out


def collect_ec2(acct: Account, region: str) -> Inventory:
    inv = Inventory()
    ec2 = client(acct.session, "ec2", region)
    open_groups = open_ssh_groups(ec2)
    if not open_groups:
        return inv
    filters = [{"Name": "instance-state-name", "Values": ["running"]}]
    input_tags = tags(acct, "ec2", region)
    for page in ec2.get_paginator("describe_instances").paginate(Filters=filters):
        for res in page.get("Reservations", []):
            for inst in res.get("Instances", []):
                groups = {g["GroupId"] for g in inst.get("SecurityGroups", [])}
                # Secondary ENIs carry their own groups; SSH may be opened on any of them.
                for ni in inst.get("NetworkInterfaces", []):
                    groups |= {g["GroupId"] for g in ni.get("Groups", [])}
                hits = sorted(groups & open_groups)
                if not hits:
                    continue
                iid = inst["InstanceId"]
                arn = f"arn:{partition(acct.session, region)}:ec2:{region}:{acct.account_id or ''}:instance/{iid}"
                addrs = [inst["PublicIpAddress"]] if inst.get("PublicIpAddress") else []
                for ni in inst.get("NetworkInterfaces", []):
                    addrs += [
                        a["Ipv6Address"]
                        for a in ni.get("Ipv6Addresses", [])
                        if a.get("Ipv6Address")
                    ]
                name = next(
                    (t["Value"] for t in inst.get("Tags", []) if t.get("Key") == "Name"), iid
                )
                inv.facts.append(
                    Fact(
                        kind="ec2_ssh",
                        account=acct.account_id,
                        region=region,
                        resource=arn,
                        name=name,
                        internal=not addrs,
                        data={
                            "instance_id": iid,
                            "security_groups": hits,
                            "public_addresses": addrs,
                            "private_ip": inst.get("PrivateIpAddress"),
                        },
                    )
                )
                for addr in addrs:
                    inv.inputs.append(
                        RawInput(
                            value=addr,
                            port=SSH_PORT,
                            protocol="ssh",
                            source="aws:ec2",
                            resource=arn,
                            location=f"{region} {iid} ({name})",
                            tags=input_tags,
                        )
                    )
    return inv
