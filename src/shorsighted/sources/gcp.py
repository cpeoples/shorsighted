"""GCP inventory over REST, read-only (GET only, ``cloud-platform.read-only`` scope).

Collects public hostnames to probe plus configuration facts: HTTPS/SSL proxy
SSL policies (TLS minimum and profile), Compute SSL certificates and
Certificate Manager certificates (managed vs self-managed, expiry), and
firewall rules that expose SSH to the internet.
"""

from __future__ import annotations

import functools
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from typing import Any

from shorsighted.sources.cloud.auth import gcp_token
from shorsighted.sources.cloud.collect import (
    DNS_PROBE_TYPES,
    SSH_PORT,
    add_input,
    covers_port,
    safe_step,
    select_services,
)
from shorsighted.sources.cloud.http import CloudApiError, ReadOnlyClient
from shorsighted.sources.errors import SourceError
from shorsighted.sources.inventory import Fact, Inventory

CRM = "https://cloudresourcemanager.googleapis.com/v1"
COMPUTE = "https://compute.googleapis.com/compute/v1"
DNS = "https://dns.googleapis.com/dns/v1"
CERTMGR = "https://certificatemanager.googleapis.com/v1"
ALL_SERVICES = ("dns", "lb", "certs", "firewall")
INTERNET = {"0.0.0.0/0", "::/0"}
DENIED_HINT = "needs roles/viewer or the service's viewer role"


@dataclass
class GcpOptions:
    projects: list[str] = field(default_factory=list)  # default: every ACTIVE project visible
    services: Collection[str] | None = None  # default: all
    include_private: bool = False
    client: ReadOnlyClient | None = None  # injected in tests


def collect(opts: GcpOptions) -> Inventory:
    services = select_services("GCP", opts.services, ALL_SERVICES)
    inv = Inventory()
    cli = opts.client or _default_client()
    try:
        projects = opts.projects or [
            p["projectId"]
            for p in cli.gcp_pages(f"{CRM}/projects", "projects")
            if p.get("lifecycleState", "ACTIVE") == "ACTIVE"
        ]
    except CloudApiError as exc:
        raise SourceError(f"GCP: cannot list projects: {exc}") from exc
    for project in projects:
        tag = f"[gcp {project}]"
        p_inv = Inventory()
        # The load-balancer and certificate steps both need these; a failed fetch isn't cached.
        ssl_certs = functools.cache(functools.partial(_aggregated_ssl_certs, cli, project))
        steps: list[tuple[str, Callable[..., None], tuple[Any, ...]]] = []
        if "dns" in services:
            steps.append(("cloud dns", _dns, (cli, project, p_inv, opts.include_private)))
        if "lb" in services:
            steps.append(("load balancers", _lb, (cli, project, p_inv, ssl_certs)))
        if "certs" in services:
            steps.append(("compute ssl certificates", _ssl_certs, (p_inv, project, ssl_certs)))
            steps.append(("certificate manager", _certmgr, (cli, project, p_inv)))
        if "firewall" in services:
            steps.append(("firewall ssh", _firewall_ssh, (cli, project, p_inv)))
        for label, fn, args in steps:
            safe_step(p_inv, f"{tag} {label}", DENIED_HINT, fn, *args)
        p_inv.scope[f"gcp:{project}"] = ["global", "all regions (aggregated)"]
        inv.extend(p_inv)
    return inv


def _default_client() -> ReadOnlyClient:
    token, _desc = gcp_token()
    return ReadOnlyClient(token)


def _aggregated_ssl_certs(cli: ReadOnlyClient, project: str) -> list[dict[str, Any]]:
    return list(cli.gcp_pages(f"{COMPUTE}/projects/{project}/aggregated/sslCertificates"))


def _input(
    inv: Inventory, value: str, rid: str, location: str, project: str, kind: str, **kw: Any
) -> None:
    add_input(inv, "gcp", f"project:{project}", value, rid, location, kind, **kw)


def _region(item: dict[str, Any]) -> str:
    link = item.get("region") or item.get("zone") or ""
    return link.rsplit("/", 1)[-1] if link else "global"


def _fact(
    inv: Inventory,
    kind: str,
    project: str,
    item: dict[str, Any],
    data: dict[str, Any],
    **kw: Any,
) -> None:
    inv.facts.append(
        Fact(
            kind=kind,
            account=project,
            region=kw.pop("region", _region(item)),
            resource=item.get("selfLink") or item.get("name", ""),
            name=kw.pop("name", item.get("name", "")),
            data=data,
            **kw,
        )
    )


def _dns(cli: ReadOnlyClient, project: str, inv: Inventory, include_private: bool) -> None:
    for zone in cli.gcp_pages(f"{DNS}/projects/{project}/managedZones", "managedZones"):
        private = zone.get("visibility") == "private"
        if private:
            if include_private:
                _fact(
                    inv,
                    "gcp_private_dns",
                    project,
                    zone,
                    {"dns_name": zone.get("dnsName")},
                    internal=True,
                )
            continue
        url = f"{DNS}/projects/{project}/managedZones/{zone['name']}/rrsets"
        for rr in cli.gcp_pages(url, "rrsets"):
            name = rr.get("name", "").rstrip(".")
            rtype = rr.get("type")
            if rtype in DNS_PROBE_TYPES:
                _input(
                    inv,
                    name,
                    zone.get("id", zone["name"]),
                    f"cloud dns zone {zone['name']}",
                    project,
                    "dns",
                )
            elif rtype == "MX":
                _input(
                    inv,
                    f"mx://{name}",
                    zone.get("id", zone["name"]),
                    f"cloud dns zone {zone['name']} MX",
                    project,
                    "dns",
                )


def _by_link(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {i["selfLink"]: i for i in items if i.get("selfLink")}


def _lb(
    cli: ReadOnlyClient,
    project: str,
    inv: Inventory,
    ssl_certs: Callable[[], list[dict[str, Any]]],
) -> None:
    base = f"{COMPUTE}/projects/{project}"
    policies = _by_link(list(cli.gcp_pages(f"{base}/aggregated/sslPolicies")))
    certs = _by_link(ssl_certs())
    proxies = [
        *(("https", p) for p in cli.gcp_pages(f"{base}/aggregated/targetHttpsProxies")),
        *(("ssl", p) for p in cli.gcp_pages(f"{base}/global/targetSslProxies")),
    ]
    rules_by_target: dict[str, list[dict[str, Any]]] = {}
    for rule in cli.gcp_pages(f"{base}/aggregated/forwardingRules"):
        rules_by_target.setdefault(rule.get("target", ""), []).append(rule)
    for kind, proxy in proxies:
        pol = policies.get(proxy.get("sslPolicy", "")) if proxy.get("sslPolicy") else None
        cert_names = [c.rsplit("/", 1)[-1] for c in proxy.get("sslCertificates", []) or []]
        domains: list[str] = []
        for link in proxy.get("sslCertificates", []) or []:
            c = certs.get(link) or {}
            domains += (
                (c.get("managed") or {}).get("domains", [])
                or c.get("subjectAlternativeNames", [])
                or []
            )
        fronting = (
            rules_by_target.get(proxy.get("selfLink", ""), []) if proxy.get("selfLink") else []
        )
        external = [
            r for r in fronting if str(r.get("loadBalancingScheme", "")).startswith("EXTERNAL")
        ]
        _fact(
            inv,
            "gcp_lb_proxy",
            project,
            proxy,
            {
                "proxy_type": kind,
                "ssl_policy": (pol or {}).get("name"),
                "min_tls_version": (pol or {}).get("minTlsVersion", "TLS_1_0"),
                "profile": (pol or {}).get("profile", "COMPATIBLE"),
                "certificates": cert_names,
                "certificate_map": proxy.get("certificateMap"),
                "domains": sorted(set(domains)),
                "addresses": [r.get("IPAddress") for r in external if r.get("IPAddress")],
                "ports": sorted({r.get("portRange", "") for r in external}),
            },
            internal=not external,
        )
        if not external:
            continue
        hosts = sorted({d for d in domains if not d.startswith("*")})
        for h in hosts:
            _input(inv, h, proxy["selfLink"], f"{kind} proxy {proxy['name']}", project, "lb")
        if not hosts:
            for r in external:
                port = _first_port(r.get("portRange", ""))
                if r.get("IPAddress"):
                    _input(
                        inv,
                        r["IPAddress"],
                        proxy["selfLink"],
                        f"{kind} proxy {proxy['name']} (no domain)",
                        project,
                        "lb",
                        port=port,
                    )


def _first_port(port_range: str) -> int | None:
    try:
        return int(port_range.split("-", 1)[0]) if port_range else None
    except ValueError:
        return None


def _ssl_certs(inv: Inventory, project: str, ssl_certs: Callable[[], list[dict[str, Any]]]) -> None:
    for c in ssl_certs():
        managed = c.get("type") == "MANAGED"
        _fact(
            inv,
            "gcp_ssl_certificate",
            project,
            c,
            {
                "type": c.get("type", "SELF_MANAGED"),
                "managed_status": (c.get("managed") or {}).get("status"),
                "domains": (c.get("managed") or {}).get("domains")
                or c.get("subjectAlternativeNames")
                or [],
                "not_after": c.get("expireTime"),
                "auto_renews": managed,
            },
        )


def _certmgr(cli: ReadOnlyClient, project: str, inv: Inventory) -> None:
    url = f"{CERTMGR}/projects/{project}/locations/-/certificates"
    for c in cli.gcp_pages(url, "certificates"):
        managed = "managed" in c
        loc = c.get("name", "").split("/locations/", 1)[-1].split("/", 1)[0] or "global"
        _fact(
            inv,
            "gcp_certmgr_certificate",
            project,
            c,
            {
                "type": "MANAGED" if managed else "SELF_MANAGED",
                "managed_state": (c.get("managed") or {}).get("state"),
                "domains": c.get("sanDnsnames") or (c.get("managed") or {}).get("domains") or [],
                "not_after": c.get("expireTime"),
                "scope": c.get("scope", "DEFAULT"),
                "auto_renews": managed,
            },
            region=loc,
            name=c.get("name", "").rsplit("/", 1)[-1],
        )


def _internet_ingress(rule: dict[str, Any]) -> set[str]:
    if rule.get("disabled") or rule.get("direction", "INGRESS") != "INGRESS":
        return set()
    return set(rule.get("sourceRanges", []) or []) & INTERNET


def _covers_ssh(entries: list[dict[str, Any]] | None) -> bool:
    """An ``allowed`` / ``denied`` list that includes TCP port 22."""
    for entry in entries or []:
        proto = entry.get("IPProtocol", "")
        if proto not in ("tcp", "all"):
            continue
        ports = entry.get("ports")
        if proto == "all" or not ports or any(covers_port(p, SSH_PORT) for p in ports):
            return True
    return False


def ssh_open_rule(rule: dict[str, Any]) -> bool:
    return bool(_internet_ingress(rule)) and _covers_ssh(rule.get("allowed"))


def _ssh_deny(rule: dict[str, Any]) -> bool:
    # A deny narrowed to destinationRanges may not cover the instance; ignore it
    # rather than hide a real exposure.
    return (
        bool(_internet_ingress(rule))
        and not rule.get("destinationRanges")
        and _covers_ssh(rule.get("denied"))
    )


def _priority(rule: dict[str, Any]) -> int:
    return int(rule.get("priority", 1000))


def _targets_all(rule: dict[str, Any]) -> bool:
    return not rule.get("targetTags") and not rule.get("targetServiceAccounts")


def _applies_to(rule: dict[str, Any], inst_tags: set[str], inst_sas: set[str]) -> bool:
    tags = set(rule.get("targetTags", []) or [])
    accounts = set(rule.get("targetServiceAccounts", []) or [])
    if tags and not tags & inst_tags:
        return False
    return not (accounts and not accounts & inst_sas)


def _shadows(deny: dict[str, Any], allow: dict[str, Any]) -> bool:
    """True if ``deny`` beats ``allow`` for every internet range ``allow`` opens.

    Lower priority numbers win and a deny wins a tie. Whether both apply to a
    given instance (target tags / service accounts) is checked by the caller.
    """
    return (
        deny.get("network") == allow.get("network")
        and _priority(deny) <= _priority(allow)
        and _internet_ingress(allow) <= _internet_ingress(deny)
    )


def _firewall_ssh(cli: ReadOnlyClient, project: str, inv: Inventory) -> None:
    base = f"{COMPUTE}/projects/{project}"
    rules = list(cli.gcp_pages(f"{base}/global/firewalls"))
    denies = [r for r in rules if _ssh_deny(r)]
    open_rules = [
        r
        for r in rules
        if ssh_open_rule(r) and not any(_targets_all(d) and _shadows(d, r) for d in denies)
    ]
    if not open_rules:
        return
    instances = list(cli.gcp_pages(f"{base}/aggregated/instances"))
    for rule in open_rules:
        net = rule.get("network")
        shadowing = [d for d in denies if _shadows(d, rule)]
        addrs: list[str] = []
        names: list[str] = []
        for inst in instances:
            if inst.get("status") != "RUNNING":
                continue
            inst_tags = set((inst.get("tags") or {}).get("items", []) or [])
            inst_sas = {s.get("email") for s in inst.get("serviceAccounts", []) or []}
            if not _applies_to(rule, inst_tags, inst_sas):
                continue
            if any(_applies_to(d, inst_tags, inst_sas) for d in shadowing):
                continue
            for nic in inst.get("networkInterfaces", []) or []:
                if net and nic.get("network") != net:
                    continue
                for ac in nic.get("accessConfigs", []) or []:
                    if ac.get("natIP"):
                        addrs.append(ac["natIP"])
                        names.append(inst.get("name", ""))
        _fact(
            inv,
            "gcp_firewall_ssh",
            project,
            rule,
            {
                "network": (net or "").rsplit("/", 1)[-1],
                "public_addresses": sorted(set(addrs)),
                "instances": sorted(set(names)),
            },
        )
        for a in sorted(set(addrs)):
            _input(
                inv,
                a,
                rule.get("selfLink", rule["name"]),
                f"firewall {rule['name']}",
                project,
                "firewall",
                port=SSH_PORT,
                protocol="ssh",
            )
