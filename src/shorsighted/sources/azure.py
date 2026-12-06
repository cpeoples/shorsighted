"""Azure inventory over ARM REST, read-only (GET only; use the built-in Reader role).

Collects public hostnames to probe plus configuration facts the probe can't
see: Front Door / Application Gateway / App Service TLS minimums, App Service
certificate expiry, and NSG rules that expose SSH to the internet.
"""

from __future__ import annotations

import functools
import ipaddress
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from typing import Any

from shorsighted.sources.cloud.auth import azure_token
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

ARM = "https://management.azure.com"
API = {
    "subscriptions": "2022-12-01",
    "dns": "2018-05-01",
    "private_dns": "2020-06-01",
    "cdn": "2024-02-01",
    "frontdoor_classic": "2021-06-01",
    "network": "2023-09-01",
    "web": "2023-12-01",
}
ALL_SERVICES = ("dns", "frontdoor", "appgw", "appservice", "nsg")
INTERNET = {"*", "internet", "0.0.0.0/0", "::/0", "any"}
# Predefined Application Gateway policies and the TLS minimum each implies.
APPGW_POLICY_MIN = {
    "AppGwSslPolicy20150501": "TLSv1_0",
    "AppGwSslPolicy20170401": "TLSv1_1",
    "AppGwSslPolicy20170401S": "TLSv1_2",
    "AppGwSslPolicy20220101": "TLSv1_2",
    "AppGwSslPolicy20220101S": "TLSv1_2",
}


@dataclass
class AzureOptions:
    subscriptions: list[str] = field(default_factory=list)  # default: every one the credential sees
    services: Collection[str] | None = None  # default: all
    include_private: bool = False
    client: ReadOnlyClient | None = None  # injected in tests


def collect(opts: AzureOptions) -> Inventory:
    services = select_services("Azure", opts.services, ALL_SERVICES)
    inv = Inventory()
    cli = opts.client or _default_client()
    try:
        subs = opts.subscriptions or [
            s["subscriptionId"]
            for s in cli.azure_pages(f"{ARM}/subscriptions", API["subscriptions"])
            if s.get("state", "Enabled") == "Enabled"
        ]
    except CloudApiError as exc:
        raise SourceError(f"Azure: cannot list subscriptions: {exc}") from exc
    for sub in subs:
        tag = f"[azure {sub}]"
        sub_inv = Inventory()
        # Both the gateway and NSG steps need the public IPs; a failed fetch isn't cached.
        ips = functools.cache(functools.partial(_public_ips, cli, sub))
        steps: list[tuple[str, Callable[..., None], tuple[Any, ...]]] = []
        if "dns" in services:
            steps.append(("dns", _dns, (cli, sub, sub_inv, opts.include_private)))
        if "frontdoor" in services:
            steps.append(("frontdoor", _frontdoor, (cli, sub, sub_inv)))
            steps.append(("frontdoor (classic)", _frontdoor_classic, (cli, sub, sub_inv)))
        if "appgw" in services:
            steps.append(("application gateway", _appgw, (cli, sub, sub_inv, ips)))
        if "appservice" in services:
            steps.append(("app service", _appservice, (cli, sub, sub_inv)))
        if "nsg" in services:
            steps.append(("nsg ssh", _nsg_ssh, (cli, sub, sub_inv, ips)))
        for label, fn, args in steps:
            safe_step(sub_inv, f"{tag} {label}", "needs Reader", fn, *args)
        sub_inv.scope[f"azure:{sub}"] = ["all"]
        inv.extend(sub_inv)
    return inv


def _default_client() -> ReadOnlyClient:
    token, _desc = azure_token()
    return ReadOnlyClient(token)


def _list(cli: ReadOnlyClient, sub: str, provider: str, api: str) -> Iterator[dict[str, Any]]:
    return cli.azure_pages(f"{ARM}/subscriptions/{sub}/providers/{provider}", api)


def _rg(resource_id: str) -> str:
    parts = resource_id.split("/")
    try:
        return parts[parts.index("resourceGroups") + 1]
    except (ValueError, IndexError):
        return ""


def _input(
    inv: Inventory, value: str, rid: str, location: str, sub: str, kind: str, **kw: Any
) -> None:
    add_input(inv, "azure", f"subscription:{sub}", value, rid, location, kind, **kw)


def _fact(
    inv: Inventory, kind: str, sub: str, res: dict[str, Any], data: dict[str, Any], **kw: Any
) -> None:
    inv.facts.append(
        Fact(
            kind=kind,
            account=sub,
            region=res.get("location"),
            resource=res.get("id", ""),
            name=kw.pop("name", res.get("name", "")),
            data={"resource_group": _rg(res.get("id", "")), **data},
            **kw,
        )
    )


def _dns(cli: ReadOnlyClient, sub: str, inv: Inventory, include_private: bool) -> None:
    for zone in _list(cli, sub, "Microsoft.Network/dnszones", API["dns"]):
        zname = zone["name"].rstrip(".")
        for rs in cli.azure_pages(f"{ARM}{zone['id']}/recordsets", API["dns"]):
            rtype = rs.get("type", "").rsplit("/", 1)[-1]
            rel = rs.get("name", "@")
            fqdn = zname if rel == "@" else f"{rel}.{zname}"
            if rtype in DNS_PROBE_TYPES:
                _input(inv, fqdn, zone["id"], f"dns zone {zname}", sub, "dns")
            elif rtype == "MX":
                _input(inv, f"mx://{fqdn}", zone["id"], f"dns zone {zname} MX", sub, "dns")
    if include_private:
        for zone in _list(cli, sub, "Microsoft.Network/privateDnsZones", API["private_dns"]):
            _fact(inv, "azure_private_dns", sub, zone, {}, internal=True)


def _frontdoor(cli: ReadOnlyClient, sub: str, inv: Inventory) -> None:
    """Front Door Standard/Premium (and Azure CDN) profiles under Microsoft.Cdn."""
    for prof in _list(cli, sub, "Microsoft.Cdn/profiles", API["cdn"]):
        sku = (prof.get("sku") or {}).get("name", "")
        if not sku.endswith("AzureFrontDoor"):
            continue  # classic Azure CDN SKUs: endpoints listed separately, rarely custom TLS
        for ep in cli.azure_pages(f"{ARM}{prof['id']}/afdEndpoints", API["cdn"]):
            host = (ep.get("properties") or {}).get("hostName")
            if host:
                _input(inv, host, ep["id"], f"front door {prof['name']}", sub, "frontdoor")
        for cd in cli.azure_pages(f"{ARM}{prof['id']}/customDomains", API["cdn"]):
            p = cd.get("properties") or {}
            tls = p.get("tlsSettings") or {}
            host = p.get("hostName", "")
            _fact(
                inv,
                "azure_frontdoor_domain",
                sub,
                cd,
                {
                    "profile": prof["name"],
                    "sku": sku,
                    "host_name": host,
                    "minimum_tls_version": tls.get("minimumTlsVersion"),
                    "certificate_type": tls.get("certificateType"),
                    "validation_state": p.get("domainValidationState"),
                },
                name=host or cd.get("name", ""),
            )
            if host:
                _input(
                    inv,
                    host,
                    cd["id"],
                    f"front door {prof['name']} custom domain",
                    sub,
                    "frontdoor",
                )


def _frontdoor_classic(cli: ReadOnlyClient, sub: str, inv: Inventory) -> None:
    for fd in _list(cli, sub, "Microsoft.Network/frontDoors", API["frontdoor_classic"]):
        for fe in (fd.get("properties") or {}).get("frontendEndpoints", []) or []:
            p = fe.get("properties") or {}
            https = p.get("customHttpsConfiguration") or {}
            host = p.get("hostName", "")
            _fact(
                inv,
                "azure_frontdoor_classic",
                sub,
                fd,
                {
                    "host_name": host,
                    "minimum_tls_version": https.get("minimumTlsVersion"),
                    "certificate_source": https.get("certificateSource"),
                },
                name=host or fd.get("name", ""),
            )
            if host:
                _input(inv, host, fd["id"], f"front door (classic) {fd['name']}", sub, "frontdoor")


def _public_ips(cli: ReadOnlyClient, sub: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for ip in _list(cli, sub, "Microsoft.Network/publicIPAddresses", API["network"]):
        p = ip.get("properties") or {}
        out[ip["id"].lower()] = {
            "ip": p.get("ipAddress"),
            "fqdn": (p.get("dnsSettings") or {}).get("fqdn"),
        }
    return out


def appgw_min_tls(policy: dict[str, Any] | None) -> tuple[str, str]:
    """(policy name, effective minimum TLS version) for an Application Gateway sslPolicy.

    No sslPolicy at all means the platform default, which for gateways created
    before 2023 is AppGwSslPolicy20150501 (TLS 1.0).
    """
    if not policy:
        return "default (AppGwSslPolicy20150501)", "TLSv1_0"
    name = policy.get("policyName") or ""
    if policy.get("policyType", "").startswith("Custom"):
        return f"custom ({policy.get('policyType')})", policy.get("minProtocolVersion") or "TLSv1_2"
    return name, APPGW_POLICY_MIN.get(name, policy.get("minProtocolVersion") or "unknown")


PublicIps = Callable[[], dict[str, dict[str, Any]]]


def _appgw(cli: ReadOnlyClient, sub: str, inv: Inventory, ips: PublicIps) -> None:
    for gw in _list(cli, sub, "Microsoft.Network/applicationGateways", API["network"]):
        p = gw.get("properties") or {}
        listeners = [
            ln
            for ln in p.get("httpListeners", []) or []
            if (ln.get("properties") or {}).get("protocol") == "Https"
        ]
        if not listeners:
            continue
        name, min_tls = appgw_min_tls(p.get("sslPolicy"))
        hosts: list[str] = []
        for ln in listeners:
            lp = ln.get("properties") or {}
            hosts += [h for h in [lp.get("hostName"), *(lp.get("hostNames") or [])] if h]
        public: list[str] = []
        for fe in p.get("frontendIPConfigurations", []) or []:
            pip = ((fe.get("properties") or {}).get("publicIPAddress") or {}).get("id")
            if pip:
                info = ips().get(pip.lower()) or {}
                public += [v for v in (info.get("fqdn"), info.get("ip")) if v]
        _fact(
            inv,
            "azure_appgw",
            sub,
            gw,
            {
                "ssl_policy": name,
                "minimum_tls_version": min_tls,
                "sku": (p.get("sku") or {}).get("tier"),
                "host_names": sorted(set(hosts)),
                "public_endpoints": public,
            },
            internal=not public,
        )
        if public:
            for h in sorted(set(hosts)) or public:
                _input(inv, h, gw["id"], f"application gateway {gw['name']}", sub, "appgw")


def _appservice(cli: ReadOnlyClient, sub: str, inv: Inventory) -> None:
    for site in _list(cli, sub, "Microsoft.Web/sites", API["web"]):
        p = site.get("properties") or {}
        if p.get("state") not in (None, "Running"):
            continue
        cfg = (
            cli.get(f"{ARM}{site['id']}/config/web", {"api-version": API["web"]}).get("properties")
            or {}
        )
        hosts = [h for h in p.get("hostNames", []) or [] if h]
        _fact(
            inv,
            "azure_appservice",
            sub,
            site,
            {
                "host_names": hosts,
                "min_tls_version": cfg.get("minTlsVersion"),
                "scm_min_tls_version": cfg.get("scmMinTlsVersion"),
                "https_only": p.get("httpsOnly"),
                "public_network_access": p.get("publicNetworkAccess"),
            },
            internal=p.get("publicNetworkAccess") == "Disabled",
        )
        if p.get("publicNetworkAccess") != "Disabled":
            for h in hosts:
                _input(inv, h, site["id"], f"app service {site['name']}", sub, "appservice")
    for cert in _list(cli, sub, "Microsoft.Web/certificates", API["web"]):
        p = cert.get("properties") or {}
        _fact(
            inv,
            "azure_appservice_cert",
            sub,
            cert,
            {
                "subject_name": p.get("subjectName"),
                "host_names": p.get("hostNames") or [],
                "issuer": p.get("issuer"),
                "not_after": p.get("expirationDate"),
                "key_vault_id": p.get("keyVaultId"),
                "managed": bool(p.get("canonicalName"))
                and not p.get("keyVaultId")
                and not p.get("pfxBlob"),
            },
            name=p.get("subjectName") or cert.get("name", ""),
        )


def _internet_sources(p: dict[str, Any]) -> set[str]:
    sources = [p.get("sourceAddressPrefix"), *(p.get("sourceAddressPrefixes") or [])]
    return {s.lower() for s in sources if s and s.lower() in INTERNET}


def _matches_ssh(p: dict[str, Any]) -> bool:
    """Inbound TCP to port 22 from (part of) the internet, whatever the access."""
    if p.get("direction") != "Inbound" or not _internet_sources(p):
        return False
    if (p.get("protocol") or "*").lower() not in ("*", "tcp"):
        return False
    ports = [p.get("destinationPortRange"), *(p.get("destinationPortRanges") or [])]
    return any(covers_port(r, SSH_PORT) for r in ports if r)


def _covers(deny: set[str], allowed: set[str]) -> bool:
    """A Deny from ``deny`` blocks every internet source an Allow names."""
    return bool(deny & {"*", "internet", "any"}) or allowed <= deny


def ssh_open_rules(rules: list[dict[str, Any]]) -> list[str]:
    """Allow rules that let the internet reach SSH, honouring Deny rules.

    An NSG evaluates rules in ascending priority and stops at the first match,
    so a higher-priority Deny for port 22 from the internet shadows later Allows.
    A Deny aimed at specific destinations isn't treated as covering, to avoid
    hiding a real exposure.
    """
    denies: list[set[str]] = []
    out: list[str] = []
    for r in sorted(rules, key=lambda r: (r.get("properties") or {}).get("priority", 65000)):
        p = r.get("properties") or {}
        if not _matches_ssh(p):
            continue
        if p.get("access") == "Deny":
            dest = [p.get("destinationAddressPrefix"), *(p.get("destinationAddressPrefixes") or [])]
            if all(d in (None, "*") for d in dest) and not p.get(
                "destinationApplicationSecurityGroups"
            ):
                denies.append(_internet_sources(p))
        elif p.get("access") == "Allow":
            allowed = _internet_sources(p)
            if not any(_covers(d, allowed) for d in denies):
                out.append(r["name"])
    return out


def _nsg_ssh(cli: ReadOnlyClient, sub: str, inv: Inventory, ips: PublicIps) -> None:
    open_nsgs: dict[str, tuple[dict[str, Any], list[str]]] = {}
    nsg_of_subnet: dict[str, str] = {}
    for nsg in _list(cli, sub, "Microsoft.Network/networkSecurityGroups", API["network"]):
        props = nsg.get("properties") or {}
        key = nsg["id"].lower()
        for s in props.get("subnets") or []:
            nsg_of_subnet[(s.get("id") or "").lower()] = key
        rules = ssh_open_rules(props.get("securityRules", []) or [])
        if rules:
            open_nsgs[key] = (nsg, rules)
    if not open_nsgs:
        return
    addresses = ips()
    exposed: dict[str, list[str]] = {k: [] for k in open_nsgs}
    for nic in _list(cli, sub, "Microsoft.Network/networkInterfaces", API["network"]):
        np = nic.get("properties") or {}
        nic_nsg = ((np.get("networkSecurityGroup") or {}).get("id") or "").lower()
        for ipc in np.get("ipConfigurations", []) or []:
            ip_p = ipc.get("properties") or {}
            pip = ((ip_p.get("publicIPAddress") or {}).get("id") or "").lower()
            addr = (addresses.get(pip) or {}).get("ip")
            if not addr:
                continue
            subnet = ((ip_p.get("subnet") or {}).get("id") or "").lower()
            # Inbound traffic must pass both the subnet's NSG and the NIC's.
            attached = {k for k in (nic_nsg, nsg_of_subnet.get(subnet, "")) if k}
            if attached and attached <= open_nsgs.keys():
                for key in attached:
                    exposed[key].append(addr)
    for key, (nsg, rules) in open_nsgs.items():
        addrs = sorted(set(exposed[key]))
        _fact(inv, "azure_nsg_ssh", sub, nsg, {"rules": rules, "public_addresses": addrs})
        for a in addrs:
            try:
                ipaddress.ip_address(a)
            except ValueError:
                continue
            _input(
                inv,
                a,
                nsg["id"],
                f"nsg {nsg['name']} rule {', '.join(rules)}",
                sub,
                "nsg",
                port=SSH_PORT,
                protocol="ssh",
            )
