"""SSD-CLOUD-CONFIG: Azure and GCP configuration (no network needed).

Post-quantum key exchange on these platforms is decided at the provider's edge,
not by a customer setting, so the live SSD-KEX probe is the authority for it.
This check covers what the probe cannot see: configured TLS minimums,
certificates that won't renew themselves, and SSH exposure.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from shorsighted.checks.base import CheckContext, register_config
from shorsighted.checks.config_common import (
    allows_legacy_tls,
    config_finding,
    deadline_date,
    parse_expiry,
)
from shorsighted.checks.lifetime import days_left
from shorsighted.models import Finding, Severity
from shorsighted.sources.inventory import Fact, Inventory

CHECK_ID = "SSD-CLOUD-CONFIG"


def _finding(
    fact: Fact, rule: str, severity: Severity, title: str, remediation: str, **kw: Any
) -> Finding:
    if fact.kind.startswith("gcp_"):
        cloud, scope = "gcp", "project"
    else:
        cloud, scope = "azure", "subscription"
    return config_finding(
        CHECK_ID, fact, severity, title, remediation, cloud=cloud, scope=scope, rule=rule, **kw
    )


def _frontdoor_domain(fact: Fact, ctx: CheckContext) -> list[Finding]:
    minimum = fact.data.get("minimum_tls_version")
    if not allows_legacy_tls(minimum):
        return []
    return [
        _finding(
            fact,
            "cloud.frontdoor-legacy-tls",
            Severity.MEDIUM,
            f"Front Door custom domain allows legacy TLS (minimum {minimum})",
            "Set the custom domain's minimum TLS version to 1.2.",
        )
    ]


def _appgw(fact: Fact, ctx: CheckContext) -> list[Finding]:
    minimum = fact.data.get("minimum_tls_version")
    if not allows_legacy_tls(minimum):
        return []
    return [
        _finding(
            fact,
            "cloud.appgw-legacy-tls",
            Severity.MEDIUM,
            f"Application Gateway SSL policy {fact.data.get('ssl_policy')} allows legacy TLS ({minimum})",
            "Use AppGwSslPolicy20220101S (TLS 1.2+, includes TLS 1.3) or a custom policy with minimum TLSv1_2.",
        )
    ]


def _appservice(fact: Fact, ctx: CheckContext) -> list[Finding]:
    d = fact.data
    out = [
        _finding(
            fact,
            "cloud.appservice-legacy-tls",
            Severity.MEDIUM,
            f"App Service {label} allows TLS {d.get(setting)}",
            f"Set {setting.replace('_', ' ')} to 1.2 (or 1.3) in the site configuration.",
        )
        for setting, label in (
            ("min_tls_version", "site"),
            ("scm_min_tls_version", "SCM/Kudu endpoint"),
        )
        if allows_legacy_tls(d.get(setting))
    ]
    if d.get("https_only") is False and d.get("public_network_access") != "Disabled":
        out.append(
            _finding(
                fact,
                "cloud.appservice-http",
                Severity.LOW,
                "App Service accepts plain HTTP (httpsOnly is off)",
                "Enable HTTPS Only so HTTP requests are redirected.",
            )
        )
    return out


def _gcp_lb_proxy(fact: Fact, ctx: CheckContext) -> list[Finding]:
    minimum, profile = fact.data.get("min_tls_version"), fact.data.get("profile")
    policy = fact.data.get("ssl_policy") or "(none: GCP default, TLS 1.0 / COMPATIBLE)"
    if allows_legacy_tls(minimum):
        return [
            _finding(
                fact,
                "cloud.lb-legacy-tls",
                Severity.LOW if fact.internal else Severity.MEDIUM,
                f"Load balancer SSL policy {policy} allows legacy TLS ({minimum})",
                "Attach an SSL policy with minTlsVersion TLS_1_2 and profile MODERN or RESTRICTED.",
            )
        ]
    if profile == "COMPATIBLE":
        return [
            _finding(
                fact,
                "cloud.lb-compatible",
                Severity.LOW,
                f"Load balancer SSL policy {policy} uses the COMPATIBLE profile",
                "Use the MODERN or RESTRICTED profile to drop CBC and non-forward-secret suites.",
            )
        ]
    return []


def _ssh_rule(fact: Fact, ctx: CheckContext) -> list[Finding]:
    addrs = fact.data.get("public_addresses") or []
    what = "NSG" if fact.kind == "azure_nsg_ssh" else "Firewall rule"
    exposure = f" to {len(addrs)} public address(es)" if addrs else " (no public instance attached)"
    return [
        _finding(
            fact,
            "cloud.ssh-open",
            Severity.LOW if addrs else Severity.INFO,
            f"{what} {fact.name} allows SSH (22) from the internet{exposure}",
            "Restrict SSH to known ranges or use Bastion / IAP TCP forwarding; SSD-SSH probes the PQ status.",
        )
    ]


def _private_dns(fact: Fact, ctx: CheckContext) -> list[Finding]:
    return [
        _finding(
            fact,
            "cloud.private-zone",
            Severity.INFO,
            "Private DNS zone (config only, not probed)",
            "None; run ShorSighted from inside the network to probe these names.",
            passed=True,
        )
    ]


def _certificate(fact: Fact, ctx: CheckContext) -> list[Finding]:
    d = fact.data
    out: list[Finding] = []
    auto = bool(d.get("auto_renews") or d.get("managed"))
    if not auto and d.get("type") != "MANAGED":
        out.append(
            _finding(
                fact,
                "cloud.cert-no-renew",
                Severity.MEDIUM,
                "Self-managed certificate does not auto-renew",
                "Use a Google-managed / App Service managed certificate, or automate renewal: "
                f"maximum lifetimes drop to 100 days on {deadline_date(ctx, 'cabf-lifetime-100d')} "
                f"and 47 days by {deadline_date(ctx, 'cabf-lifetime-47d').year}.",
                deadline_id="cabf-lifetime-100d",
            )
        )
    expiry = parse_expiry(d.get("not_after"))
    if expiry:
        days = days_left(expiry, ctx.now)
        if days < 0:
            # HIGH: unlike ACM (CRITICAL in use, MEDIUM unused), these facts don't say
            # whether anything still serves the certificate.
            out.append(
                _finding(
                    fact,
                    "cloud.cert-expired",
                    Severity.HIGH,
                    f"Certificate expired {expiry.date()}",
                    "Renew or replace it now.",
                )
            )
        elif days <= ctx.expiry_warn_days and not auto:
            out.append(
                _finding(
                    fact,
                    "cloud.cert-expiring",
                    Severity.HIGH,
                    f"Certificate expires in {int(days)} days",
                    "Renew it.",
                )
            )
    state = d.get("managed_status") or d.get("managed_state")
    if state and state != "ACTIVE":
        out.append(
            _finding(
                fact,
                "cloud.cert-inactive",
                Severity.MEDIUM,
                f"Managed certificate is not active ({state})",
                "Check DNS authorization / that the domains point at the load balancer.",
            )
        )
    return out


_BY_KIND: dict[str, Callable[[Fact, CheckContext], list[Finding]]] = {
    "azure_frontdoor_domain": _frontdoor_domain,
    "azure_frontdoor_classic": _frontdoor_domain,
    "azure_appgw": _appgw,
    "azure_appservice": _appservice,
    "azure_appservice_cert": _certificate,
    "gcp_ssl_certificate": _certificate,
    "gcp_certmgr_certificate": _certificate,
    "gcp_lb_proxy": _gcp_lb_proxy,
    "azure_nsg_ssh": _ssh_rule,
    "gcp_firewall_ssh": _ssh_rule,
    "azure_private_dns": _private_dns,
    "gcp_private_dns": _private_dns,
}


@register_config(
    CHECK_ID,
    "Azure / GCP configuration",
    "Front Door, Application Gateway, App Service and GCP load-balancer TLS minimums; "
    "self-managed certificates; SSH open to the internet.",
)
def check_cloud(inv: Inventory, ctx: CheckContext) -> list[Finding]:
    return [
        finding
        for fact in inv.facts
        if (handler := _BY_KIND.get(fact.kind))
        for finding in handler(fact, ctx)
    ]
