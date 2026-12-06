"""Detect TLS-inspecting middleboxes and DNS-firewall block pages.

Behind one of these, the certificate, key exchange and TLS versions belong to
the proxy (or the block page the DNS filter redirected to), so grading them
would produce confident false positives about the target. The probe result is
marked as an error naming the product instead.

Matching is on issuer/subject names of CA certificates in the served chain
(and the leaf's issuer), and only when the leaf covers the requested name.
Public CAs are never named after these products.
"""

from __future__ import annotations

import re

from shorsighted.checks.lifetime import hostname_matches
from shorsighted.models import CertInfo, ProbeResult

PRODUCTS: tuple[tuple[str, str], ...] = (
    (r"Cisco Secure Access|Cisco Umbrella|OpenDNS", "Cisco Secure Access / Umbrella"),
    # BloxOne / Infoblox Threat Defense: blocked names resolve to a block page
    # whose certificate (issuer CN=infoblox.com) is minted for the requested host.
    (r"Infoblox", "Infoblox Threat Defense"),
    (r"Zscaler", "Zscaler"),
    (r"Netskope|goskope\.com", "Netskope"),
    (r"Palo Alto Networks|Prisma Access", "Palo Alto Networks"),
    (r"Fortinet|FortiGate|FortiProxy", "Fortinet"),
    (r"Forcepoint|Websense", "Forcepoint"),
    (
        r"Blue ?Coat|ProxySG|Symantec Web Security|Broadcom.*(?:WSS|Edge SWG)",
        "Broadcom/Symantec ProxySG",
    ),
    (r"Cloudflare for Teams|Gateway CA - Cloudflare", "Cloudflare Gateway"),
    (r"Menlo Security", "Menlo Security"),
    (r"\biboss\b", "iboss"),
    (r"Skyhigh|McAfee Web Gateway", "Skyhigh / McAfee Web Gateway"),
    (r"Cato Networks", "Cato Networks"),
    (r"Check ?Point.*(?:HTTPS|Inspection)|HTTPS Inspection", "Check Point"),
    (r"Sophos.*(?:SSL|Proxy|CA)", "Sophos"),
    (r"Barracuda", "Barracuda"),
    (r"WatchGuard", "WatchGuard"),
    (r"SonicWall|SonicWALL", "SonicWall"),
    (r"Lightspeed|Securly|GoGuardian|ContentKeeper", "web filter"),
    (r"Kaspersky", "Kaspersky"),
    (r"Avast|AVG Web", "Avast/AVG"),
    (r"ESET SSL Filter", "ESET"),
    (r"Bitdefender", "Bitdefender"),
    (r"mitmproxy", "mitmproxy"),
    (r"Charles Proxy", "Charles Proxy"),
    (r"DO_NOT_TRUST_Fiddler|Fiddler", "Fiddler"),
    (r"PortSwigger", "Burp Suite"),
)
_RE = [(re.compile(p, re.I), name) for p, name in PRODUCTS]


def _covers_host(leaf: CertInfo, host: str) -> bool:
    if leaf.san:
        return hostname_matches(host, leaf.san)
    cns = [v for k, _, v in (p.partition("=") for p in leaf.subject.split(",")) if k == "CN"]
    return hostname_matches(host, cns)


def detect(result: ProbeResult) -> tuple[str, str] | None:
    """(product, matched issuer DN) when a TLS-inspecting proxy served the chain.

    A proxy mints its certificate for the name the client asked for. A leaf
    that doesn't cover that name is the server's own (for example a FortiGate
    or SonicWall portal still on its factory certificate), so it is graded
    instead of being reported as interception.
    """
    if not result.chain or not _covers_host(result.chain[0], result.target.server_name):
        return None
    names = [result.chain[0].issuer]
    # CA certificates only: forcepoint.com sends its own leaf twice, and that
    # copy's subject (O=Forcepoint LLC) is not a proxy.
    names += [
        n
        for c in result.chain[1:]
        if c.is_ca and not c.from_trust_store
        for n in (c.subject, c.issuer)
    ]
    for dn in names:
        for rx, product in _RE:
            if rx.search(dn):
                return product, dn
    return None


def message(product: str, host: str) -> str:
    return (
        f"TLS interception by {product}: the certificate and key exchange seen are the "
        f"proxy's (or its block page's), not {host}'s. Re-run from a network without TLS "
        f"inspection or DNS filtering (or ask for a bypass for this host) to measure the "
        f"real server."
    )
