"""SSD-MCP: how AI clients connect to MCP servers (from their config files).

Remote servers and their OAuth authorization servers are probed by SSD-KEX
and SSD-CHAIN like any other target. This check reports what only the configs show.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from shorsighted.checks.base import CheckContext, register_config
from shorsighted.models import Finding, Severity
from shorsighted.sources.inventory import Fact, Inventory

CHECK_ID = "SSD-MCP"


def _finding(
    fact: Fact, rule: str, severity: Severity, title: str, remediation: str, **kw: Any
) -> Finding:
    d = fact.data
    return Finding(
        id=CHECK_ID,
        rule=rule,
        severity=severity,
        target=f"mcp:{fact.name} ({d['host']})" if d.get("host") else f"mcp:{fact.name}",
        title=title,
        evidence={k: v for k, v in d.items() if v is not None},
        remediation=remediation,
        tags=["mcp", f"mcp:client:{d.get('client')}"],
        **kw,
    )


def _remote(fact: Fact) -> list[Finding]:
    d = fact.data
    out: list[Finding] = []
    scheme = d.get("scheme")
    if d.get("loopback"):
        out.append(
            _finding(
                fact,
                "mcp.local",
                Severity.INFO,
                f"MCP server {fact.name!r} is local ({d.get('host')})",
                "None; loopback traffic doesn't leave the machine.",
                passed=True,
            )
        )
    elif scheme in ("http", "ws"):
        out.append(
            _finding(
                fact,
                "mcp.plaintext",
                Severity.HIGH,
                f"MCP server {fact.name!r} is reached over plaintext {scheme.upper()}",
                "Use an https:// URL. Tool calls, results and any bearer token cross the network unencrypted.",
            )
        )
    if d.get("path_redacted"):
        out.append(
            _finding(
                fact,
                "mcp.credential-in-url",
                Severity.LOW,
                f"MCP server {fact.name!r} URL appears to embed a credential",
                "If the path or query holds an API key (common with hosted MCP URLs), move it to an "
                "Authorization header or OAuth. Keys in URLs leak into logs, proxies and shell history.",
                detail="A query string, userinfo, or token-like path segment is present. ShorSighted never records it.",
            )
        )
    return out


def _stdio(fact: Fact) -> list[Finding]:
    return [
        _finding(
            fact,
            "mcp.stdio",
            Severity.INFO,
            f"MCP server {fact.name!r} runs locally over stdio (no network to probe)",
            "None for transport security; review what the command itself connects to.",
            passed=True,
        )
    ]


def _auth_server(fact: Fact) -> list[Finding]:
    return [
        _finding(
            fact,
            "mcp.auth-server",
            Severity.INFO,
            f"MCP server {fact.name!r} uses OAuth authorization server {fact.data.get('auth_host')}",
            "Probed as a target: its TLS / PQ posture protects the tokens MCP clients obtain.",
            passed=True,
        )
    ]


def _auth_insecure(fact: Fact) -> list[Finding]:
    return [
        _finding(
            fact,
            "mcp.auth-plaintext",
            Severity.HIGH,
            f"MCP server {fact.name!r} advertises a non-HTTPS authorization server",
            "Authorization servers must be https:// (MCP authorization spec, OAuth 2.1).",
        )
    ]


_BY_KIND: dict[str, Callable[[Fact], list[Finding]]] = {
    "mcp_remote": _remote,
    "mcp_stdio": _stdio,
    "mcp_auth_server": _auth_server,
    "mcp_auth_insecure": _auth_insecure,
}


@register_config(
    CHECK_ID,
    "MCP client connections",
    "Remote MCP servers over plaintext HTTP, secrets embedded in server URLs, "
    "and which OAuth authorization servers MCP tokens go to.",
)
def check_mcp(inv: Inventory, ctx: CheckContext) -> list[Finding]:
    return [
        finding
        for fact in inv.facts
        if (handler := _BY_KIND.get(fact.kind))
        for finding in handler(fact)
    ]
