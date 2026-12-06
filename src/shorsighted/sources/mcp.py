"""Find the remote MCP servers that AI clients are configured to use.

Remote servers become TLS probe targets, as do the OAuth authorization servers
they advertise (RFC 9728), since MCP clients send tokens there too.

Secrets: MCP configs often hold API keys in ``env``, ``headers`` and URL paths
or query strings. Only scheme, host and port are recorded. ``env`` and
``headers`` are never read, and stdio servers are reported by name only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shorsighted.models import RawInput
from shorsighted.sources.cloud.http import open_https
from shorsighted.sources.inventory import Fact, Inventory
from shorsighted.targets.normalize import NormalizeError, normalize_host

URL_KEYS = ("url", "serverUrl", "httpUrl")  # Windsurf: serverUrl; Gemini CLI: httpUrl
MAX_METADATA_BYTES = 64 * 1024
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal")


def _ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address ``host`` spells, in any form connect() accepts (127.1, ::ffff:a.b.c.d)."""
    try:
        ip = ipaddress.ip_address(normalize_host(host))
    except (NormalizeError, ValueError):
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped  # Python 3.11 doesn't classify mapped addresses
    return ip


def is_loopback(host: str) -> bool:
    """localhost names and every loopback/unspecified IP literal: traffic stays on the machine."""
    name = host.strip("[]").rstrip(".").lower()
    if name == "localhost" or name.endswith(".localhost"):
        return True
    ip = _ip_literal(host)
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def is_non_public(host: str) -> bool:
    """A non-globally-routable IP literal, or a localhost/*.local/*.internal name."""
    name = host.strip("[]").rstrip(".").lower()
    if name == "localhost" or name.endswith(_LOCAL_SUFFIXES):
        return True
    ip = _ip_literal(host)
    return ip is not None and not ip.is_global


@dataclass(frozen=True)
class ConfigLocation:
    client: str
    path: Path
    key: str = "mcpServers"  # VS Code uses "servers"


def default_locations(
    home: Path | None = None, project: Path | None = None
) -> list[ConfigLocation]:
    home = home or Path.home()
    if sys.platform == "darwin":
        app_support = home / "Library" / "Application Support"
    elif sys.platform == "win32":
        app_support = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    else:
        app_support = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    locs = [
        ConfigLocation("cursor", home / ".cursor" / "mcp.json"),
        ConfigLocation("claude-desktop", app_support / "Claude" / "claude_desktop_config.json"),
        ConfigLocation("claude-code", home / ".claude.json"),
        ConfigLocation("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
        ConfigLocation("vscode", app_support / "Code" / "User" / "mcp.json", key="servers"),
        ConfigLocation("gemini-cli", home / ".gemini" / "settings.json"),
    ]
    if project is not None:
        locs += [
            ConfigLocation("cursor (project)", project / ".cursor" / "mcp.json"),
            ConfigLocation("claude-code (project)", project / ".mcp.json"),
            ConfigLocation("vscode (project)", project / ".vscode" / "mcp.json", key="servers"),
        ]
    return locs


@dataclass
class McpOptions:
    files: list[Path] = field(default_factory=list)  # explicit configs (any client's format)
    project: Path | None = None
    use_defaults: bool = True
    follow_oauth: bool = True
    home: Path | None = None
    fetch: Callable[[str], tuple[int, bytes]] | None = None  # injected in tests


@dataclass
class McpServer:
    name: str
    client: str
    config: str  # path of the config file (no contents)
    transport: str  # "http" | "stdio" | "stdio->remote"
    scheme: str = ""
    host: str = ""
    port: int | None = None
    path_redacted: bool = False


def redact(url: str) -> tuple[str, str, int | None, bool] | None:
    """(scheme, host, port, had_path_or_query) with every secret-bearing part dropped."""
    try:
        u = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return None
    if u.scheme not in ("http", "https", "ws", "wss") or not u.hostname:
        return None
    try:
        port = u.port
    except ValueError:
        return None
    sensitive = bool(u.query or u.fragment or u.username or u.password) or any(
        _tokenish(seg) for seg in u.path.split("/")
    )
    return u.scheme, u.hostname.lower(), port, sensitive


def _tokenish(seg: str) -> bool:
    """A path segment that looks like a credential (long, high-entropy-ish), not /mcp or /v1/sse."""
    if len(seg) < 16:
        return False
    classes = sum(bool(re.search(p, seg)) for p in (r"[a-z]", r"[A-Z]", r"\d"))
    return classes >= 2 and not re.fullmatch(r"[a-z]+(?:-[a-z]+)*", seg)


def _servers_in(data: Any, key: str) -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(data, dict):
        return
    # Claude Code nests per-project servers under projects.<dir>.mcpServers.
    for container in [
        data,
        *((data.get("projects") or {}).values() if isinstance(data.get("projects"), dict) else []),
    ]:
        if not isinstance(container, dict):
            continue
        for k in {key, "mcpServers", "servers"}:
            block = container.get(k)
            if isinstance(block, dict):
                for name, cfg in block.items():
                    if isinstance(cfg, dict):
                        yield str(name), cfg
    # VS Code user settings.json: "mcp": {"servers": {...}}
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        for name, cfg in mcp["servers"].items():
            if isinstance(cfg, dict):
                yield str(name), cfg


def parse_config(text: str, loc: ConfigLocation) -> tuple[list[McpServer], list[str]]:
    warnings: list[str] = []
    try:
        data = json.loads(_strip_jsonc(text))
    except (ValueError, RecursionError) as exc:  # json recurses per nesting level
        return [], [f"{loc.path}: not valid JSON ({exc.__class__.__name__}); skipped"]
    out: list[McpServer] = []
    seen: set[tuple[str, str, int | None]] = set()
    for name, cfg in _servers_in(data, loc.key):
        if cfg.get("disabled") is True:
            continue
        url = next((cfg[k] for k in URL_KEYS if isinstance(cfg.get(k), str)), None)
        transport = "http"
        if url is None and isinstance(cfg.get("command"), str):
            # npx mcp-remote https://... is a stdio shim in front of a remote server.
            url = next(
                (
                    a
                    for a in cfg.get("args") or []
                    if isinstance(a, str) and a.startswith(("https://", "http://"))
                ),
                None,
            )
            transport = "stdio->remote" if url else "stdio"
        server = McpServer(name, loc.client, str(loc.path), transport)
        if url:
            parts = redact(url)
            if parts is None:
                warnings.append(f"{loc.client}: server {name!r} has an unparseable URL; skipped")
                continue
            server.scheme, server.host, server.port, server.path_redacted = parts
            k = (name, server.host, server.port)
            if k in seen:
                continue
            seen.add(k)
        out.append(server)
    return out, warnings


def _strip_jsonc(text: str) -> str:
    """VS Code mcp.json allows comments and trailing commas. One linear pass; strings untouched."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    comma: int | None = None  # index in out of a comma that may turn out to be trailing
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif c.isspace():
            out.append(c)
        else:
            if c in "}]" and comma is not None:
                out[comma] = ""
            comma = len(out) if c == "," else None
            in_str = c == '"'
            out.append(c)
        i += 1
    return "".join(out)


def _https_get(url: str, timeout: float = 8.0) -> tuple[int, bytes]:
    if not url.startswith("https://"):
        raise ValueError("refusing non-HTTPS metadata URL")
    req = urllib.request.Request(  # noqa: S310 - open_https enforces https
        url, headers={"Accept": "application/json", "User-Agent": "shorsighted (MCP metadata)"}
    )
    # Redirects are not followed: metadata must live at the origin we were given.
    return open_https(req, timeout, MAX_METADATA_BYTES)


def authorization_servers(
    origin: str, fetch: Callable[[str], tuple[int, bytes]]
) -> tuple[list[str], str | None]:
    """Issuer URLs from RFC 9728 protected-resource metadata at the server's origin.

    Only the origin-level document is requested: the path-specific variant
    would send the (possibly secret-bearing) MCP path to the network.
    """
    try:
        status, body = fetch(f"{origin}/.well-known/oauth-protected-resource")
    except (OSError, ValueError) as exc:
        return [], f"metadata fetch failed: {type(exc).__name__}"
    if status != 200:
        return [], None  # most MCP servers don't use OAuth; not an error
    try:
        doc = json.loads(body)
    except ValueError:
        return [], "protected-resource metadata is not JSON"
    servers = doc.get("authorization_servers") if isinstance(doc, dict) else None
    if not isinstance(servers, list):
        return [], None
    return [s for s in servers if isinstance(s, str)][:5], None


def collect(opts: McpOptions) -> Inventory:
    inv = Inventory()
    locs = [ConfigLocation("file", p) for p in opts.files]
    if opts.use_defaults:
        locs += default_locations(opts.home, opts.project)
    fetch = opts.fetch or _https_get
    servers: list[McpServer] = []
    for loc in locs:
        if not loc.path.is_file():
            continue
        try:
            text = loc.path.read_text(encoding="utf-8")
        except OSError as exc:
            inv.warnings.append(f"{loc.path}: unreadable ({exc.strerror}); skipped")
            continue
        except UnicodeDecodeError:
            inv.warnings.append(f"{loc.path}: not UTF-8; skipped")
            continue
        found, warns = parse_config(text, loc)
        servers += found
        inv.warnings += warns
    if not servers and not inv.warnings:
        inv.warnings.append("no MCP client configs with servers found")
    probed_issuers: set[str] = set()
    by_origin: dict[str, tuple[list[str], str | None]] = {}
    for s in servers:
        _record(inv, s)
        if not s.host or is_loopback(s.host) or s.scheme not in ("https", "wss"):
            continue
        if not opts.follow_oauth:
            continue
        origin = f"https://{_hostport(s.host, s.port)}"
        if origin not in by_origin:
            by_origin[origin] = authorization_servers(origin, fetch)
        issuers, err = by_origin[origin]
        if err:
            inv.warnings.append(f"mcp {s.name}: {err}")
        for issuer in issuers:
            parts = redact(issuer)
            if parts is None or parts[0] != "https":
                inv.facts.append(
                    _fact(
                        s, "mcp_auth_insecure", {"issuer_scheme": parts[0] if parts else "invalid"}
                    )
                )
                continue
            _scheme, host, port, _ = parts
            if is_non_public(host):
                # The issuer list comes from the remote server: don't let it aim probes inward.
                inv.warnings.append(
                    f"mcp {s.name}: authorization server {host!r} is not a public address; not probed"
                )
                continue
            # Every server records where its tokens go; each issuer is probed once.
            inv.facts.append(_fact(s, "mcp_auth_server", {"auth_host": host, "auth_port": port}))
            key = f"{host}:{port}"
            if key in probed_issuers:
                continue
            probed_issuers.add(key)
            inv.inputs.append(
                RawInput(
                    value=_hostport(host, port),
                    source="mcp:oauth",
                    location=f"authorization server for MCP server {s.name!r}",
                    tags=["mcp:oauth", f"mcp:server:{s.name}"],
                )
            )
    inv.scope["mcp"] = sorted({s.client for s in servers})
    return inv


def _hostport(host: str, port: int | None) -> str:
    """host or host:port (443 omitted), with IPv6 literals bracketed."""
    if ":" in host:
        host = f"[{host}]"
    return host if port in (None, 443) else f"{host}:{port}"


def _fact(s: McpServer, kind: str, extra: dict[str, Any] | None = None) -> Fact:
    data: dict[str, Any] = {
        "client": s.client,
        "config": s.config,
        "transport": s.transport,
        "scheme": s.scheme or None,
        "host": s.host or None,
        "port": s.port,
        "path_redacted": s.path_redacted,
        **(extra or {}),
    }
    return Fact(kind=kind, resource=f"{s.client}:{s.name}", name=s.name, data=data)


def _record(inv: Inventory, s: McpServer) -> None:
    if s.transport == "stdio":
        inv.facts.append(_fact(s, "mcp_stdio", None))
        return
    local = is_loopback(s.host)
    inv.facts.append(_fact(s, "mcp_remote", {"loopback": local}))
    if local or s.scheme in ("http", "ws"):
        return  # plaintext/loopback: reported by SSD-MCP, nothing to TLS-probe
    inv.inputs.append(
        RawInput(
            value=_hostport(s.host, s.port),
            source="mcp",
            location=f"{s.client} MCP server {s.name!r}",
            tags=["mcp", f"mcp:client:{s.client}", f"mcp:server:{s.name}"],
        )
    )
