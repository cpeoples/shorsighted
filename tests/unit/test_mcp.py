"""MCP discovery source, SSD-MCP check, `scan mcp` CLI, and TLS-interception detection."""

from __future__ import annotations

import asyncio
import http.server
import json
import threading
import urllib.request
from pathlib import Path

import pytest
from typer.testing import CliRunner

from shorsighted import pipeline
from shorsighted.checks.mcp_config import check_mcp
from shorsighted.cli import app
from shorsighted.engine import clock
from shorsighted.models import KexProbe, KexStatus, ProbeResult, ProbeStatus, Severity, Target
from shorsighted.probe import interception
from shorsighted.probe.certinfo import cert_info
from shorsighted.sources import mcp
from shorsighted.sources.cloud import http as cloud_http
from shorsighted.sources.inventory import Inventory
from tests.fixtures.builders import CTX
from tests.fixtures.certs import NOW, make_cert

SECRETS = ("ghp_SECRET", "sk-NEVER", "aB3dE5fG7hJ9kL1mN3pQ", "secret-dir", "hunter2")

CONFIG = """{
  // comments and trailing commas, like VS Code
  "mcpServers": {
    "linear": {"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.linear.app/sse"]},
    "notion": {"url": "https://mcp.notion.com/mcp"},
    "github": {"url": "https://api.githubcopilot.com/mcp/",
               "headers": {"Authorization": "Bearer ghp_SECRET"}},
    "zapier": {"url": "https://mcp.zapier.com/api/mcp/s/aB3dE5fG7hJ9kL1mN3pQ/mcp"},
    "userinfo": {"url": "https://bob:hunter2@mcp.userinfo.example/mcp"},
    "plain": {"url": "http://mcp.example.org/sse"},
    "local": {"url": "http://localhost:3000/mcp"},
    "custom-port": {"serverUrl": "https://mcp.example.net:8443/mcp"},
    "fs": {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem", "/Users/me/secret-dir"],
           "env": {"API_KEY": "sk-NEVER"}},
    "off": {"url": "https://disabled.example.com", "disabled": true},
  },
}"""


def _loc(tmp_path: Path, text: str = CONFIG, key: str = "mcpServers") -> mcp.ConfigLocation:
    p = tmp_path / "mcp.json"
    p.write_text(text)
    return mcp.ConfigLocation("test", p, key)


def no_fetch(url: str) -> tuple[int, bytes]:
    return 404, b""


def _collect(tmp_path: Path, fetch=no_fetch, text: str = CONFIG) -> Inventory:  # type: ignore[no-untyped-def]
    p = tmp_path / "cfg.json"
    p.write_text(text)
    return mcp.collect(mcp.McpOptions(files=[p], use_defaults=False, fetch=fetch))


def test_parse_finds_remote_stdio_shim_and_stdio(tmp_path: Path) -> None:
    servers, warns = mcp.parse_config(CONFIG, _loc(tmp_path))
    by = {s.name: s for s in servers}
    assert warns == []
    assert "off" not in by
    assert by["linear"].transport == "stdio->remote" and by["linear"].host == "mcp.linear.app"
    assert by["notion"].transport == "http" and not by["notion"].path_redacted
    assert by["zapier"].path_redacted and by["userinfo"].path_redacted
    assert by["custom-port"].port == 8443
    assert by["fs"].transport == "stdio" and by["fs"].host == ""


@pytest.mark.parametrize(
    ("url", "flag"),
    [
        ("https://h/mcp", False),
        ("https://h/v1/sse", False),
        ("https://h/api/mcp/s/aB3dE5fG7hJ9kL1mN3pQ/mcp", True),
        ("https://h/mcp?api_key=x", True),
        ("https://u:p@h/", True),
        ("https://h/mcp#frag", True),
        ("https://h/model-context-protocol-server", False),
    ],
)
def test_redact_flags_only_credential_like_parts(url: str, flag: bool) -> None:
    parts = mcp.redact(url)
    assert parts is not None and parts[3] is flag


@pytest.mark.parametrize("url", ["ftp://h/x", "not a url", "https://", "https://h:99999/"])
def test_redact_rejects_junk(url: str) -> None:
    assert mcp.redact(url) is None


def test_vscode_and_claude_code_layouts(tmp_path: Path) -> None:
    vscode = '{"servers": {"a": {"type": "http", "url": "https://a.example/mcp"}}}'
    settings = '{"mcp": {"servers": {"b": {"url": "https://b.example/mcp"}}}}'
    claude = '{"projects": {"/repo": {"mcpServers": {"c": {"type": "sse", "url": "https://c.example/sse"}}}}}'
    for text, name in ((vscode, "a"), (settings, "b"), (claude, "c")):
        servers, _ = mcp.parse_config(text, _loc(tmp_path, text, key="servers"))
        assert [s.name for s in servers] == [name]


def test_invalid_json_is_a_warning_not_a_crash(tmp_path: Path) -> None:
    servers, warns = mcp.parse_config("{nope", _loc(tmp_path, "{nope"))
    assert servers == [] and "not valid JSON" in warns[0]


def test_default_locations_cover_major_clients(tmp_path: Path) -> None:
    clients = {loc.client for loc in mcp.default_locations(tmp_path, tmp_path)}
    assert {
        "cursor",
        "claude-desktop",
        "claude-code",
        "windsurf",
        "vscode",
        "cursor (project)",
    } <= clients


def test_collect_targets_only_https_non_loopback(tmp_path: Path) -> None:
    inv = _collect(tmp_path)
    values = sorted(i.value for i in inv.inputs)
    assert values == [
        "api.githubcopilot.com",
        "mcp.example.net:8443",
        "mcp.linear.app",
        "mcp.notion.com",
        "mcp.userinfo.example",
        "mcp.zapier.com",
    ]
    assert all("mcp" in i.tags for i in inv.inputs)


def test_no_secret_ever_reaches_inventory(tmp_path: Path) -> None:
    inv = _collect(tmp_path)
    blob = inv.model_dump_json()
    for s in SECRETS:
        assert s not in blob, s
    assert "/mcp" not in blob and "/sse" not in blob  # no paths at all


def test_oauth_metadata_adds_auth_servers_and_only_hits_origin(tmp_path: Path) -> None:
    seen: list[str] = []

    def fetch(url: str) -> tuple[int, bytes]:
        seen.append(url)
        if url.startswith("https://mcp.notion.com/"):
            return 200, json.dumps(
                {"authorization_servers": ["https://auth.notion.example"]}
            ).encode()
        if url.startswith("https://mcp.zapier.com/"):
            return 200, json.dumps({"authorization_servers": ["http://insecure.example"]}).encode()
        return 404, b""

    inv = _collect(tmp_path, fetch)
    assert all(u.endswith("/.well-known/oauth-protected-resource") for u in seen)
    assert not any("aB3dE5" in u for u in seen)
    assert not any("localhost" in u or "mcp.example.org" in u for u in seen)
    assert "https://mcp.example.net:8443/.well-known/oauth-protected-resource" in seen
    auth = [i for i in inv.inputs if i.source == "mcp:oauth"]
    assert [i.value for i in auth] == ["auth.notion.example"]
    assert any(f.kind == "mcp_auth_insecure" for f in inv.facts)


def test_oauth_fetch_errors_are_warnings(tmp_path: Path) -> None:
    def boom(url: str) -> tuple[int, bytes]:
        raise OSError("down")

    inv = _collect(tmp_path, boom)
    assert any("metadata fetch failed" in w for w in inv.warnings)


def test_shared_issuer_is_recorded_per_server_and_probed_once(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "a": {"url": "https://a.example/mcp"},
                    "b": {"url": "https://b.example/mcp"},
                    "a-again": {"url": "https://a.example/other"},
                }
            }
        )
    )
    seen: list[str] = []

    def fetch(url: str) -> tuple[int, bytes]:
        seen.append(url)
        return 200, json.dumps({"authorization_servers": ["https://login.example"]}).encode()

    inv = mcp.collect(mcp.McpOptions(files=[cfg], use_defaults=False, fetch=fetch))
    owners = sorted(f.name for f in inv.facts if f.kind == "mcp_auth_server")
    assert owners == ["a", "a-again", "b"]
    assert [i.value for i in inv.inputs if i.source == "mcp:oauth"] == ["login.example"]
    assert len(seen) == 2  # one metadata request per origin


def test_metadata_fetch_does_not_follow_redirects() -> None:
    """urllib would otherwise follow a 302 to the cloud metadata address."""

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/")
    status, _ = cloud_http.open_no_redirect(req, timeout=5)
    srv.server_close()
    assert status == 302


def test_https_get_refuses_plain_http() -> None:
    with pytest.raises(ValueError):
        mcp._https_get("http://example.com/.well-known/oauth-protected-resource")


def test_no_configs_found_warns(tmp_path: Path) -> None:
    inv = mcp.collect(mcp.McpOptions(use_defaults=True, home=tmp_path, fetch=no_fetch))
    assert inv.warnings == ["no MCP client configs with servers found"]


def test_check_mcp_findings(tmp_path: Path) -> None:
    def fetch(url: str) -> tuple[int, bytes]:
        if "notion" in url:
            return (
                200,
                b'{"authorization_servers": ["https://auth.notion.example", "http://bad.example"]}',
            )
        return 404, b""

    inv = _collect(tmp_path, fetch)
    fs = check_mcp(inv, CTX)
    by = {(f.title.split("'")[1], f.severity) for f in fs}
    assert ("plain", Severity.HIGH) in by
    assert ("zapier", Severity.LOW) in by and ("userinfo", Severity.LOW) in by
    assert ("notion", Severity.LOW) not in by  # plain /mcp path is not a secret
    assert ("local", Severity.HIGH) not in by
    assert ("fs", Severity.INFO) in by
    assert any(f.severity == Severity.HIGH and "non-HTTPS authorization" in f.title for f in fs)
    assert all(f.id == "SSD-MCP" for f in fs)
    assert not any(s in json.dumps([f.model_dump(mode="json") for f in fs]) for s in SECRETS)


def _intercepted_chain() -> list:  # type: ignore[type-arg]
    root = make_cert("Cisco Secure Access Root CA", "rsa2048", ca=True)
    sub = make_cert(
        "Cisco Secure Access Secondary SubCA p-csc-usw110-SG", "rsa2048", issuer=root, ca=True
    )
    leaf = make_cert("mcp.notion.com", "rsa2048", issuer=sub, days=5, sans=["mcp.notion.com"])
    return [cert_info(leaf.cert, "leaf"), cert_info(sub.cert, "intermediate")]


def test_interception_detected_from_issuer() -> None:
    t = Target(host="mcp.notion.com", port=443)
    res = ProbeResult(target=t, chain=_intercepted_chain())
    assert interception.detect(res) == ("Cisco Secure Access / Umbrella", res.chain[0].issuer)


def test_dns_firewall_block_page_detected() -> None:
    """Infoblox Threat Defense answers blocked names with a leaf-only block page."""
    ca = make_cert("infoblox.com", "rsa2048", ca=True)
    leaf = make_cert("roblox.com", "rsa2048", issuer=ca, sans=["roblox.com"])
    res = ProbeResult(
        target=Target(host="roblox.com", port=443), chain=[cert_info(leaf.cert, "leaf")]
    )
    assert interception.detect(res) == ("Infoblox Threat Defense", res.chain[0].issuer)


def test_appliance_factory_certificate_is_not_interception() -> None:
    """A FortiGate VPN portal on its factory cert is the server's own chain: grade it."""
    ca = make_cert("Fortinet Factory CA", "rsa2048", ca=True)
    leaf = make_cert("FGT60F0000000000", "rsa2048", issuer=ca, sans=["FGT60F0000000000"])
    res = ProbeResult(
        target=Target(host="vpn.example.com", port=443), chain=[cert_info(leaf.cert, "leaf")]
    )
    assert interception.detect(res) is None


def test_vendor_leaf_sent_twice_is_not_interception() -> None:
    """forcepoint.com repeats its own leaf (O=Forcepoint LLC) at the end of the chain."""
    root = make_cert("Sectigo Public Server Authentication Root R46", "rsa2048", ca=True)
    inter = make_cert(
        "Sectigo Public Server Authentication CA OV R36", "rsa2048", issuer=root, ca=True
    )
    leaf = make_cert("Forcepoint LLC", "rsa2048", issuer=inter, sans=["forcepoint.com"])
    leaf_info = cert_info(leaf.cert, "leaf")
    res = ProbeResult(
        target=Target(host="forcepoint.com", port=443),
        chain=[leaf_info, cert_info(inter.cert, "intermediate"), leaf_info],
    )
    assert interception.detect(res) is None


def test_public_ca_not_flagged() -> None:
    root = make_cert("ISRG Root X1", "rsa2048", ca=True)
    inter = make_cert("R11", "rsa2048", issuer=root, ca=True)
    leaf = make_cert("example.com", "p256", issuer=inter)
    res = ProbeResult(
        target=Target(host="example.com", port=443), chain=[cert_info(leaf.cert, "leaf")]
    )
    assert interception.detect(res) is None


def test_pipeline_marks_intercepted_target_error_not_failing_grade() -> None:
    clock.set_clock(lambda: NOW)
    try:
        scan = pipeline.Scan(pipeline.ScanOptions())
        t = Target(host="mcp.notion.com", port=443)
        probe = ProbeResult(
            target=t,
            ips=["192.0.2.1"],
            chain=_intercepted_chain(),
            chain_verified=False,
            kex=[KexProbe(ip="192.0.2.1", status=KexStatus.CLASSICAL_ONLY, tls_version="TLSv1.3")],
        )
        reported, summary, findings = scan.evaluate(probe)
    finally:
        clock.set_clock(None)
    assert summary.status == "error" and summary.grade == "-"
    assert "TLS interception by Cisco" in (summary.error or "")
    assert [f.title for f in findings] == [
        "Not measured: TLS interception by Cisco Secure Access / Umbrella"
    ]
    assert reported.status == ProbeStatus.TLS_ERROR and reported.error == summary.error
    assert probe.status == ProbeStatus.OK  # caller's object untouched


def test_intercepted_target_is_an_error_in_every_part_of_the_report() -> None:
    """Failure list, --include-probes and the streaming sinks all see the rewritten probe."""
    seen: list[ProbeStatus] = []

    class Sink:
        def target_done(self, probe, summary, findings):  # type: ignore[no-untyped-def]
            seen.append(probe.status)

    async def fake_probe(target, gate):  # type: ignore[no-untyped-def]
        return ProbeResult(target=target, ips=["192.0.2.1"], chain=_intercepted_chain())

    clock.set_clock(lambda: NOW)
    try:
        scan = pipeline.Scan(pipeline.ScanOptions(include_probes=True))
        report, failed = asyncio.run(
            scan.run([Target(host="mcp.notion.com", port=443)], [Sink()], probe=fake_probe)
        )
    finally:
        clock.set_clock(None)
    assert report.tls_failures == ["mcp.notion.com:443"]
    assert [p.status for p in report.probes] == [ProbeStatus.TLS_ERROR]
    assert seen == [ProbeStatus.TLS_ERROR]
    assert report.totals["error"] == 1 and not failed


def test_cli_scan_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock.set_clock(lambda: NOW)
    probed: list[str] = []

    async def fake_probe(target, cfg, trust, now, gate=None):  # type: ignore[no-untyped-def]
        probed.append(target.host)
        return ProbeResult(
            target=target,
            ips=["192.0.2.1"],
            kex=[
                KexProbe(
                    ip="192.0.2.1",
                    status=KexStatus.PQ_HYBRID,
                    tls_version="TLSv1.3",
                    group_name="X25519MLKEM768",
                )
            ],
        )

    monkeypatch.setattr(pipeline, "probe_target", fake_probe)
    monkeypatch.setattr(mcp, "_https_get", no_fetch)
    cfg = tmp_path / "mcp.json"
    cfg.write_text(CONFIG)
    try:
        res = CliRunner().invoke(
            app,
            [
                "scan",
                "mcp",
                "--no-defaults",
                "--config-file",
                str(cfg),
                "-f",
                "json",
                "-q",
                "--fail-on",
                "high",
            ],
        )
    finally:
        clock.set_clock(None)
    assert res.exit_code == 1, res.output  # plaintext MCP server is HIGH (--fail-on high)
    d = json.loads(res.output)
    assert "mcp.notion.com" in probed and "localhost" not in probed
    assert any(f["id"] == "SSD-MCP" and "plaintext" in f["title"] for f in d["findings"])
    for s in SECRETS:
        assert s not in res.output


def test_cli_scan_mcp_no_probe_makes_no_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbid(url: str) -> tuple[int, bytes]:
        raise AssertionError("network used with --no-probe")

    monkeypatch.setattr(mcp, "_https_get", forbid)
    cfg = tmp_path / "mcp.json"
    cfg.write_text(CONFIG)
    res = CliRunner().invoke(
        app,
        [
            "scan",
            "mcp",
            "--no-defaults",
            "--config-file",
            str(cfg),
            "--no-probe",
            "-f",
            "json",
            "-q",
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code in (0, 1), res.output


def test_jsonc_trailing_commas_comments_and_strings() -> None:
    # The old post-pass regex also deleted the comma inside "x, ]".
    text = '{"a": "x, ]", /* c */ "b": [1, 2,], // tail\n "c": "//not a comment",}'
    assert json.loads(mcp._strip_jsonc(text)) == {"a": "x, ]", "b": [1, 2], "c": "//not a comment"}


def test_deeply_nested_config_is_handled(tmp_path: Path) -> None:
    # Before 3.14 json recurses per level and fails; 3.14 parses it. Either way, no crash.
    servers, warns = mcp.parse_config("[" * 100_000 + "]" * 100_000, _loc(tmp_path))
    assert servers == []
    assert all("not valid JSON" in w for w in warns)


def test_non_utf8_config_is_a_warning(tmp_path: Path) -> None:
    p = tmp_path / "cfg.json"
    p.write_bytes(b'{"mcpServers": {"x": {"url": "https://h.example/\xff"}}}')
    inv = mcp.collect(mcp.McpOptions(files=[p], use_defaults=False, fetch=no_fetch))
    assert inv.inputs == [] and any("not UTF-8" in w for w in inv.warnings)


def test_ipv6_server_is_bracketed(tmp_path: Path) -> None:
    text = '{"mcpServers": {"v6": {"url": "https://[2001:db8::1]:8443/mcp"}}}'
    inv = _collect(tmp_path, text=text)
    assert [i.value for i in inv.inputs] == ["[2001:db8::1]:8443"]


def test_oauth_issuers_cannot_steer_probes_to_private_addresses(tmp_path: Path) -> None:
    hostile = [
        "https://10.0.0.5",
        "https://169.254.169.254/",
        "https://[::1]:8443",
        "https://[::ffff:127.0.0.1]",
        "https://[fd00::1]",
        "https://127.1",
        "https://localhost",
        "https://idp.corp.internal",
        "https://printer.local",
        "https://auth.public.example",
    ]

    def fetch(url: str) -> tuple[int, bytes]:
        if url.startswith("https://mcp.notion.com/"):
            return 200, json.dumps({"authorization_servers": hostile[:5]}).encode()
        if url.startswith("https://mcp.zapier.com/"):
            return 200, json.dumps({"authorization_servers": hostile[5:]}).encode()
        if url.startswith("https://api.githubcopilot.com/"):
            return 200, json.dumps({"authorization_servers": ["https://8.8.8.8"]}).encode()
        return 404, b""

    inv = _collect(tmp_path, fetch)
    auth = sorted(i.value for i in inv.inputs if i.source == "mcp:oauth")
    assert auth == ["8.8.8.8", "auth.public.example"]
    assert sum("not a public address" in w for w in inv.warnings) == len(hostile) - 1


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("app.localhost", True),
        ("127.0.0.1", True),
        ("127.1", True),
        ("::1", True),
        ("0:0:0:0:0:0:0:1", True),
        ("::ffff:127.0.0.1", True),
        ("0.0.0.0", True),
        ("10.0.0.5", False),  # private, but traffic leaves the machine: still HIGH over http
        ("mcp.example.com", False),
    ],
)
def test_is_loopback(host: str, loopback: bool) -> None:
    assert mcp.is_loopback(host) is loopback
