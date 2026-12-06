"""ShorSighted as an MCP server: JSON-RPC protocol handling, tools, and the scan policy."""

from __future__ import annotations

import asyncio
import io
import json
from typing import Any

import pytest

from shorsighted import mcp_server as M
from shorsighted.engine import clock
from shorsighted.models import KexProbe, KexStatus, ProbeResult, Target
from tests.fixtures.certs import NOW


@pytest.fixture(autouse=True)
def frozen() -> Any:
    clock.set_clock(lambda: NOW)
    yield
    clock.set_clock(None)


def public(host: str) -> list[str]:
    return {"internal.example": ["10.0.0.5"], "rebind.example": ["93.184.215.14", "127.0.0.1"]}.get(
        host, ["93.184.215.14"]
    )


probed: list[str] = []


async def fake_probe(target: Target, gate: Any) -> ProbeResult:
    probed.append(target.host)
    pq = target.host.startswith("pq")
    return ProbeResult(
        target=target,
        ips=["93.184.215.14"],
        kex=[
            KexProbe(
                ip="93.184.215.14",
                status=KexStatus.PQ_HYBRID if pq else KexStatus.CLASSICAL_ONLY,
                tls_version="TLSv1.3",
                group_name="X25519MLKEM768" if pq else "x25519",
            )
        ],
    )


def cfg(**policy: Any) -> M.ServerConfig:
    probed.clear()
    return M.ServerConfig(policy=M.ScanPolicy(resolver=public, **policy), probe=fake_probe)


def call(c: M.ServerConfig, name: str, args: dict[str, Any], id_: int = 1) -> dict[str, Any]:
    resp = M.handle(
        c,
        {
            "jsonrpc": "2.0",
            "id": id_,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
    )
    assert resp is not None
    result: dict[str, Any] = resp["result"]
    return result


def test_initialize_negotiates_version() -> None:
    for asked, got in (
        ("2025-06-18", "2025-06-18"),
        ("2024-11-05", "2024-11-05"),
        ("1999-01-01", M.PROTOCOL_VERSIONS[0]),
    ):
        r = M.handle(
            cfg(),
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": asked},
            },
        )
        assert r is not None and r["result"]["protocolVersion"] == got
        assert r["result"]["capabilities"] == {"tools": {"listChanged": False}}


def test_notifications_get_no_reply_and_unknown_methods_error() -> None:
    c = cfg()
    assert M.handle(c, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    r = M.handle(c, {"jsonrpc": "2.0", "id": 9, "method": "resources/list"})
    assert r is not None and r["error"]["code"] == -32601
    assert M.handle(c, {"id": 1, "method": "ping"})["error"]["code"] == -32600  # type: ignore[index]
    assert M.handle(c, {"jsonrpc": "2.0", "id": 2, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 2,
        "result": {},
    }


def test_tools_list_schemas_are_read_only() -> None:
    r = M.handle(cfg(), {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r is not None
    tools = {t["name"]: t for t in r["result"]["tools"]}
    assert set(tools) == {"scan_endpoints", "explain_check", "list_deadlines", "audit_mcp_configs"}
    for t in tools.values():
        assert t["inputSchema"]["type"] == "object"
        assert t["annotations"]["readOnlyHint"] is True
    assert not any("aws" in n or "azure" in n or "gcp" in n for n in tools)


def test_serve_loop_over_stdio() -> None:
    lines = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = io.StringIO("\n".join(json.dumps(x) for x in lines) + "\nnot json\n[1,2]\n\n")
    stdout = io.StringIO()
    M.serve(cfg(), stdin, stdout)
    out = [json.loads(x) for x in stdout.getvalue().splitlines()]
    assert [o.get("id") for o in out] == [1, 2, None, None]
    assert out[2]["error"]["code"] == -32700 and out[3]["error"]["code"] == -32600
    assert all("\n" not in x for x in stdout.getvalue().splitlines())


def test_unknown_tool_and_bad_arguments() -> None:
    c = cfg()
    r = M.handle(
        c, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "rm_rf"}}
    )
    assert r is not None and r["error"]["code"] == -32602
    res = call(c, "scan_endpoints", {"targets": "example.com"})
    assert res["isError"] is True


def test_scan_returns_grades_and_findings() -> None:
    res = call(cfg(), "scan_endpoints", {"targets": ["pq.example", "classic.example"]})
    assert res["isError"] is False
    data = res["structuredContent"]
    grades = {t["target"]: (t["grade"], t["status"]) for t in data["targets"]}
    assert grades["pq.example:443"] == ("A", "pass")
    assert grades["classic.example:443"][1] == "fail"
    classic = next(t for t in data["targets"] if t["target"] == "classic.example:443")
    assert any(f["check"] == "SSD-KEX" and f["severity"] == "high" for f in classic["findings"])
    assert json.loads(res["content"][0]["text"]) == json.loads(json.dumps(data, default=str))


@pytest.mark.parametrize(
    ("targets", "msg"),
    [
        (["169.254.169.254"], "non-public address 169.254.169.254"),
        (["127.0.0.1:8443"], "non-public"),
        (["[::1]"], "non-public"),
        (["internal.example"], "non-public address 10.0.0.5"),
        (["rebind.example"], "non-public address 127.0.0.1"),
        (["mail://example.com"], "mail:// discovery"),
        ([f"h{i}.example" for i in range(11)], "exceeds this server's limit of 10"),
        (["not a host!"], "not a host"),
    ],
)
def test_policy_refusals(targets: list[str], msg: str) -> None:
    res = call(cfg(), "scan_endpoints", {"targets": targets})
    assert res["isError"] is True and msg in res["content"][0]["text"]
    assert probed == []  # refused before any network activity


def test_allowlist_globs_and_cidrs() -> None:
    c = cfg(allow=["*.corp.example", "203.0.113.0/24"])
    assert (
        call(c, "scan_endpoints", {"targets": ["api.corp.example", "203.0.113.7"]})["isError"]
        is False
    )
    res = call(c, "scan_endpoints", {"targets": ["evil.example"]})
    assert res["isError"] is True and "--allow list" in res["content"][0]["text"]


def test_hostname_glob_does_not_bypass_private_guard() -> None:
    c = cfg(allow=["*.example"])
    res = call(c, "scan_endpoints", {"targets": ["internal.example"]})
    assert res["isError"] is True and "non-public" in res["content"][0]["text"]
    c = cfg(allow=["*.example", "10.0.0.0/8"])
    assert call(c, "scan_endpoints", {"targets": ["internal.example"]})["isError"] is False


def test_allow_private_opt_in() -> None:
    c = cfg(allow_private=True)
    assert call(c, "scan_endpoints", {"targets": ["internal.example"]})["isError"] is False
    assert probed == ["internal.example"]


def test_unresolvable_host_is_probed_and_reported_not_refused() -> None:
    c = M.ServerConfig(policy=M.ScanPolicy(resolver=lambda h: []), probe=fake_probe)
    assert call(c, "scan_endpoints", {"targets": ["nx.example"]})["isError"] is False


def test_explain_and_deadlines() -> None:
    c = cfg()
    r = call(c, "explain_check", {"check_id": "ssd-mcp"})
    assert r["structuredContent"]["check"] == "SSD-MCP"
    assert call(c, "explain_check", {"check_id": "nope"})["isError"] is True
    d = call(c, "list_deadlines", {"include_announcements": False})["structuredContent"]
    assert d["today"] == "2026-12-05"
    ids = {x["id"] for x in d["deadlines"]}
    assert "chrome-p256-ca-distrust" in ids
    assert all(x["kind"] != "announcement" for x in d["deadlines"])


def test_audit_mcp_configs_never_returns_paths_or_secrets(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "z": {"url": "https://mcp.zapier.com/api/mcp/s/aB3dE5fG7hJ9kL1mN3pQ/mcp"},
                    "p": {
                        "url": "http://plain.example/mcp",
                        "headers": {"Authorization": "Bearer sk-NEVER"},
                    },
                }
            }
        )
    )
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    r = call(cfg(), "audit_mcp_configs", {})
    text = r["content"][0]["text"]
    assert r["isError"] is False
    assert "aB3dE5" not in text and "sk-NEVER" not in text and str(tmp_path) not in text
    assert {s["name"] for s in r["structuredContent"]["servers"]} == {"z", "p"}
    assert any("plaintext" in f["title"] for f in r["structuredContent"]["findings"])


@pytest.mark.parametrize(
    ("args", "msg"),
    [
        ({"targets": []}, "at least 1 item"),
        ({"targets": [1]}, "targets items must be a string"),
        ({"targets": ["a" * (M.MAX_TARGET_LENGTH + 1)]}, "longer than"),
        ({"targets": ["pq.example"], "include_passed": "yes"}, "include_passed must be a boolean"),
        ({"targets": ["pq.example"], "ports": [22]}, "unknown argument(s): ports"),
        ({}, "missing required argument 'targets'"),
    ],
)
def test_scan_arguments_are_validated(args: dict[str, Any], msg: str) -> None:
    res = call(cfg(), "scan_endpoints", args)
    assert res["isError"] is True and msg in res["content"][0]["text"]
    assert probed == []


def test_other_tool_arguments_are_validated() -> None:
    c = cfg()
    assert (
        "check_id must be a string"
        in call(c, "explain_check", {"check_id": 7})["content"][0]["text"]
    )
    r = call(c, "list_deadlines", {"include_announcements": "false"})
    assert r["isError"] is True
    assert call(c, "audit_mcp_configs", {"project": ["/etc"]})["isError"] is True


def test_target_limit_and_allow_list_run_before_any_dns() -> None:
    looked_up: list[str] = []

    def resolver(host: str) -> list[str]:
        looked_up.append(host)
        return ["93.184.215.14"]

    c = M.ServerConfig(
        policy=M.ScanPolicy(allow=["*.corp.example"], resolver=resolver), probe=fake_probe
    )
    res = call(c, "scan_endpoints", {"targets": ["a.corp.example", "evil.example"]})
    assert res["isError"] is True and looked_up == []
    res = call(c, "scan_endpoints", {"targets": ["not a host!"] * 11})
    assert "exceeds this server's limit" in res["content"][0]["text"]


def test_invalid_allow_cidr_fails_at_startup() -> None:
    with pytest.raises(ValueError, match="invalid --allow CIDR"):
        M.ScanPolicy(allow=["10.0.0.0/33"])


def test_internal_errors_do_not_leak_details(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode(cfg: M.ServerConfig, args: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("/Users/someone/secret.pem")

    monkeypatch.setitem(M.HANDLERS, "list_deadlines", explode)
    res = call(cfg(), "list_deadlines", {})
    text = res["content"][0]["text"]
    assert res["isError"] is True and "secret" not in text and "internal error" in text
    assert "secret.pem" in capsys.readouterr().err  # the traceback goes to the server log


def test_scan_call_timeout() -> None:
    async def slow(target: Target, gate: Any) -> ProbeResult:
        await asyncio.sleep(5)
        raise AssertionError("not reached")

    c = M.ServerConfig(policy=M.ScanPolicy(resolver=public), probe=slow, call_timeout=0.05)
    res = call(c, "scan_endpoints", {"targets": ["pq.example"]})
    assert res["isError"] is True and "did not finish within 0.05s" in res["content"][0]["text"]


def test_request_id_must_be_scalar() -> None:
    r = M.handle(cfg(), {"jsonrpc": "2.0", "id": {"x": 1}, "method": "ping"})
    assert r is not None and r["error"]["code"] == -32600 and r["id"] is None


def _dialling_probe(ips: list[str], dialled: list[str]) -> Any:
    """Connects (through the gate) to whatever DNS returns now, like the real probe."""

    async def probe(target: Target, gate: Any) -> ProbeResult:
        for ip in ips:
            async with gate(ip):
                dialled.append(ip)
        return ProbeResult(target=target, ips=ips)

    return probe


def test_rebinding_to_a_private_address_is_refused_at_connect_time() -> None:
    """The policy saw a public address; DNS then answered 169.254.169.254 to the probe."""
    dialled: list[str] = []
    c = M.ServerConfig(
        policy=M.ScanPolicy(resolver=lambda h: ["93.184.215.14"]),
        probe=_dialling_probe(["169.254.169.254"], dialled),
    )
    (target,) = call(c, "scan_endpoints", {"targets": ["rebind.example"]})["structuredContent"][
        "targets"
    ]
    assert dialled == []
    assert target["status"] == "skipped" and "refused by scan policy" in target["error"]


def test_connect_gate_lets_public_addresses_through() -> None:
    dialled: list[str] = []
    c = M.ServerConfig(
        policy=M.ScanPolicy(resolver=public), probe=_dialling_probe(["93.184.215.14"], dialled)
    )
    call(c, "scan_endpoints", {"targets": ["ok.example"]})
    assert dialled == ["93.184.215.14"]


@pytest.mark.parametrize("target", ["ok.example:8080", "ok.example:3306", "ssh://ok.example:2222"])
def test_non_tls_ports_need_allow_port(target: str) -> None:
    r = call(cfg(), "scan_endpoints", {"targets": [target]})
    assert r["isError"] is True and "--allow-port" in r["content"][0]["text"]
    allowed = cfg(ports=M.DEFAULT_PORTS | {8080, 3306, 2222})
    assert call(allowed, "scan_endpoints", {"targets": [target]})["isError"] is False


def test_session_budget() -> None:
    c = cfg(session_targets=3, max_targets=2)
    assert call(c, "scan_endpoints", {"targets": ["a.example", "b.example"]})["isError"] is False
    r = call(c, "scan_endpoints", {"targets": ["c.example", "d.example"]})
    assert r["isError"] is True and "used 2 of 3" in r["content"][0]["text"]


@pytest.mark.parametrize(
    "addr", ["100.64.0.1", "198.18.0.1", "192.0.0.8", "2001:db8::1", "64:ff9b:1::1"]
)
def test_reserved_ranges_are_not_public(addr: str) -> None:
    assert not M.is_public(addr)


def test_audit_project_must_stay_under_the_server_directory(tmp_path: Any) -> None:
    (tmp_path / "proj").mkdir()
    c = M.ServerConfig(project_root=tmp_path)
    assert call(c, "audit_mcp_configs", {"project": "proj"})["isError"] is False
    for escape in ["..", "/etc", "proj/../../x"]:
        r = call(c, "audit_mcp_configs", {"project": escape})
        assert r["isError"] is True and "inside the directory" in r["content"][0]["text"]


def test_oversized_line_is_rejected_without_reading_it_into_memory() -> None:
    huge = '{"jsonrpc":"2.0","id":1,"method":"ping","x":"' + "a" * (M.MAX_MESSAGE * 2) + '"}\n'
    ok = '{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
    out = io.StringIO()
    M.serve(M.ServerConfig(), io.StringIO(huge + ok), out)
    first, second = (json.loads(x) for x in out.getvalue().splitlines())
    assert first["error"]["message"] == "message too large"
    assert second["id"] == 2 and second["result"] == {}


def test_invalid_target_error_does_not_echo_credentials() -> None:
    r = call(cfg(), "scan_endpoints", {"targets": ["https://u:hunter2@bad_host!/?token=s3cr3t"]})
    text = r["content"][0]["text"]
    assert r["isError"] is True and "hunter2" not in text and "s3cr3t" not in text
