"""End-to-end CLI tests (CliRunner), with the network stubbed at probe_target."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from shorsighted import cli, pipeline
from shorsighted.cli import app
from shorsighted.engine import clock
from shorsighted.models import KexProbe, KexStatus, ProbeResult, ProbeStatus, SshProbe, Target
from tests.fixtures.certs import NOW

runner = CliRunner()


@pytest.fixture(autouse=True)
def stub_network(monkeypatch):  # type: ignore[no-untyped-def]
    clock.set_clock(lambda: NOW)
    calls: list[Target] = []

    async def fake_probe(target, cfg, trust, now, gate=None):  # type: ignore[no-untyped-def]
        calls.append(target)
        if target.host.startswith("nx"):
            return ProbeResult(target=target, status=ProbeStatus.DNS_ERROR, error="NXDOMAIN")
        if target.protocol == "ssh":
            return ProbeResult(
                target=target,
                ips=["192.0.2.9"],
                ssh=[
                    SshProbe(
                        ip="192.0.2.9",
                        banner="SSH-2.0-OpenSSH_10.0",
                        kex_algorithms=["mlkem768x25519-sha256"],
                        host_key_algorithms=["ssh-ed25519"],
                    )
                ],
            )
        status = KexStatus.PQ_HYBRID if target.host.startswith("pq") else KexStatus.CLASSICAL_ONLY
        return ProbeResult(
            target=target,
            ips=["192.0.2.1"],
            kex=[
                KexProbe(
                    ip="192.0.2.1",
                    status=status,
                    tls_version="TLSv1.3",
                    group_name="X25519MLKEM768" if status == KexStatus.PQ_HYBRID else "x25519",
                )
            ],
        )

    monkeypatch.setattr(pipeline, "probe_target", fake_probe)
    yield calls
    clock.set_clock(None)


def invoke(*args: str, input: str | None = None):  # type: ignore[no-untyped-def]
    return runner.invoke(app, list(args), input=input, catch_exceptions=False)


def test_version_and_help() -> None:
    from shorsighted import __version__

    assert f"shorsighted {__version__}" in invoke("--version").output
    # Rich colours help under CI (FORCE_COLOR / GITHUB_ACTIONS), splitting option names.
    out = re.sub(r"\x1b\[[0-9;]*m", "", invoke("scan", "url", "--help").output)
    assert "--fail-on" in out and "--ports" in out


def test_scan_url_exit_codes() -> None:
    assert invoke("scan", "url", "pq.example", "-q").exit_code == 0
    r = invoke("scan", "url", "classic.example", "--fail-on", "high", "-q")
    assert r.exit_code == 1
    assert invoke("scan", "url", "pq.example", "--fail-on", "high", "-q").exit_code == 0
    # DNS failure is reported, not fatal.
    r = invoke("scan", "url", "nx.example", "--fail-on", "high", "-q", "-f", "json")
    assert r.exit_code == 0 and json.loads(r.output)["totals"]["error"] == 1


def test_usage_errors_exit_2() -> None:
    assert invoke("scan", "url", "-q").exit_code == 2
    assert invoke("scan", "url", "a.example", "--fail-on", "bogus").exit_code == 2
    assert invoke("scan", "url", "a.example", "-f", "xml").exit_code == 2
    assert invoke("scan", "url", "a.example", "--ipv4-only", "--ipv6-only").exit_code == 2
    assert invoke("scan", "url", "a.example", "--rate", "fast").exit_code == 2
    assert invoke("scan", "file", "/no/such/file.txt").exit_code == 2
    r = invoke("scan", "url", "*.bad", "ok.example", "--strict")
    assert r.exit_code == 2 and "wildcard" in r.output


def test_invalid_lines_warn_but_continue(stub_network) -> None:  # type: ignore[no-untyped-def]
    r = invoke("scan", "url", "*.bad", "ok.example", "-f", "json")
    assert r.exit_code == 0
    data = json.loads(r.stdout)
    assert any("wildcard" in w for w in data["warnings"])
    assert [t.host for t in stub_network] == ["ok.example"]


def test_stdin_and_dedupe(stub_network) -> None:  # type: ignore[no-untyped-def]
    r = invoke(
        "scan",
        "file",
        "-",
        "-f",
        "json",
        "-q",
        input="https://A.example/x\na.example:443\nssh://git.example\n# c\n",
    )
    assert r.exit_code == 0
    assert sorted((t.host, t.port, t.protocol) for t in stub_network) == [
        ("a.example", 443, "tls"),
        ("git.example", 22, "ssh"),
    ]


def test_ports_flag(stub_network) -> None:  # type: ignore[no-untyped-def]
    invoke("scan", "url", "a.example", "--ports", "443,8443,22", "-q", "-f", "json")
    assert sorted((t.port, t.protocol) for t in stub_network) == [
        (22, "ssh"),
        (443, "tls"),
        (8443, "tls"),
    ]


def test_mail_ports_infer_starttls(stub_network) -> None:  # type: ignore[no-untyped-def]
    r = invoke("scan", "url", "m.example", "--ports", "25,587,465,143,993", "-q", "-f", "json")
    assert r.exit_code == 0
    assert sorted((t.port, t.protocol) for t in stub_network) == [
        (25, "smtp"),
        (143, "imap"),
        (465, "tls"),
        (587, "smtp"),
        (993, "tls"),
    ]
    names = {t["target"] for t in json.loads(r.stdout)["targets"]}
    assert {"smtp://m.example:25", "imaps://m.example:993", "smtps://m.example:465"} <= names


def test_scan_mail_discovers_mx_and_srv(stub_network, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from shorsighted.targets import mail
    from tests.unit.test_starttls import MX, SRV, FakeResolver

    fake = FakeResolver(
        {
            ("example.org", "MX"): [MX(10, "mx.example.org.")],
            ("_submission._tcp.example.org", "SRV"): [SRV(587, "smtp.example.org.")],
        }
    )
    monkeypatch.setattr(mail, "make_resolver", lambda _o: fake)
    r = invoke("scan", "mail", "example.org", "-f", "json")
    assert r.exit_code == 0
    assert sorted((t.host, t.port, t.protocol) for t in stub_network) == [
        ("mx.example.org", 25, "smtp"),
        ("smtp.example.org", 587, "smtp"),
    ]
    stub_network.clear()
    invoke("scan", "mail", "example.org", "--mx-only", "-q")
    assert [(t.host, t.protocol) for t in stub_network] == [("mx.example.org", "smtp")]
    assert invoke("scan", "mail", "192.0.2.1", "--strict").exit_code == 2


@pytest.mark.parametrize("fmt", ["table", "json", "jsonl", "sarif", "csv", "markdown", "html"])
def test_every_format(fmt: str, tmp_path: Path) -> None:
    out = tmp_path / f"report.{fmt}"
    r = invoke("scan", "url", "classic.example", "pq.example", "-f", fmt, "-o", str(out), "-q")
    assert r.exit_code == 0 and r.stdout == ""
    text = out.read_text(encoding="utf-8")
    assert "classic.example" in text
    if fmt in ("json", "sarif"):
        json.loads(text)
    if fmt == "jsonl":
        assert all(json.loads(line) for line in text.splitlines())


@pytest.mark.parametrize(
    ("name", "fmt", "marker"),
    [
        ("r.html", None, "<!doctype html>"),
        ("r.HTM", None, "<!doctype html>"),
        ("r.md", None, "# ShorSighted report"),
        ("r.sarif", None, '"runs"'),
        ("r.txt", None, "Targets"),
        ("r.html", "json", '"schema_version"'),
    ],
)
def test_format_from_output_extension(
    tmp_path: Path, name: str, fmt: str | None, marker: str
) -> None:
    out = tmp_path / name
    args = ["scan", "url", "classic.example", "-o", str(out), "-q"]
    r = invoke(*args, *(["-f", fmt] if fmt else []))
    assert r.exit_code == 0
    assert marker in out.read_text(encoding="utf-8")


def test_sarif_output_alongside(tmp_path: Path, stub_network) -> None:  # type: ignore[no-untyped-def]
    j, s = tmp_path / "r.json", tmp_path / "r.sarif"
    r = invoke(
        "scan",
        "url",
        "classic.example",
        "-f",
        "json",
        "-o",
        str(j),
        "--sarif-output",
        str(s),
        "--fail-on",
        "high",
        "-q",
    )
    assert r.exit_code == 1
    assert len(stub_network) == 1  # one probe, two reports
    assert json.loads(j.read_text())["totals"]["fail"] == 1
    assert json.loads(s.read_text())["runs"][0]["results"]


def test_piped_table_has_no_ansi() -> None:
    r = invoke("scan", "url", "classic.example", "-q")
    assert "\x1b[" not in r.stdout and "SSD-KEX" in r.stdout


def test_config_precedence(tmp_path: Path, stub_network) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "web.txt").write_text("classic.example\n")
    cfg = tmp_path / "shorsighted.yaml"
    cfg.write_text(
        "defaults:\n  format: json\n  fail_on: high\n  ports: [443]\n"
        "targets: [pq.example]\n"
        "groups:\n  web: {file: web.txt, owner: web-team, tags: [prod]}\n"
    )
    r = invoke("scan", "--config", str(cfg), "-q")
    assert r.exit_code == 1  # fail_on from config
    data = json.loads(r.stdout)  # format from config
    web = next(t for t in data["targets"] if t["target"] == "classic.example:443")
    assert web["owner"] == "web-team" and "prod" in web["tags"]
    # Flags beat config.
    r = invoke("scan", "--config", str(cfg), "--fail-on", "none", "-f", "csv", "-q")
    assert r.exit_code == 0 and r.stdout.startswith("target,check,severity")
    # Subcommands can add targets on top of the config.
    stub_network.clear()
    invoke("scan", "--config", str(cfg), "url", "extra.example", "-q")
    assert {t.host for t in stub_network} == {"pq.example", "classic.example", "extra.example"}


def test_bad_config_exit_2(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("defaults:\n  colour: true\n")
    assert invoke("scan", "--config", str(cfg)).exit_code == 2


def test_max_targets(tmp_path: Path) -> None:
    f = tmp_path / "t.txt"
    f.write_text("\n".join(f"h{i}.example" for i in range(5)))
    assert invoke("scan", "file", str(f), "--max-targets", "3").exit_code == 2
    assert invoke("scan", "file", str(f), "--max-targets", "5", "-q").exit_code == 0


def test_deadlines_and_explain() -> None:
    r = invoke("deadlines", "list", "-f", "json")
    ids = {d["id"] for d in json.loads(r.stdout)}
    assert {"chrome-p256-ca-distrust", "cabf-lifetime-100d"} <= ids
    r = invoke("deadlines", "show", "chrome-p256-ca-distrust")
    assert "2027-03-15" in r.stdout and "computed" in r.stdout
    assert invoke("deadlines", "show", "nope").exit_code == 2
    for check in ("SSD-KEX", "ssd-chain", "SSD-SSH", "SSD-AWS-CONFIG", "SSD-LIFE", "SSD-TLS"):
        r = invoke("explain", check)
        assert r.exit_code == 0 and check.upper() in r.stdout
    assert invoke("explain", "SSD-NOPE").exit_code == 2


def test_deadline_override(tmp_path: Path) -> None:
    f = tmp_path / "d.yaml"
    f.write_text(
        "deadlines:\n  - id: chrome-p256-ca-distrust\n    org: Google\n    date: 2027-06-01\n"
        "    applies_to: ca_key_algo\n    rule: {key_type: ec, curve: secp256r1}\n"
        "    severity_before: high\n    severity_after: critical\n    verified: true\n"
    )
    r = invoke("deadlines", "show", "chrome-p256-ca-distrust", "--deadlines", str(f))
    assert "2027-06-01" in r.stdout
    bad = tmp_path / "bad.yaml"
    bad.write_text("deadlines:\n  - id: x\n")
    assert invoke("deadlines", "list", "--deadlines", str(bad)).exit_code == 2


def test_scan_group_options_apply_to_subcommands(stub_network) -> None:  # type: ignore[no-untyped-def]
    r = invoke("scan", "-f", "json", "--fail-on", "high", "url", "classic.example", "-q")
    assert r.exit_code == 1 and json.loads(r.stdout)["totals"]["fail"] == 1
    # A flag given on the subcommand wins over the group's.
    r = invoke("scan", "-f", "json", "url", "classic.example", "-f", "csv", "-q")
    assert r.stdout.startswith("target,check,severity")


def test_resume_path_errors_exit_2(tmp_path: Path) -> None:
    for bad in (tmp_path / "missing" / "state.jsonl", tmp_path):
        r = runner.invoke(app, ["scan", "url", "pq.example", "-q", "--resume", str(bad)])
        assert r.exit_code == 2, r.output
        assert "cannot use --resume" in r.output and r.exception is not None
        assert isinstance(r.exception, SystemExit)


def test_resume_skips_completed_targets(tmp_path: Path, stub_network) -> None:  # type: ignore[no-untyped-def]
    state = tmp_path / "state.jsonl"
    invoke("scan", "url", "pq.example", "-q", "--resume", str(state))
    stub_network.clear()
    r = invoke(
        "scan", "url", "pq.example", "pq2.example", "-q", "-f", "json", "--resume", str(state)
    )
    assert [t.host for t in stub_network] == ["pq2.example"]
    assert any("skipped 1 target" in w for w in json.loads(r.stdout)["warnings"])


@pytest.mark.parametrize(("raised", "code"), [(RuntimeError("bug"), 3), (KeyboardInterrupt(), 130)])
def test_crash_and_interrupt_exit_codes(
    monkeypatch: pytest.MonkeyPatch, raised: BaseException, code: int
) -> None:
    """A crash must not exit 1, which means "findings at or above --fail-on"."""

    def boom() -> None:
        raise raised

    monkeypatch.setattr(cli, "app", boom)
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == code
