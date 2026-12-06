"""Target sources: args, txt/csv/yaml/json files, stdin, config."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from shorsighted.config import ConfigError, load_config, pick
from shorsighted.sources.args import from_args
from shorsighted.sources.errors import SourceError
from shorsighted.sources.files import detect_format, load_file, parse_text
from shorsighted.sources.stdin import from_stdin


def write(tmp_path: Path, name: str, content: str | bytes) -> Path:
    p = tmp_path / name
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p


def test_txt_comments_blank_bom_crlf(tmp_path: Path) -> None:
    raw = "\ufeff# header\r\nexample.com\r\n\r\n  api.example.com:8443  # inline\r\nbad_host!.example\r\nssh://git.example.com\r\n"
    parsed = load_file(write(tmp_path, "targets.txt", raw.encode("utf-8")))
    assert [i.value for i in parsed.inputs] == [
        "example.com",
        "api.example.com:8443",
        "ssh://git.example.com",
    ]
    assert parsed.inputs[1].location == "targets.txt:4"
    assert [i.location for i in parsed.issues] == ["targets.txt:5"]


def test_txt_multiple_tokens_per_line() -> None:
    parsed = parse_text("a.example b.example\n", "txt", "x.txt", Path())
    assert [i.value for i in parsed.inputs] == ["a.example", "b.example"]


def test_csv(tmp_path: Path) -> None:
    content = (
        "Host,Port,SNI,Tags,Owner,Protocol\n"
        "example.com,,,prod;edge,web-team,\n"
        "192.0.2.10,8443,api.example.com,prod,api-team,\n"
        "git.example.com,22,,,,ssh\n"
        ",,,,,\n"
        "bad_port.example,abc,,,,\n"
        "*.wild.example,,,,,\n"
    )
    parsed = load_file(write(tmp_path, "t.csv", content))
    vals = [(i.value, i.port, i.sni, i.tags, i.owner, i.protocol) for i in parsed.inputs]
    assert vals == [
        ("example.com", None, None, ["prod", "edge"], "web-team", None),
        ("192.0.2.10", 8443, "api.example.com", ["prod"], "api-team", None),
        ("git.example.com", 22, None, [], None, "ssh"),
    ]
    msgs = [str(i) for i in parsed.issues]
    assert any("t.csv:6" in m and "invalid port" in m for m in msgs)
    assert any("t.csv:7" in m and "wildcard" in m for m in msgs)


def test_csv_requires_host_column(tmp_path: Path) -> None:
    with pytest.raises(SourceError, match="host"):
        load_file(write(tmp_path, "t.csv", "name\nexample.com\n"))


def test_yaml_groups_and_nested_file(tmp_path: Path) -> None:
    write(tmp_path, "edge.txt", "cdn1.example.com\ncdn2.example.com\n")
    content = """
targets:
  - example.com
  - host: api.example.com
    port: 8443
    tags: [api]
groups:
  edge:
    owner: edge-team
    tags: [prod]
    file: edge.txt
  ssh:
    targets:
      - host: bastion.example.com
        protocol: ssh
"""
    parsed = load_file(write(tmp_path, "t.yaml", content))
    by = {i.value: i for i in parsed.inputs}
    assert set(by) == {
        "example.com",
        "api.example.com",
        "cdn1.example.com",
        "cdn2.example.com",
        "bastion.example.com",
    }
    assert by["cdn1.example.com"].owner == "edge-team"
    assert "group:edge" in by["cdn1.example.com"].tags and "prod" in by["cdn1.example.com"].tags
    assert by["bastion.example.com"].protocol == "ssh"
    assert by["api.example.com"].port == 8443


def test_json_list_and_errors(tmp_path: Path) -> None:
    parsed = load_file(
        write(
            tmp_path, "t.json", json.dumps(["a.example", {"host": "b.example", "port": "8443"}, 5])
        )
    )
    assert [i.value for i in parsed.inputs] == ["a.example", "b.example"]
    assert parsed.inputs[1].port == 8443
    assert "t.json:targets[3]" in str(parsed.issues[0])
    with pytest.raises(SourceError, match="invalid JSON"):
        load_file(write(tmp_path, "bad.json", "{nope"))
    with pytest.raises(SourceError, match="invalid YAML"):
        load_file(write(tmp_path, "bad.yaml", "a: [1,"))


def test_unreadable_and_non_utf8(tmp_path: Path) -> None:
    with pytest.raises(SourceError, match="cannot read"):
        load_file(tmp_path / "missing.txt")
    with pytest.raises(SourceError, match="UTF-8"):
        load_file(write(tmp_path, "latin.txt", "caf\xe9.example\n".encode("latin-1")))


def test_detect_format() -> None:
    assert detect_format("X.YML") == "yaml"
    assert detect_format("hosts") == "txt"
    assert detect_format("x.txt", "csv") == "csv"
    with pytest.raises(SourceError):
        detect_format("x", "xml")


def test_stdin() -> None:
    parsed = from_stdin(io.StringIO("example.com\n# c\nfoo.example:8443\n"))
    assert [i.value for i in parsed.inputs] == ["example.com", "foo.example:8443"]
    assert parsed.inputs[0].source == "stdin"
    assert parsed.inputs[0].location == "<stdin>:1"
    parsed = from_stdin(io.StringIO("host\na.example\n"), fmt="csv")
    assert [i.value for i in parsed.inputs] == ["a.example"]


def test_args_and_domains() -> None:
    parsed = from_args(["example.com", "*.bad"], ["a.example, b.example", "c.example"])
    assert [i.value for i in parsed.inputs] == [
        "example.com",
        "a.example",
        "b.example",
        "c.example",
    ]
    assert len(parsed.issues) == 1


def test_config(tmp_path: Path) -> None:
    write(tmp_path, "hosts.txt", "file.example\n")
    cfg_path = write(
        tmp_path,
        "shorsighted.yaml",
        """
defaults:
  ports: [443, 8443]
  timeout: 3
  fail_on: high
targets: [direct.example]
groups:
  web: {file: hosts.txt, owner: web}
sources:
  aws: {profiles: [prod], regions: [us-east-1], services: [elb, ec2]}
""",
    )
    cfg, parsed = load_config(cfg_path)
    assert cfg.defaults.ports == [443, 8443]
    assert cfg.sources.aws is not None and cfg.sources.aws.services == ["elb", "ec2"]
    assert {i.value for i in parsed.inputs} == {"direct.example", "file.example"}
    assert all(i.source == "config" for i in parsed.inputs)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("defalts: {}\n", "defalts"),
        ("- a\n", "mapping"),
        ("defaults: {timout: 3}\n", "timout"),
        ("defaults: {ports: 443}\n", "defaults.ports"),
        ("defaults: {ports: [https]}\n", "defaults.ports"),
        ("targets: [a.example\n", "invalid YAML"),
        ("groups: {web: {file: missing.txt}}\n", "cannot read"),
    ],
)
def test_config_errors_are_config_errors(tmp_path: Path, body: str, match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        load_config(write(tmp_path, "c.yaml", body))


def test_config_paths_resolve_against_the_config_not_the_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf = tmp_path / "conf"
    conf.mkdir()
    write(conf, "hosts.txt", "file.example\n")
    write(
        conf,
        "c.yaml",
        "defaults: {ca_bundle: roots.pem, deadlines: d.yaml, remediations: r.yaml}\n"
        "groups:\n  web: {file: hosts.txt}\n",
    )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    write(elsewhere, "hosts.txt", "wrong.example\n")
    monkeypatch.chdir(elsewhere)
    cfg, parsed = load_config(Path("..") / "conf" / "c.yaml")
    assert [i.value for i in parsed.inputs] == ["file.example"]
    d = cfg.defaults
    for value, name in (
        (d.ca_bundle, "roots.pem"),
        (d.deadlines, "d.yaml"),
        (d.remediations, "r.yaml"),
    ):
        assert value is not None and Path(value).resolve() == (conf / name).resolve()


def test_example_config_loads() -> None:
    cfg_path = Path(__file__).parents[2] / "examples" / "shorsighted.yaml"
    cfg, parsed = load_config(cfg_path)
    hosts = {i.value for i in parsed.inputs}
    assert {"example.com", "www.example.com", "ssh://bastion.example.com"} <= hosts
    assert cfg.sources.aws is not None and "ec2" in cfg.sources.aws.services


def test_precedence() -> None:
    assert pick("flag", "cfg", "default") == "flag"
    assert pick(None, "cfg", "default") == "cfg"
    assert pick(None, None, "default") == "default"
    assert pick(0, 5, 9) == 0


def test_group_include_cycle_is_an_issue_not_recursion(tmp_path: Path) -> None:
    write(tmp_path, "a.yaml", "targets: [a.example]\ngroups:\n  b: {file: b.yaml}\n")
    write(tmp_path, "b.yaml", "targets: [b.example]\ngroups:\n  a: {file: a.yaml}\n")
    parsed = load_file(tmp_path / "a.yaml")
    assert sorted(i.value for i in parsed.inputs) == ["a.example", "b.example"]
    assert any("include cycle: a.yaml" in str(i) for i in parsed.issues)


def test_config_including_itself(tmp_path: Path) -> None:
    cfg_path = write(tmp_path, "c.yaml", "targets: [x.example]\ngroups:\n  me: {file: c.yaml}\n")
    _cfg, parsed = load_config(cfg_path)
    assert [i.value for i in parsed.inputs] == ["x.example"]
    assert any("include cycle" in str(i) for i in parsed.issues)


@pytest.mark.parametrize(
    ("source", "match"),
    [
        ("aws: {services: [elb, s3]}", "unknown service.*s3"),
        ("aws: {regions: [us-east-1, 'us east']}", "invalid region"),
        ("aws: {assume_role: 'arn:aws:iam::12:role/x'}", "invalid role ARN"),
        ("azure: {services: [aks]}", "unknown service.*aks"),
        ("gcp: {services: [gke]}", "unknown service.*gke"),
        ("mcp: {fils: []}", "fils"),
    ],
)
def test_config_validates_sources_at_load(tmp_path: Path, source: str, match: str) -> None:
    with pytest.raises(ConfigError, match=match):
        load_config(write(tmp_path, "c.yaml", f"sources:\n  {source}\n"))


def test_config_regions_accept_all_and_partitions(tmp_path: Path) -> None:
    cfg, _ = load_config(
        write(
            tmp_path,
            "c.yaml",
            "sources:\n  aws: {regions: [all, us-gov-west-1, cn-north-1, ap-southeast-5]}\n",
        )
    )
    assert cfg.sources.aws is not None and len(cfg.sources.aws.regions) == 4


def test_config_mcp_source(tmp_path: Path) -> None:
    from shorsighted.sources.configured import collect_configured

    write(tmp_path, "clients.json", '{"mcpServers": {"n": {"url": "https://mcp.example.org/mcp"}}}')
    cfg_path = write(
        tmp_path,
        "c.yaml",
        "sources:\n  mcp: {files: [clients.json], use_defaults: false, no_probe: true}\n",
    )
    cfg, _ = load_config(cfg_path)
    [inv] = collect_configured(cfg.sources, tmp_path)
    assert [i.value for i in inv.inputs] == ["mcp.example.org"]
    assert inv.inputs[0].probe_skipped == "no_probe"


def test_non_string_fields_are_issues_not_crashes(tmp_path: Path) -> None:
    f = tmp_path / "t.yaml"
    f.write_text(
        "targets:\n"
        "  - {host: a.example, owner: 1234}\n"
        "  - {host: b.example, sni: 5}\n"
        "  - {host: c.example, tags: 7}\n"
        "  - {host: ok.example, owner: team-1, tags: 'x, y'}\n"
        "groups:\n"
        "  bad: {owner: 7, targets: [d.example]}\n"
        "  good: {tags: 'p q', targets: [e.example]}\n"
    )
    parsed = load_file(f)
    assert [i.value for i in parsed.inputs] == ["ok.example", "e.example"]
    assert parsed.inputs[1].tags == ["p", "q", "group:good"]
    msgs = [str(i) for i in parsed.issues]
    assert any("owner must be a string, not 1234" in m for m in msgs)
    assert any("sni must be a string, not 5" in m for m in msgs)
    assert any("tags must be a list or string, not 7" in m for m in msgs)
    assert any("groups.bad" in m for m in msgs)
