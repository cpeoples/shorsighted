"""Credentials in target URLs never reach reports, warnings or logs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from shorsighted import pipeline
from shorsighted.cli import app
from shorsighted.engine import clock
from shorsighted.targets.normalize import display_target
from tests.fixtures.builders import kex_result
from tests.fixtures.certs import NOW

FORMATS = ["json", "sarif", "csv", "markdown", "html", "table"]
SECRETS = ("hunter2", "s3cr3t")


@pytest.fixture(autouse=True)
def stub_network(monkeypatch: pytest.MonkeyPatch) -> Any:
    async def fake_probe(target, cfg, trust, now, gate=None):  # type: ignore[no-untyped-def]
        return kex_result(target)

    clock.set_clock(lambda: NOW)
    monkeypatch.setattr(pipeline, "probe_target", fake_probe)
    yield
    clock.set_clock(None)


def scan(*args: str) -> str:
    r = CliRunner().invoke(app, ["scan", *args], catch_exceptions=False)
    assert r.exit_code in (0, 1), r.output
    return r.stdout + r.stderr


@pytest.mark.parametrize("fmt", FORMATS)
def test_userinfo_and_query_are_dropped_from_valid_targets(fmt: str) -> None:
    out = scan("url", "https://admin:hunter2@ok.example/p?token=s3cr3t", "-f", fmt)
    assert "ok.example" in out
    assert not [s for s in SECRETS if s in out]


@pytest.mark.parametrize("fmt", FORMATS)
def test_invalid_target_in_a_file_is_reported_by_location(tmp_path: Path, fmt: str) -> None:
    f = tmp_path / "t.txt"
    f.write_text("ok.example\nhttps://admin:hunter2@bad_host!.example/?token=s3cr3t\n")
    out = scan("file", str(f), "-f", fmt)
    assert not [s for s in SECRETS if s in out]


@pytest.mark.parametrize("fmt", ["json", "table"])
def test_invalid_target_argument_is_not_echoed_with_credentials(fmt: str) -> None:
    out = scan(
        "url", "ok.example", "https://admin:hunter2@bad_host!.example/?token=s3cr3t", "-f", fmt
    )
    assert not [s for s in SECRETS if s in out]


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("https://admin:pw@h.example/p?token=t", "https://h.example/..."),
        ("https://h.example/?next=http://x/?token=t", "https://h.example/..."),
        ("user:pw@h.example", "h.example"),
        ("ssh://git@github.com:22", "ssh://github.com:22"),
        ("[::1]:22", "[::1]:22"),
    ],
)
def test_display_target(raw: str, shown: str) -> None:
    assert display_target(raw) == shown


async def test_raw_input_without_location_keeps_credentials_out_of_json() -> None:
    import io

    from shorsighted.cli_common import build_targets
    from shorsighted.models import RawInput
    from shorsighted.pipeline import Scan, ScanOptions
    from shorsighted.probe.truststore import TrustStore
    from shorsighted.report import registry
    from shorsighted.sources.files import Parsed

    raws = [
        RawInput(value="https://admin:hunter2@ok.example/p?token=s3cr3t"),
        RawInput(value="https://admin:hunter2@bad_host!.example/?token=s3cr3t"),
    ]
    collected = build_targets(Parsed(), [443], strict=False, max_targets=None, yes=True, extra=raws)
    assert collected.targets[0].provenance[0].detail == "https://ok.example/..."
    assert not [s for s in SECRETS for w in collected.warnings if s in w]

    async def probe(t, gate):  # type: ignore[no-untyped-def]
        return kex_result(t)

    scan = Scan(ScanOptions(concurrency=1, include_probes=True), trust=TrustStore("bundled", []))
    report, _ = await scan.run(collected.targets, probe=probe, retain=True, sinks=[])
    out = io.StringIO()
    r = registry.get("json")
    r.start(out, registry.ReportContext(scan.deadlines, color=False, width=200, input_uri="-"))
    r.finish(report)
    text = out.getvalue()
    assert "ok.example" in text
    assert not [s for s in SECRETS if s in text]
