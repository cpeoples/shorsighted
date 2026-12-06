"""Reporter snapshots (table/json/jsonl/sarif/csv/markdown/html) and SARIF schema validation.

Everything runs against a fixed clock and a deterministic set of probe results,
so snapshots only change when output formatting changes. Update with
``pytest --snapshot-update``.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
from pathlib import Path

import jsonschema
import pytest

from shorsighted.engine import clock
from shorsighted.models import (
    CertInfo,
    Finding,
    KexProbe,
    KexStatus,
    ProbeResult,
    ProbeStatus,
    Report,
    Severity,
    SshProbe,
    Target,
    TlsVersionSupport,
)
from shorsighted.pipeline import Scan, ScanOptions
from shorsighted.probe.certinfo import chain_info
from shorsighted.probe.scheduler import Gate
from shorsighted.probe.truststore import TrustStore
from shorsighted.report import registry
from tests.fixtures.certs import NOW, make_cert


@pytest.fixture(autouse=True)
def _pinned_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """The version comes from the git tag; pin it so snapshots survive releases."""
    import shorsighted.pipeline
    import shorsighted.report.sarif

    monkeypatch.setattr(shorsighted.pipeline, "__version__", "0.1.0")
    monkeypatch.setattr(shorsighted.report.sarif, "__version__", "0.1.0")


SCHEMA = json.loads((Path(__file__).parent.parent / "fixtures" / "sarif-2.1.0.json").read_text())


@pytest.fixture(autouse=True)
def frozen_clock():  # type: ignore[no-untyped-def]
    clock.set_clock(lambda: NOW)
    yield
    clock.set_clock(None)


def _stable_chain() -> list[CertInfo]:
    """P-256 chain; serial/fingerprint/SKI are blanked so snapshots are stable."""
    root = make_cert(
        "Snapshot Root P256",
        "p256",
        ca=True,
        days=3650,
        not_before=dt.datetime(2020, 1, 1, tzinfo=dt.UTC),
    )
    inter = make_cert(
        "Snapshot Issuing CA",
        "p256b",
        root,
        ca=True,
        days=1825,
        not_before=dt.datetime(2024, 1, 1, tzinfo=dt.UTC),
    )
    leaf = make_cert(
        "shop.example", "p384", inter, days=199, not_before=dt.datetime(2026, 11, 1, tzinfo=dt.UTC)
    )
    infos = chain_info([leaf.cert, inter.cert], root.cert)
    for i, c in enumerate(infos):
        c.serial, c.sha256, c.ski, c.aki = f"{i:02x}", f"{i:064x}", None, None
    return infos


def _probes() -> dict[str, ProbeResult]:
    chain = _stable_chain()
    tls = TlsVersionSupport(tls13=True, tls12=True, tls11=False, tls10=False)
    return {
        "shop.example": ProbeResult(
            target=Target(host="shop.example", tags=["prod"], owner="web"),
            ips=["192.0.2.10"],
            kex=[
                KexProbe(
                    ip="192.0.2.10",
                    status=KexStatus.CLASSICAL_ONLY,
                    selected_group=0x1D,
                    group_name="x25519",
                    tls_version="TLSv1.3",
                )
            ],
            chain=chain,
            chain_verified=True,
            hostname_match=True,
            tls_versions=tls,
            sni_required=False,
            duration_ms=120.0,
        ),
        "pq.example": ProbeResult(
            target=Target(host="pq.example"),
            ips=["192.0.2.20"],
            kex=[
                KexProbe(
                    ip="192.0.2.20",
                    status=KexStatus.PQ_HYBRID,
                    selected_group=0x11EC,
                    group_name="X25519MLKEM768",
                    tls_version="TLSv1.3",
                    hello_retry=True,
                )
            ],
            tls_versions=tls,
            duration_ms=80.0,
        ),
        "gone.example": ProbeResult(
            target=Target(host="gone.example"),
            status=ProbeStatus.DNS_ERROR,
            error="NXDOMAIN: gone.example does not exist",
        ),
        "git.example": ProbeResult(
            target=Target(host="git.example", port=22, protocol="ssh"),
            ips=["192.0.2.30"],
            ssh=[
                SshProbe(
                    ip="192.0.2.30",
                    banner="SSH-2.0-OpenSSH_8.9p1",
                    software="OpenSSH_8.9p1",
                    kex_algorithms=["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
                    host_key_algorithms=["rsa-sha2-512", "ssh-ed25519"],
                )
            ],
            duration_ms=40.0,
        ),
    }


async def _report(retain: bool = True, sinks: list[object] | None = None) -> Report:
    probes = _probes()

    async def probe(t: Target, gate: Gate) -> ProbeResult:
        return probes[t.host]

    scan = Scan(ScanOptions(concurrency=1), trust=TrustStore("bundled", []))
    report, _ = await scan.run(
        [p.target for p in probes.values()],
        probe=probe,
        retain=retain,
        sinks=sinks or [],  # type: ignore[arg-type]
    )
    return report


def render(fmt: str, report: Report) -> str:
    out = io.StringIO()
    r = registry.get(fmt)
    ctx = registry.ReportContext(
        Scan(ScanOptions(), trust=TrustStore("bundled", [])).deadlines,
        color=False,
        width=200,
        input_uri="targets.txt",
    )
    r.start(out, ctx)
    r.finish(report)
    return out.getvalue()


@pytest.mark.parametrize("fmt", ["table", "json", "csv", "markdown", "sarif", "html"])
async def test_snapshot(fmt: str, snapshot) -> None:  # type: ignore[no-untyped-def]
    assert render(fmt, await _report()) == snapshot


async def test_jsonl_streams(snapshot) -> None:  # type: ignore[no-untyped-def]
    out = io.StringIO()
    r = registry.get("jsonl")
    r.start(
        out, registry.ReportContext(Scan(ScanOptions(), trust=TrustStore("bundled", [])).deadlines)
    )
    report = await _report(retain=False, sinks=[r])
    r.finish(report)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert [x["type"] for x in lines] == ["target"] * 4 + ["summary"]
    assert lines[-1]["totals"]["error"] == 1
    assert out.getvalue() == snapshot


@pytest.mark.parametrize("retain", [False, True])
async def test_jsonl_summary_holds_only_run_level_findings(retain: bool) -> None:
    """With --sarif-output the run retains findings; the summary must not repeat them."""
    out = io.StringIO()
    r = registry.get("jsonl")
    scan = Scan(ScanOptions(concurrency=1), trust=TrustStore("bundled", []))
    r.start(out, registry.ReportContext(scan.deadlines))
    probes = _probes()

    async def probe(t: Target, gate: Gate) -> ProbeResult:
        return probes[t.host]

    config = Finding(
        id="SSD-CONFIG",
        severity=Severity.MEDIUM,
        target="aws:acm/cert-1",
        title="run-level config finding",
        remediation="fix it",
    )
    report, _ = await scan.run(
        [p.target for p in probes.values()],
        probe=probe,
        retain=retain,
        sinks=[r],
        extra_findings=[config],
    )
    r.finish(report)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    streamed = [f for x in lines if x["type"] == "target" for f in x["findings"]]
    assert streamed
    assert [f["title"] for f in lines[-1]["findings"]] == ["run-level config finding"]


async def test_sarif_validates_against_schema() -> None:
    doc = json.loads(render("sarif", await _report()))
    jsonschema.validate(doc, SCHEMA)
    run = doc["runs"][0]
    rule_ids = (
        [r["id"] for r in run["rules"]]
        if "rules" in run
        else [r["id"] for r in run["tool"]["driver"]["rules"]]
    )
    assert "SSD-CHAIN" in rule_ids and "SSD-KEX" in rule_ids
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in ("error", "warning", "note")
        assert res["properties"]["security-severity"]


async def test_json_schema_version_and_round_trip() -> None:
    data = json.loads(render("json", await _report()))
    assert data["schema_version"] == 1
    assert Report.model_validate(data).totals == data["totals"]


async def test_csv_columns() -> None:
    rows = list(csv.DictReader(io.StringIO(render("csv", await _report()))))
    assert rows and {"target", "check", "severity", "deadline_date", "remediation"} <= set(rows[0])
    assert all(r["passed"] == "false" for r in rows)
