"""`scan azure` / `scan gcp` / config-file sources, end to end with fake APIs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from shorsighted.cli import app
from shorsighted.sources import azure, gcp
from shorsighted.sources.cloud.auth import CredentialError
from tests.fixtures.cloud_api import FakeCloud
from tests.unit import test_azure, test_gcp
from tests.unit.test_cli import stub_network  # noqa: F401  (autouse: no real probes)

runner = CliRunner()


@pytest.fixture
def fake_clouds(monkeypatch: pytest.MonkeyPatch) -> dict[str, FakeCloud]:
    clouds = {"azure": FakeCloud(test_azure._routes()), "gcp": FakeCloud(test_gcp._routes())}
    monkeypatch.setattr(azure, "_default_client", clouds["azure"].client)
    monkeypatch.setattr(gcp, "_default_client", clouds["gcp"].client)
    return clouds


def _json(args: list[str]) -> dict[str, Any]:
    r = runner.invoke(app, [*args, "-f", "json", "-q"])
    assert r.exit_code == 0, r.output
    out: dict[str, Any] = json.loads(r.stdout)
    return out


def test_scan_azure(fake_clouds: dict[str, FakeCloud], stub_network: list[Any]) -> None:  # noqa: F811
    report = _json(["scan", "azure"])
    ids = {f["id"] for f in report["findings"]}
    assert "SSD-CLOUD-CONFIG" in ids and "SSD-KEX" in ids
    probed = {t.host for t in stub_network}
    assert {"cdn.example.com", "app.example.com", "shop.example.com", "20.0.0.9"} <= probed
    assert fake_clouds["azure"].methods == {"GET"}


def test_scan_gcp_no_probe(fake_clouds: dict[str, FakeCloud], stub_network: list[Any]) -> None:  # noqa: F811
    report = _json(
        ["scan", "gcp", "--projects", "shop-prod", "--services", "lb,certs", "--no-probe"]
    )
    assert stub_network and all(t.probe_skipped == "no_probe" for t in stub_network)  # config only
    titles = {f["title"] for f in report["findings"]}
    assert "Certificate expired 2026-11-30" in titles
    assert not any(u.endswith("/v1/projects") for _, u in fake_clouds["gcp"].requests)


def test_unknown_service_is_usage_error(fake_clouds: dict[str, FakeCloud]) -> None:
    r = runner.invoke(app, ["scan", "gcp", "--services", "lb,bogus"])
    assert r.exit_code == 2 and "--services: unknown service(s) bogus" in r.output
    assert not fake_clouds["gcp"].requests


def test_cli_flags_get_the_config_validation() -> None:
    r = runner.invoke(app, ["scan", "aws", "--regions", "moon-1", "--assume-role", "nope"])
    assert r.exit_code == 2
    assert "--regions: invalid region name(s) 'moon-1'" in r.output
    assert "--assume-role: invalid role ARN" in r.output


def test_config_file_sources(
    fake_clouds: dict[str, FakeCloud],
    tmp_path: Path,
    stub_network: list[Any],  # noqa: F811
) -> None:
    cfg = tmp_path / "shorsighted.yaml"
    cfg.write_text(
        "sources:\n"
        "  azure: {services: [frontdoor]}\n"
        "  gcp: {projects: [shop-prod], services: [dns]}\n"
    )
    _json(["scan", "--config", str(cfg)])
    probed = {t.host for t in stub_network}
    assert "cdn.example.com" in probed and "www.example.com" in probed


def test_config_no_probe_is_per_source(
    fake_clouds: dict[str, FakeCloud],
    tmp_path: Path,
    stub_network: list[Any],  # noqa: F811
) -> None:
    """`no_probe` on one source used to skip probing every source's targets."""
    cfg = tmp_path / "shorsighted.yaml"
    cfg.write_text(
        "sources:\n"
        "  azure: {services: [frontdoor], no_probe: true}\n"
        "  gcp: {projects: [shop-prod], services: [dns]}\n"
    )
    _json(["scan", "--config", str(cfg)])
    skipped = {t.host: t.probe_skipped for t in stub_network}
    assert skipped["www.example.com"] is None  # GCP DNS: probed
    assert skipped["ep-abc.z01.azurefd.net"] == "no_probe"  # Azure Front Door endpoint


def test_missing_credentials_is_clean_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_credentials() -> None:
        raise CredentialError("no Azure credentials: run `az login`")

    monkeypatch.setattr("shorsighted.sources.azure.azure_token", no_credentials)
    r = runner.invoke(app, ["scan", "azure"])
    assert r.exit_code == 2 and "az login" in r.output and "Traceback" not in r.output
