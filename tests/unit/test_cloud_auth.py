"""Credential resolution failures must be clean CredentialErrors, never tracebacks or token leaks."""

from __future__ import annotations

from pathlib import Path

import pytest

from shorsighted.sources.cloud import auth


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://localhost.evil.example/msi",
        "http://127.0.0.1.nip.io/msi",
        "http://10.0.0.5/msi",
        "ftp://localhost/msi",
    ],
)
def test_managed_identity_rejects_lookalike_hosts(endpoint: str) -> None:
    with pytest.raises(auth.CredentialError, match="managed-identity endpoint"):
        auth._imds_url({"IDENTITY_ENDPOINT": endpoint})


@pytest.mark.parametrize(
    "endpoint",
    ["http://localhost:8081/msi/token", "http://127.0.0.1:41000/msi", "https://id.example/msi"],
)
def test_managed_identity_accepts_local_and_https(endpoint: str) -> None:
    assert auth._imds_url({"IDENTITY_ENDPOINT": endpoint}).startswith(endpoint)


def test_vm_imds_default() -> None:
    assert auth._imds_url({}).startswith("http://169.254.169.254/metadata/identity/")


def test_az_expiry_formats() -> None:
    assert auth._az_expiry({"expires_on": 1_900_000_000}) == 1_900_000_000
    # Older az CLIs return a local-time string only.
    assert auth._az_expiry({"expiresOn": "2030-01-01 10:00:00.000000"}) > 1_800_000_000
    assert auth._az_expiry({"expiresOn": "garbage"}) > 0


def test_az_non_json_output_is_credential_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "_cli", lambda cmd: "ERROR: Please run 'az login'")
    tok, _ = auth.azure_token(env={}, which=lambda name: "/usr/bin/az")
    with pytest.raises(auth.CredentialError, match="not JSON"):
        tok()


def test_missing_access_token_is_credential_error() -> None:
    tok, _ = auth.azure_token(
        env={"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s"},
        post=lambda url, form, headers: {"error": "invalid_client"},
    )
    with pytest.raises(auth.CredentialError, match="no access_token"):
        tok()


def test_unreadable_gcp_credentials(tmp_path: Path) -> None:
    with pytest.raises(auth.CredentialError, match="cannot read"):
        auth.gcp_token(env={}, credentials_file=tmp_path / "missing.json")


def test_invalid_gcp_credentials_json(tmp_path: Path) -> None:
    bad = tmp_path / "key.json"
    bad.write_text("{not json")
    with pytest.raises(auth.CredentialError, match="not JSON"):
        auth.gcp_token(env={}, credentials_file=bad)


def test_incomplete_authorized_user(tmp_path: Path) -> None:
    f = tmp_path / "adc.json"
    f.write_text('{"type": "authorized_user", "client_id": "x"}')
    with pytest.raises(auth.CredentialError, match="missing client_secret, refresh_token"):
        auth.gcp_token(env={}, credentials_file=f)


def test_bad_service_account_key(tmp_path: Path) -> None:
    f = tmp_path / "sa.json"
    f.write_text('{"type": "service_account", "client_email": "a@b", "private_key": "nope"}')
    tok, _ = auth.gcp_token(env={}, credentials_file=f, post=lambda *a: {})
    with pytest.raises(auth.CredentialError, match="not a valid PEM"):
        tok()


def test_error_messages_never_contain_the_secret() -> None:
    secret = "s3cr3t-value-123"
    tok, desc = auth.azure_token(
        env={"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": secret},
        post=lambda url, form, headers: {},
    )
    assert secret not in desc
    with pytest.raises(auth.CredentialError) as exc:
        tok()
    assert secret not in str(exc.value)
