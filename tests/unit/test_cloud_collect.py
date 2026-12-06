"""Code shared by the cloud collectors: service selection, safe_step, add_input, the HTTP client."""

from __future__ import annotations

import http.client
import json
import urllib.request

import pytest

from shorsighted.sources.cloud import auth
from shorsighted.sources.cloud import http as cloud_http
from shorsighted.sources.cloud.collect import add_input, covers_port, safe_step, select_services
from shorsighted.sources.cloud.http import CloudApiError, ReadOnlyClient
from shorsighted.sources.errors import SourceError
from shorsighted.sources.inventory import Inventory


@pytest.mark.parametrize(
    ("spec", "covered"),
    [("22", True), ("*", True), ("1-1024", True), ("23-25", False), ("443", False), ("x", False)],
)
def test_covers_port(spec: str, covered: bool) -> None:
    assert covers_port(spec, 22) is covered


def test_select_services() -> None:
    assert select_services("GCP", None, ("a", "b")) == {"a", "b"}
    assert select_services("GCP", {"a"}, ("a", "b")) == {"a"}
    with pytest.raises(SourceError, match=r"unknown Azure service\(s\): x, y"):
        select_services("Azure", {"a", "y", "x"}, ("a",))


def test_add_input_normalises_and_skips_wildcards() -> None:
    inv = Inventory()
    add_input(inv, "gcp", "project:p", " WWW.Example.com. ", "rid", "loc", "dns", port=8443)
    add_input(inv, "gcp", "project:p", "*.example.com", "rid", "loc", "dns")
    add_input(inv, "gcp", "project:p", "  ", "rid", "loc", "dns")
    (raw,) = inv.inputs
    assert (raw.value, raw.port, raw.source) == ("www.example.com", 8443, "gcp:dns")
    assert raw.tags == ["gcp:project:p", "gcp:dns"]
    assert inv.warnings == ["gcp dns: wildcard name *.example.com skipped (probe concrete hosts)"]


def test_safe_step_warning_text() -> None:
    def denied() -> None:
        raise CloudApiError(403, "AuthorizationFailed", "no", "https://x")

    inv = Inventory()
    safe_step(inv, "[azure s] nsg ssh", "needs Reader", denied)
    assert inv.warnings == ["[azure s] nsg ssh: access denied (needs Reader); skipped"]

    def not_enabled() -> None:
        raise CloudApiError(409, "MissingSubscriptionRegistration", "not registered", "https://x")

    safe_step(inv, "x", "needs Reader", not_enabled)
    assert len(inv.warnings) == 1


TOKEN = "eyJ0eXAi.SECRET-token_value"


def _real_transport_leak_check(token: str) -> str:
    """Send through the real urllib transport; return whatever error text the user would see."""
    cli = ReadOnlyClient(
        lambda: token, transport=cloud_http.urllib_transport(timeout=0.01), retries=0
    )
    try:
        cli.get("https://127.0.0.1:9/never")
    except CloudApiError as exc:
        return str(exc)
    raise AssertionError("expected CloudApiError")


@pytest.mark.parametrize("bad", [f"{TOKEN}\n", f"{TOKEN}\r\nX-Evil: 1", f"Bearer {TOKEN}"])
def test_malformed_token_is_rejected_without_echo(bad: str) -> None:
    # http.client would raise ValueError("Invalid header value b'Bearer <token>...'").
    msg = _real_transport_leak_check(bad)
    assert "SECRET" not in msg and "invalid characters" in msg


def test_network_error_is_a_step_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shorsighted.sources.cloud.http.time.sleep", lambda _s: None)

    def down(method: str, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        raise OSError("connection reset")

    cli = ReadOnlyClient(lambda: TOKEN, transport=down, retries=2)
    inv = Inventory()
    safe_step(inv, "[gcp p] cloud dns", "hint", cli.get, "https://dns.googleapis.com/x")
    assert len(cli.calls) == 3
    assert inv.warnings == ["[gcp p] cloud dns: NetworkError: OSError: connection reset; skipped"]


def test_broken_http_response_is_a_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """http.client errors are not OSError; they must not crash the run."""

    class Opener:
        def open(self, req: object, timeout: float) -> None:
            raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr(cloud_http, "_OPENER", Opener())
    req = urllib.request.Request("https://management.azure.com/x")
    with pytest.raises(OSError, match="IncompleteRead"):
        cloud_http.open_https(req, timeout=1)


def test_non_json_success_is_an_api_error() -> None:
    cli = ReadOnlyClient(lambda: TOKEN, transport=lambda *_: (200, b"<html>"), retries=0)
    with pytest.raises(CloudApiError, match="not JSON"):
        cli.get("https://management.azure.com/x")


def test_azure_next_link_must_stay_https_on_host() -> None:
    page = {"value": [{"id": 1}], "nextLink": "http://management.azure.com/next"}
    cli = ReadOnlyClient(lambda: TOKEN, transport=lambda *_: (200, json.dumps(page).encode()))
    with pytest.raises(CloudApiError, match="BadNextLink"):
        list(cli.azure_pages("https://management.azure.com/x", "1"))
    assert len(cli.calls) == 1


@pytest.mark.parametrize("var", ["AZURE_ACCESS_TOKEN", "GOOGLE_OAUTH_ACCESS_TOKEN"])
def test_env_tokens_are_stripped(var: str) -> None:
    resolve = auth.azure_token if var.startswith("AZURE") else auth.gcp_token
    token, desc = resolve(env={var: f"  {TOKEN}\n"}, which=lambda _n: None)
    assert token() == TOKEN and desc == var


def test_bad_identity_header_does_not_leak() -> None:
    env = {"IDENTITY_ENDPOINT": "http://127.0.0.1:9/msi", "IDENTITY_HEADER": "SECRET\nX: y"}
    with pytest.raises(auth.CredentialError) as e:
        auth._azure_imds(env)
    assert "SECRET" not in str(e.value)


def test_oversized_cloud_response_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cloud_http, "MAX_RESPONSE", 1024)
    big = b"{" + b" " * 2048 + b"}"
    client = cloud_http.ReadOnlyClient(
        token=lambda: "tok", transport=lambda m, u, h: (200, big), retries=0
    )
    with pytest.raises(cloud_http.CloudApiError) as exc:
        client.get("https://management.azure.com/x")
    assert exc.value.code == "ResponseTooLarge"


def test_urllib_transport_reads_at_most_max_response(monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[int] = []

    class Resp:
        status = 200

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def read(self, n: int = -1) -> bytes:
            asked.append(n)
            return b"x" * (n if n >= 0 else 10_000)

    class Opener:
        def open(self, req: object, timeout: float) -> Resp:
            return Resp()

    monkeypatch.setattr(cloud_http, "MAX_RESPONSE", 1024)
    monkeypatch.setattr(cloud_http, "_OPENER", Opener())
    send = cloud_http.urllib_transport()
    with pytest.raises(cloud_http.CloudApiError):
        send("GET", "https://management.azure.com/x", {})
    assert asked == [1025]
