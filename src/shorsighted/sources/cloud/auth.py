"""Credentials for the Azure and GCP collectors, without the vendor SDKs.

Each resolver returns a zero-argument callable that yields a bearer token and
refreshes it shortly before expiry. GCP uses the ``cloud-platform.read-only``
scope. Azure ARM has no read-only scope, so read-only access relies on the
GET-only client and should be backed by the built-in Reader role.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from shorsighted.sources.cloud.http import MAX_RESPONSE, TIMEOUT, open_https, open_no_redirect

AZURE_SCOPE = "https://management.azure.com/.default"
AZURE_RESOURCE = "https://management.azure.com/"
GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
GCP_TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 - public endpoint, not a secret
IMDS_TIMEOUT = 10.0  # link-local; fail fast when not on Azure
CLI_TIMEOUT = 60  # az / gcloud may refresh their own tokens first
REFRESH_EARLY = 300  # seconds before expiry to fetch a new token
TOKEN_TTL = 3600  # OAuth default when a response omits expires_in
UNKNOWN_TTL = 3000  # assumed lifetime when the source reports none (gcloud, old az)

TokenFn = Callable[[], str]
# (url, form fields, headers) -> parsed JSON. Swappable for tests.
Poster = Callable[[str, dict[str, str], dict[str, str]], dict[str, Any]]


class CredentialError(RuntimeError):
    pass


def _post_form(url: str, form: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
    """The only POST in the cloud code: an OAuth token request to an identity endpoint."""
    if not url.startswith("https://"):
        raise CredentialError(f"refusing non-HTTPS token endpoint {url!r}")
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)  # noqa: S310 - scheme checked above
    try:
        status, body = open_https(req, timeout=TIMEOUT, max_bytes=MAX_RESPONSE)
    except OSError as exc:
        raise CredentialError(f"token request to {url} failed: {type(exc).__name__}") from exc
    if status != 200:
        raise CredentialError(f"token request to {url} failed: HTTP {status}")
    return _json(body, url)


def _json(body: bytes | str, source: str) -> dict[str, Any]:
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise CredentialError(f"{source}: response is not JSON") from exc
    if not isinstance(data, dict):
        raise CredentialError(f"{source}: unexpected response")
    return data


def _field(r: dict[str, Any], key: str, source: str) -> str:
    if not r.get(key):
        raise CredentialError(f"{source}: response has no {key}")
    return str(r[key])


class _Cached:
    """Cache a (token, expires_at) fetcher; refresh 5 minutes early."""

    def __init__(self, fetch: Callable[[], tuple[str, float]]) -> None:
        self.fetch = fetch
        self.token, self.expires = "", 0.0

    def __call__(self) -> str:
        if not self.token or time.time() > self.expires - REFRESH_EARLY:
            self.token, self.expires = self.fetch()
        return self.token


def _cli(cmd: list[str]) -> str:
    try:
        # Fixed argv (az / gcloud token commands), never user input.
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=CLI_TIMEOUT, check=True)  # noqa: S603
    except (OSError, subprocess.SubprocessError) as exc:
        raise CredentialError(f"{cmd[0]} failed: {exc}") from exc
    return out.stdout.strip()


def azure_token(
    env: dict[str, str] | None = None,
    post: Poster = _post_form,
    which: Callable[[str], str | None] = shutil.which,
) -> tuple[TokenFn, str]:
    """Return (token function, description of the credential used)."""
    env = dict(os.environ if env is None else env)
    if tok := env.get("AZURE_ACCESS_TOKEN", "").strip():
        return (lambda: tok), "AZURE_ACCESS_TOKEN"
    tenant, cid, secret = (
        env.get("AZURE_TENANT_ID"),
        env.get("AZURE_CLIENT_ID"),
        env.get("AZURE_CLIENT_SECRET"),
    )
    if tenant and cid and secret:
        authority = env.get("AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com").rstrip("/")

        def sp() -> tuple[str, float]:
            r = post(
                f"{authority}/{tenant}/oauth2/v2.0/token",
                {
                    "grant_type": "client_credentials",
                    "client_id": cid,
                    "client_secret": secret,
                    "scope": AZURE_SCOPE,
                },
                {},
            )
            return _field(r, "access_token", "Azure token"), time.time() + float(
                r.get("expires_in", TOKEN_TTL)
            )

        return _Cached(sp), f"service principal {cid}"
    if which("az"):

        def az() -> tuple[str, float]:
            argv = ["az", "account", "get-access-token", "--resource", AZURE_RESOURCE, "-o", "json"]
            r = _json(_cli(argv), "az account get-access-token")
            return _field(r, "accessToken", "az"), _az_expiry(r)

        return _Cached(az), "Azure CLI (az login)"
    if (
        env.get("IDENTITY_ENDPOINT")
        or env.get("MSI_ENDPOINT")
        or env.get("AZURE_USE_MANAGED_IDENTITY")
    ):
        return _Cached(lambda: _azure_imds(env)), "managed identity"
    raise CredentialError(
        "no Azure credentials: set AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET, "
        "run `az login`, or set AZURE_ACCESS_TOKEN"
    )


def _az_expiry(r: dict[str, Any]) -> float:
    """az >= 2.54 returns epoch ``expires_on``; older versions only a local-time ``expiresOn``."""
    if r.get("expires_on"):
        try:
            return float(r["expires_on"])
        except (TypeError, ValueError):
            pass
    if r.get("expiresOn"):
        try:
            return dt.datetime.fromisoformat(str(r["expiresOn"])).timestamp()
        except ValueError:
            pass
    return time.time() + UNKNOWN_TTL


_IMDS_HOSTS = frozenset({"169.254.169.254", "localhost", "127.0.0.1"})


def _imds_url(env: dict[str, str]) -> str:
    """Managed identity is plain HTTP to a local or link-local service, so pin the host."""
    if not env.get("IDENTITY_ENDPOINT"):
        return f"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={AZURE_RESOURCE}"
    url = f"{env['IDENTITY_ENDPOINT']}?api-version=2019-08-01&resource={AZURE_RESOURCE}"
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _IMDS_HOSTS):
        return url
    raise CredentialError(f"refusing unexpected managed-identity endpoint {url!r}")


def _azure_imds(env: dict[str, str]) -> tuple[str, float]:
    # App Service / Functions expose IDENTITY_ENDPOINT; VMs use the fixed IMDS address.
    url = _imds_url(env)
    if env.get("IDENTITY_ENDPOINT"):
        headers = {"X-IDENTITY-HEADER": env.get("IDENTITY_HEADER", "").strip()}
    else:
        headers = {"Metadata": "true"}
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - host pinned by _imds_url
    try:
        status, body = open_no_redirect(req, timeout=IMDS_TIMEOUT, max_bytes=MAX_RESPONSE)
    except OSError as exc:
        raise CredentialError(f"managed identity endpoint unreachable: {exc}") from exc
    except ValueError:
        # http.client's "Invalid header value" message would include IDENTITY_HEADER.
        raise CredentialError("managed identity: IDENTITY_HEADER is not a valid header") from None
    if status != 200:
        raise CredentialError(f"managed identity token request failed: HTTP {status}")
    r = _json(body, "managed identity")
    return _field(r, "access_token", "managed identity"), float(
        r.get("expires_on") or time.time() + UNKNOWN_TTL
    )


def gcp_token(
    env: dict[str, str] | None = None,
    post: Poster = _post_form,
    which: Callable[[str], str | None] = shutil.which,
    credentials_file: Path | None = None,
) -> tuple[TokenFn, str]:
    env = dict(os.environ if env is None else env)
    if tok := env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip():
        return (lambda: tok), "GOOGLE_OAUTH_ACCESS_TOKEN"
    path = credentials_file or (
        Path(env["GOOGLE_APPLICATION_CREDENTIALS"])
        if env.get("GOOGLE_APPLICATION_CREDENTIALS")
        else None
    )
    if path is None:
        adc = (
            Path(env.get("CLOUDSDK_CONFIG") or Path.home() / ".config" / "gcloud")
            / "application_default_credentials.json"
        )
        path = adc if adc.exists() else None
    if path is not None:
        try:
            info = _json(Path(path).read_text(encoding="utf-8"), str(path))
        except OSError as exc:
            raise CredentialError(f"cannot read GCP credentials {path}: {exc.strerror}") from exc
        except UnicodeDecodeError:
            raise CredentialError(f"{path}: not a JSON credentials file") from None
        kind = info.get("type")
        if kind == "service_account":
            return _Cached(lambda: _gcp_service_account(info, post)), (
                f"service account {info.get('client_email')}"
            )
        if kind == "authorized_user":
            missing = {"client_id", "client_secret", "refresh_token"} - info.keys()
            if missing:
                raise CredentialError(f"{path}: missing {', '.join(sorted(missing))}")

            def refresh() -> tuple[str, float]:
                r = post(
                    GCP_TOKEN_URL,
                    {
                        "grant_type": "refresh_token",
                        "client_id": info["client_id"],
                        "client_secret": info["client_secret"],
                        "refresh_token": info["refresh_token"],
                    },
                    {},
                )
                return _field(r, "access_token", "GCP token"), time.time() + float(
                    r.get("expires_in", TOKEN_TTL)
                )

            return _Cached(refresh), "application default credentials (user)"
        raise CredentialError(f"{path}: unsupported credential type {kind!r}")
    if which("gcloud"):

        def gc() -> tuple[str, float]:
            return _cli(["gcloud", "auth", "print-access-token"]), time.time() + UNKNOWN_TTL

        return _Cached(gc), "gcloud CLI (gcloud auth login)"
    raise CredentialError(
        "no GCP credentials: set GOOGLE_APPLICATION_CREDENTIALS to a service-account key, "
        "run `gcloud auth application-default login`, or set GOOGLE_OAUTH_ACCESS_TOKEN"
    )


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _gcp_service_account(info: dict[str, Any], post: Poster) -> tuple[str, float]:
    """OAuth 2.0 JWT-bearer grant, signed locally with the service-account key."""
    missing = {"client_email", "private_key"} - info.keys()
    if missing:
        raise CredentialError(f"service-account key is missing {', '.join(sorted(missing))}")
    now = int(time.time())
    token_uri = info.get("token_uri") or GCP_TOKEN_URL
    header = {"alg": "RS256", "typ": "JWT", "kid": info.get("private_key_id", "")}
    claims = {
        "iss": info["client_email"],
        "scope": GCP_SCOPE,
        "aud": token_uri,
        "iat": now,
        "exp": now + TOKEN_TTL,
    }
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    try:
        key = serialization.load_pem_private_key(info["private_key"].encode(), password=None)
    except ValueError as exc:
        raise CredentialError("service-account private_key is not a valid PEM key") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CredentialError("service-account key is not RSA")
    sig = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    r = post(
        token_uri,
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": f"{signing_input}.{_b64(sig)}",
        },
        {},
    )
    return _field(r, "access_token", "GCP token"), time.time() + float(
        r.get("expires_in", TOKEN_TTL)
    )
