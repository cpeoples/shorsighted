"""Read-only JSON-over-HTTPS client shared by the Azure and GCP collectors.

Both clouds have plain REST APIs, so we call them directly instead of pulling
in two SDKs. Every API request goes through :meth:`ReadOnlyClient.get`, which
only issues ``GET``. The one ``POST`` is the token exchange in ``auth.py``,
sent to identity endpoints only.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

USER_AGENT = "shorsighted (read-only inventory)"
MAX_PAGES = 1000
TIMEOUT = 30.0  # seconds, per request (API calls and token requests)
MAX_RESPONSE = 32 * 1024 * 1024  # bytes per response; larger bodies are refused, not buffered
RETRIES = 4  # on 429, 5xx and network errors, with exponential backoff from 1s
# RFC 6750 b64token. Anything else (a trailing newline from a pasted env var)
# makes http.client raise ValueError with the header value, token included.
_BEARER = re.compile(r"[A-Za-z0-9\-._~+/]+=*")


class CloudApiError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, url: str) -> None:
        # Status 0: no HTTP response (network error, refused nextLink, page cap).
        super().__init__(f"HTTP {status} {code}: {message}" if status else f"{code}: {message}")
        self.status, self.code, self.message, self.url = status, code, message, url

    @property
    def denied(self) -> bool:
        return self.status in (401, 403)

    @property
    def not_enabled(self) -> bool:
        """GCP 'API not enabled' / Azure 'provider not registered': nothing to inventory."""
        text = f"{self.code} {self.message}".lower()
        return (self.status == 403 and "has not been used" in text) or (
            "not registered" in text or "subscriptionnotregistered" in text
        )


# (method, url, headers) -> (status, body). Tests swap this out.
Transport = Callable[[str, str, dict[str, str]], tuple[int, bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib copies Authorization onto redirects, even cross-host or to http://.

    None of the APIs we call redirect, so a 3xx is returned to the caller as-is.
    """

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def open_https(
    req: urllib.request.Request, timeout: float, max_bytes: int = -1
) -> tuple[int, bytes]:
    """Send one HTTPS request without following redirects; HTTP errors are returned, not raised."""
    if not req.full_url.startswith("https://"):
        raise ValueError(f"refusing non-HTTPS URL {req.full_url!r}")
    return open_no_redirect(req, timeout, max_bytes)


def open_no_redirect(
    req: urllib.request.Request, timeout: float, max_bytes: int = -1
) -> tuple[int, bytes]:
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(max_bytes)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(max_bytes)
    except http.client.HTTPException as exc:
        # IncompleteRead, BadStatusLine, ...: a broken response, not a bug. Callers
        # already treat OSError as a per-request network failure.
        raise OSError(f"{type(exc).__name__}: {exc}") from exc


def urllib_transport(timeout: float = TIMEOUT) -> Transport:
    def send(method: str, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        if method != "GET" or not url.startswith("https://"):
            raise ValueError(f"refusing {method} {url!r}: the cloud client is GET-over-HTTPS only")
        req = urllib.request.Request(url, method=method, headers=headers)  # noqa: S310 - open_https checks scheme
        status, body = open_https(req, timeout, MAX_RESPONSE + 1)
        _check_size(status, body, url)
        return status, body

    return send


@dataclass
class ReadOnlyClient:
    token: Callable[[], str]
    transport: Transport = field(default_factory=urllib_transport)
    retries: int = RETRIES
    calls: list[str] = field(default_factory=list)  # every URL fetched, for tests/audit

    def get(self, url: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        if not url.startswith("https://"):
            raise ValueError(f"refusing non-HTTPS URL {url!r}")
        if params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(params)}"
        token = self.token()
        if not _BEARER.fullmatch(token):
            # Never echo the token: this message reaches the terminal.
            raise CloudApiError(0, "InvalidToken", "access token has invalid characters", url)
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        delay = 1.0
        for attempt in range(self.retries + 1):
            self.calls.append(url)
            try:
                status, body = self.transport("GET", url, headers)
            except OSError as exc:  # DNS, TLS, timeout: a warning for this step, not a crash
                status, body = 0, f"{type(exc).__name__}: {getattr(exc, 'reason', exc)}".encode()
            _check_size(status, body, url)
            if (status in (0, 429) or status >= 500) and attempt < self.retries:
                time.sleep(delay)
                delay *= 2
                continue
            if status == 0 or status >= 400:
                raise _error(status, body, url)
            try:
                return json.loads(body or b"{}")  # type: ignore[no-any-return]
            except ValueError:
                raise CloudApiError(status, "InvalidJson", "response is not JSON", url) from None
        raise _error(status, body, url)  # pragma: no cover - loop always returns/raises

    def azure_pages(self, url: str, api_version: str) -> Iterator[dict[str, Any]]:
        """Azure ARM list: ``value`` items, ``nextLink`` (already carries api-version)."""
        host = urllib.parse.urlsplit(url).hostname
        page = self.get(url, {"api-version": api_version})
        for _ in range(MAX_PAGES):
            yield from page.get("value", []) or []
            nxt = page.get("nextLink")
            if not nxt:
                return
            # The bearer token goes wherever nextLink points; only follow it on the same host.
            link = urllib.parse.urlsplit(nxt)
            if link.scheme != "https" or link.hostname != host:
                raise CloudApiError(0, "BadNextLink", f"nextLink points off https://{host}", nxt)
            page = self.get(nxt)
        raise _truncated(url)

    def gcp_pages(self, url: str, items_key: str = "items") -> Iterator[dict[str, Any]]:
        """GCP list: ``items`` (or a named key) and ``nextPageToken``."""
        params: dict[str, str] = {}
        for _ in range(MAX_PAGES):
            page = self.get(url, params or None)
            items = page.get(items_key, []) or []
            if isinstance(items, dict):  # aggregatedList: {scope: {kind: [..]}}
                for scoped in items.values():
                    for v in scoped.values():
                        if isinstance(v, list):
                            yield from v
            else:
                yield from items
            token = page.get("nextPageToken")
            if not token:
                return
            params = {"pageToken": token}
        raise _truncated(url)


def _check_size(status: int, body: bytes, url: str) -> None:
    if len(body) > MAX_RESPONSE:
        raise CloudApiError(
            status, "ResponseTooLarge", f"response exceeds {MAX_RESPONSE // 2**20} MiB", url
        )


def _truncated(url: str) -> CloudApiError:
    return CloudApiError(
        0, "TooManyPages", f"stopped after {MAX_PAGES} pages; results incomplete", url
    )


def _error(status: int, body: bytes, url: str) -> CloudApiError:
    if status == 0:
        return CloudApiError(0, "NetworkError", body.decode("utf-8", "replace"), url)
    code, message = "", body[:300].decode("utf-8", "replace")
    try:
        doc = json.loads(body)
        err = doc.get("error", doc)
        if isinstance(err, dict):
            code = str(err.get("code") or err.get("status") or "")
            message = str(err.get("message") or message)
    except (ValueError, AttributeError):
        pass  # not a JSON error body; keep the HTTP status message
    return CloudApiError(status, code, message, url)
