"""Fake Azure ARM / GCP REST transport for collector tests.

Routes are matched on the URL path (query string ignored except pageToken),
so tests describe the cloud as a dict of path -> JSON body. Every request is
recorded with its method, which lets tests assert nothing but GET was sent.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from shorsighted.sources.cloud.http import ReadOnlyClient


@dataclass
class FakeCloud:
    routes: dict[str, Any] = field(default_factory=dict)  # path -> body | (status, body)
    requests: list[tuple[str, str]] = field(default_factory=list)

    def __call__(self, method: str, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        self.requests.append((method, url))
        assert headers["Authorization"] == "Bearer test-token"
        parsed = urllib.parse.urlsplit(url)
        key = parsed.path
        token = urllib.parse.parse_qs(parsed.query).get("pageToken")
        if token:
            key = f"{key}#{token[0]}"
        if key not in self.routes:
            return 404, json.dumps({"error": {"code": "NotFound", "message": key}}).encode()
        body = self.routes[key]
        status = 200
        if isinstance(body, tuple):
            status, body = body
        return status, json.dumps(body).encode()

    def client(self) -> ReadOnlyClient:
        return ReadOnlyClient(lambda: "test-token", transport=self, retries=0)

    @property
    def methods(self) -> set[str]:
        return {m for m, _ in self.requests}


def arm_list(*items: dict[str, Any], next_link: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"value": list(items)}
    if next_link:
        out["nextLink"] = next_link
    return out
