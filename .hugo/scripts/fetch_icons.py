#!/usr/bin/env python3
"""Download one icon per company in tests/realworld/targets/ into .hugo/static/icons/.

Run before build_docs.py. The docs site serves the icons itself. Icons
already on disk are skipped; CI caches the directory.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import html.parser
import io
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import resvg_py
import yaml
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_docs

TARGETS = build_docs.REPO / "tests" / "realworld" / "targets"
MAX_BYTES = 500_000  # download limit
SIZE = 32
TIMEOUT = 8
UA = "Mozilla/5.0 (compatible; ShorSighted docs icon fetcher)"


class _IconLinks(html.parser.HTMLParser):
    """<link rel="icon"> hrefs, ranked by how close the declared size is to 32 px."""

    def __init__(self) -> None:
        super().__init__()
        self.found: list[tuple[int, str]] = []
        self.refresh = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            # content="5; url=https://sbi.bank.in/"
            self.refresh = a.get("content", "").partition("url=")[2].strip(" '\"")
        rel = a.get("rel", "").lower().split()
        if tag != "link" or "icon" not in rel or not a.get("href"):
            return
        size = a.get("sizes", "").split("x")[0]
        rank = int(size) if size.isdigit() else 48
        self.found.append((abs(rank - 32), a["href"]))


def _get(url: str, limit: int) -> tuple[bytes, str] | None:
    if not url.startswith("https://"):
        return None
    req = urllib.request.Request(url, headers={"User-Agent": UA})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310
            return r.read(limit + 1), r.geturl()
    except Exception:  # any failure means try the next source
        return None


def _image(data: bytes) -> bool:
    """Raster image under the size limit, not an HTML error page or SVG."""
    return len(data) <= MAX_BYTES and data.startswith(build_docs.ICON_MAGIC)


def _page_icons(url: str) -> tuple[list[str], str, str]:
    """Icon URLs a page declares, its final URL, and the page it meta-refreshes to."""
    page = _get(url, 512_000)
    if not page:
        return [], "", ""
    parser = _IconLinks()
    with contextlib.suppress(Exception):  # broken markup: fall back to /favicon.ico
        parser.feed(page[0].decode("utf-8", "replace"))
    icons = [urllib.parse.urljoin(page[1], href) for _, href in sorted(parser.found)]
    return icons, page[1], urllib.parse.urljoin(page[1], parser.refresh) if parser.refresh else ""


def candidates(domain: str) -> list[str]:
    icons, final, refresh = _page_icons(f"https://{domain}/")
    if not icons and refresh:
        # sbi.co.in serves a holding page that refreshes to sbi.bank.in.
        icons, final, _ = _page_icons(refresh)
    urls = [u for u in icons if u.startswith("https://")]
    if final:
        urls.append(urllib.parse.urljoin(final, "/favicon.ico"))
    urls.append(f"https://{domain}/favicon.ico")
    urls.append(f"https://icons.duckduckgo.com/ip3/{urllib.parse.quote(domain)}.ico")
    # 404 for unknown domains, so no generic globe.
    urls.append(f"https://www.google.com/s2/favicons?domain={urllib.parse.quote(domain)}&sz=32")
    return list(dict.fromkeys(urls))


def _svg(data: bytes) -> bool:
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return len(data) <= MAX_BYTES and b"<svg" in head and b"<html" not in head


def rasterize(data: bytes) -> bytes | None:
    """SVG as PNG, so the site serves no third-party markup. resvg runs no scripts."""
    try:
        return bytes(resvg_py.svg_to_bytes(svg_string=data.decode("utf-8"), width=SIZE * 2))
    except Exception:  # unparseable SVG: try the next source
        return None


def fetch(domain: str) -> bool:
    for url in candidates(domain):
        got = _get(url, MAX_BYTES)
        data = rasterize(got[0]) if got and _svg(got[0]) else got and got[0]
        if data and _image(data):
            small = shrink(data)
            if small:
                (build_docs.ICON_DIR / f"{domain}.png").write_bytes(small)
                return True
    return False


def shrink(data: bytes) -> bytes | None:
    """Any icon as a 32 px PNG, shown at 16 px."""
    try:
        with Image.open(io.BytesIO(data)) as im:
            if im.format == "ICO":
                im.size = max(im.info.get("sizes", {im.size}), key=lambda s: (s[0] >= SIZE, -s[0]))
            im.load()
            im = im.convert("RGBA")
            im.thumbnail((SIZE, SIZE), Image.Resampling.LANCZOS)
            out = io.BytesIO()
            im.save(out, "PNG", optimize=True)
            return out.getvalue()
    except Exception:  # unreadable image: try the next source
        return None


def main() -> int:
    domains = sorted(
        {
            build_docs.company(str(e["target"]))[1]
            for p in TARGETS.glob("*.yaml")
            for e in yaml.safe_load(p.read_text(encoding="utf-8")) or []
        }
    )
    domains = [d for d in domains if not d.replace(".", "").isdigit()]
    build_docs.ICON_DIR.mkdir(parents=True, exist_ok=True)
    have = build_docs.icon_index()
    todo = [d for d in domains if d not in have]
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        got = sum(pool.map(fetch, todo))
    print(f"icons: {len(domains) - len(todo)} cached, {got} fetched, {len(todo) - got} missing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
