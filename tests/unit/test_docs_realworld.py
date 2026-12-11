"""The docs site generator: remote text must not become markup, pages render."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

SCRIPT = Path(__file__).resolve().parents[2] / ".hugo" / "scripts" / "build_docs.py"


def _page(tmp_path: Path) -> str:
    """The real-world page plus its separately served table."""
    page = (tmp_path / "content" / "realworld.md").read_text()
    table = tmp_path / "data" / "realworld-table.html"
    return page + (table.read_text() if table.exists() else "")


@pytest.fixture
def build_docs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_docs", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "DOCS", tmp_path / "docs")
    monkeypatch.setattr(mod, "CONTENT", tmp_path / "content")
    monkeypatch.setattr(mod, "BADGE_FILE", tmp_path / "badges" / "realworld.json")
    monkeypatch.setattr(mod, "TABLE_FILE", tmp_path / "data" / "realworld-table.html")
    (tmp_path / "docs").mkdir()
    return mod


def _summary(**row: object) -> dict[str, Any]:
    base = {
        "target": "example.com",
        "category": "web",
        "why": "test",
        "grade": "B",
        "kex": "pq_hybrid",
        "group": "X25519MLKEM768",
        "result": "agree",
        "notes": [],
    }
    return {
        "generated_at": "2026-12-06T00:00:00+00:00",
        "tool_version": "1.0.0",
        "oracles": {"pq": "OpenSSL 3.5.10"},
        "probed_from": "test",
        "totals": {"targets": 1, "agree": 1, "disagree": 0, "unreachable": 0, "flaky": 0},
        "targets": [{**base, **row}],
    }


def test_remote_text_is_escaped(build_docs: ModuleType, tmp_path: Path) -> None:
    hostile = '<img src=x onerror="alert(1)">|'
    data = _summary(result="disagree", notes=[hostile], group=hostile, why=hostile)
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert "<img" not in page
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#124;" in page


def test_intercepted_targets_are_not_counted(build_docs: ModuleType, tmp_path: Path) -> None:
    data = _summary()
    data["targets"].append({**data["targets"][0], "target": "claude.ai", "result": "intercepted"})
    data["totals"].update(targets=2, intercepted=1)
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert "1 of 1 measured endpoints negotiated post-quantum" in page
    assert "**1 targets were not measured**" in page
    assert '>Web</a> | 2 | 1 (100%) | <span class="rw-bar rw-bar-thin">' in page
    assert "</span> | 0 | 0 | 1 | 0 |" in page
    # Dashboard counts measured endpoints only.
    assert 'aria-label="100% post-quantum"' in page
    assert "--c:#1f9d55" in page  # 100%: grade A green
    assert "1<small> / 1</small>" in page
    assert "1 measured, 1 not" in page


def test_page_skipped_without_summary(build_docs: ModuleType, tmp_path: Path) -> None:
    build_docs.gen_realworld()
    assert not (tmp_path / "content" / "realworld.md").exists()


def test_committed_summary_renders(build_docs: ModuleType, tmp_path: Path) -> None:
    committed = SCRIPT.parents[2] / "docs" / "realworld.json"
    data = json.loads(committed.read_text())
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert f"**{data['totals']['targets']} targets**" in page
    assert page.count("<tr data-cat=") == len(data["targets"])
    main = (tmp_path / "content" / "realworld.md").read_text()
    assert "<tr data-cat=" not in main
    assert 'data-src="/data/realworld-table.html?v=' in main


def test_grade_rules_link_to_catalog(build_docs: ModuleType, tmp_path: Path) -> None:
    data = _summary(grade="C", grade_rules=["tls.legacy-enabled"])
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert '<a class="rw-rule" href="/rules/#tls-legacy-enabled">tls.legacy-enabled</a>' in page
    assert '<td data-sort="C"><span class="chip chip-grade-C">C</span></td>' in page


def test_grade_deadline_is_shown(build_docs: ModuleType, tmp_path: Path) -> None:
    data = _summary(grade="F", grade_rules=["chain.distrust-in-life"], grade_deadline="2027-03-15")
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert '<span class="rw-when">by 2027-03-15</span>' in page
    assert "Chrome and Edge distrust P-256 CA chains on 2027-03-15" in page


def test_unreachable_row_says_why(build_docs: ModuleType, tmp_path: Path) -> None:
    data = _summary(
        grade="-",
        kex="error",
        group="",
        result="unreachable",
        notes=["timeout: connect timed out after 10s"],
    )
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert ">timed out</span>" in page
    assert ">not measured<" in page
    assert ">error<" not in page


def test_group_glossary_matches_probe_registry(build_docs: ModuleType) -> None:
    from shorsighted.checks.ssh import MLKEM_KEX, SNTRUP_KEX
    from shorsighted.probe.groups import ALL_GROUPS

    tls = {name: code for name, proto, code, *_ in build_docs.KEX_GROUPS if proto == "TLS"}
    assert tls == {g.name: g.code for g in ALL_GROUPS}
    ssh = {name for name, proto, *_ in build_docs.KEX_GROUPS if proto == "SSH"}
    assert ssh == MLKEM_KEX | {n for n in SNTRUP_KEX if "@" not in n}


def test_every_published_group_is_explained(build_docs: ModuleType) -> None:
    committed = SCRIPT.parents[2] / "docs" / "realworld.json"
    seen = {r["group"] for r in json.loads(committed.read_text())["targets"] if r["group"]}
    assert seen <= {g[0] for g in build_docs.KEX_GROUPS}


def test_grade_a_lists_no_driving_rules(build_docs: ModuleType, tmp_path: Path) -> None:
    data = _summary(grade="A", grade_rules=["chain.quantum-vulnerable-auth"])
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert 'href="/rules/#chain-quantum-vulnerable-auth"' not in page


def test_overview_hero_replaces_whole_picture_block(build_docs: ModuleType, tmp_path: Path) -> None:
    build_docs.copy_prose()
    page = (tmp_path / "content" / "overview.md").read_text()
    assert "{{< brandhero >}}" in page
    assert "<picture>" not in page
    assert '<p align="center">' not in page  # would nest the shortcode's <p>


@pytest.mark.parametrize(
    ("pct", "color"),
    [
        (100, "#1f9d55"),
        (90, "#1f9d55"),
        (89, "#6cae2f"),
        (80, "#6cae2f"),
        (70, "#d4a20b"),
        (69, "#e8710a"),
        (60, "#e8710a"),
        (59, "#d0312d"),
        (0, "#d0312d"),
    ],
)
def test_share_color_uses_grade_cutoffs(build_docs: ModuleType, pct: int, color: str) -> None:
    assert build_docs.share_color(pct) == color


def test_badge_matches_gauge(build_docs: ModuleType, tmp_path: Path) -> None:
    build_docs.write_realworld_badge(59, 100)
    badge = json.loads((tmp_path / "badges" / "realworld.json").read_text())
    assert badge["message"] == "59/100 (59%)"
    assert badge["color"] == "#d0312d"


@pytest.mark.parametrize(
    ("target", "name", "icon"),
    [
        ("api16-normal-c-useast1a.tiktokv.com", "TikTok", "tiktokv.com"),
        ("www.sainsburys.co.uk", "Sainsbury's", "sainsburys.co.uk"),
        ("smtps://smtp.yandex.com:465", "Yandex", "yandex.com"),
        ("pop3://outlook.office365.com:110", "Microsoft 365", "office365.com"),
        ("play.hulu.com", "Hulu", "hulu.com"),
        ("spclient.wg.spotify.com", "Spotify", "spotify.com"),
        ("smtp.gmail.com:587", "Gmail", "gmail.com"),
        ("one.one.one.one", "Cloudflare", "one.one.one.one"),
        ("unlisted.example", "unlisted.example", "unlisted.example"),
    ],
)
def test_company_names(build_docs: ModuleType, target: str, name: str, icon: str) -> None:
    assert build_docs.company(target) == (name, icon)


def test_every_target_has_a_company(build_docs: ModuleType) -> None:
    targets = build_docs.REPO / "tests" / "realworld" / "targets"
    hosts = {
        build_docs.base_domain(build_docs.target_host(str(e["target"])))
        for p in targets.glob("*.yaml")
        if p.stem not in build_docs.FIXTURE_CATEGORIES
        for e in yaml.safe_load(p.read_text(encoding="utf-8")) or []
    }
    missing = sorted(
        h for h in hosts if h not in build_docs.COMPANY_OF and not h.replace(".", "").isdigit()
    )
    assert not missing, f"add to tests/realworld/companies.yaml: {missing}"


def test_company_cell_falls_back_to_sibling_icon(build_docs: ModuleType) -> None:
    own = build_docs.company_cell(
        "api.ably.io", {"ably.io": "ably.io.png", "ably.com": "ably.com.png"}
    )
    assert 'icons/ably.io.png"' in own and 'data-rw-co="Ably"' in own
    sibling = build_docs.company_cell("api.ably.io", {"ably.com": "ably.com.png"})
    assert 'icons/ably.com.png"' in sibling
    assert "<img" not in build_docs.company_cell("api.ably.io", {})


def test_fetch_icons_accepts_images_only(build_docs: ModuleType) -> None:
    pytest.importorskip("PIL")
    pytest.importorskip("resvg_py")
    spec = importlib.util.spec_from_file_location("fetch_icons", SCRIPT.parent / "fetch_icons.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod._image(b"\x89PNG\r\n\x1a\n")
    assert not mod._image(b"<!doctype html>")
    assert not mod._image(b"<svg xmlns=")
    assert mod._image(b"BM6\xc0\x00\x00")  # jnj.com serves a BMP


def test_fetch_icons_reads_meta_refresh() -> None:
    pytest.importorskip("PIL")
    pytest.importorskip("resvg_py")
    spec = importlib.util.spec_from_file_location("fetch_icons", SCRIPT.parent / "fetch_icons.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    parser = mod._IconLinks()
    parser.feed('<meta http-equiv="refresh" content="5; url=https://sbi.bank.in/">')
    assert parser.refresh == "https://sbi.bank.in/"


def test_fetch_icons_rasterizes_svg() -> None:
    pytest.importorskip("PIL")
    pytest.importorskip("resvg_py")
    spec = importlib.util.spec_from_file_location("fetch_icons", SCRIPT.parent / "fetch_icons.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8" fill="red"/></svg>'
    assert mod._svg(svg) and not mod._svg(b"<!doctype html><html><svg></svg>")
    png = mod.rasterize(svg)
    assert png and mod._image(png) and mod.shrink(png)
    assert mod.rasterize(b"<svg") is None


def test_rw_updated_shows_utc(build_docs: ModuleType) -> None:
    line = build_docs.rw_updated("2026-12-06T15:23:54-05:00")
    assert '<time datetime="2026-12-06T20:23:54+00:00">6 Dec 2026, 20:23 UTC</time>' in line
    assert "hourly" not in line


def test_table_slot_has_a_skeleton(build_docs: ModuleType) -> None:
    slot = build_docs.rw_table_slot("<table></table>")
    heads = "".join(f"<th>{name}</th>" for name, _ in build_docs.RW_COLS)
    assert 'aria-busy="true"' in slot
    assert heads in slot
    assert slot.count('<span class="rw-bone">') == build_docs.SKELETON_ROWS * len(
        build_docs.RW_COLS
    )
    assert build_docs.TABLE_FILE.read_text() == "<table></table>\n"


def test_badssl_is_left_out_of_the_headline(build_docs: ModuleType, tmp_path: Path) -> None:
    data = _summary()
    data["targets"].append(
        {**data["targets"][0], "target": "rc4.badssl.com", "category": "badssl", "kex": "no_tls13"}
    )
    (tmp_path / "docs" / "realworld.json").write_text(json.dumps(data))
    build_docs.gen_realworld()
    page = _page(tmp_path)
    assert "1<small> / 1</small>" in page
    assert "leave out the 1 badssl.com test hosts" in page
    assert json.loads(build_docs.BADGE_FILE.read_text())["message"] == "1/1 (100%)"
    assert 'class="rw-fixture">Test host</td>' in page
    assert 'data-rw-co="badssl.com"' not in page
