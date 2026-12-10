#!/usr/bin/env python3
"""Generate the ShorSighted Hugo documentation site content.

Deterministic, and it invents nothing; every page comes from the repo itself:

  1. Prose: README.md (overview), docs/cli.md, docs/architecture.md,
     docs/remediations.md and docs/checks/SSD-*.md, with Relearn front matter
     and intra-repo links rewritten to site pages (or GitHub for files the
     site doesn't publish).
  2. Data pages:
       - Rule catalog, from src/shorsighted/data/remediations.yaml (the same
         text `shorsighted explain <rule>` prints and the reports embed)
       - Deadlines, from src/shorsighted/data/deadlines.yaml
       - Report schema, from docs/report.schema.json
       - Real-world results, from docs/realworld.json (the differential suite)
  3. A landing page, llms.txt, and the brand assets from docs/assets.

    python .hugo/scripts/build_docs.py
    hugo server -s .hugo

The content/ tree is overwritten on every run; do not hand-edit it.
"""

from __future__ import annotations

import datetime
import hashlib
import html
import json
import os
import re
import shutil
import sys
import urllib.parse
from pathlib import Path

import yaml

HUGO_DIR = Path(__file__).resolve().parent.parent
REPO = HUGO_DIR.parent
CONTENT = HUGO_DIR / "content"
DOCS = REPO / "docs"
DATA = REPO / "src" / "shorsighted" / "data"
GH = "https://github.com/cpeoples/shorsighted/blob/main"
SITE_URL = "https://cpeoples.github.io/shorsighted/"
TARGETS_URL = "https://github.com/cpeoples/shorsighted/tree/main/tests/realworld/targets"
TAGLINE = (
    "Find the TLS and SSH endpoints that will break, or are already exposed, "
    "as the Web PKI and SSH move to post-quantum cryptography."
)

# (source, slug, nav title, weight). Check pages are added by copy_checks.
PROSE_PAGES = [
    (REPO / "README.md", "overview", "Overview", 10),
    (DOCS / "cli.md", "cli", "CLI reference", 20),
    (DOCS / "remediations.md", "remediations", "Remediation catalog", 45),
    (DOCS / "architecture.md", "architecture", "Architecture", 60),
    (DOCS / "threat-model.md", "threat-model", "Threat model", 65),
]

# Repo paths that have a page on the site. Anything else relative goes to GitHub.
SITE_LINKS = {
    "README.md": "/overview/",
    "docs/cli.md": "/cli/",
    "docs/remediations.md": "/remediations/",
    "docs/architecture.md": "/architecture/",
    "docs/threat-model.md": "/threat-model/",
    "docs/report.schema.json": "/report-schema/",
    "docs/realworld.json": "/realworld/",
    "src/shorsighted/data/deadlines.yaml": "/deadlines/",
    "src/shorsighted/data/remediations.yaml": "/rules/",
}

LINK_RE = re.compile(r"\]\((?!https?://|#|mailto:|/)([^)\s]+)\)")
# The README's centered <picture> hero, including its <p align="center"> wrapper.
PICTURE_RE = re.compile(r"(?:<p[^>]*>\s*)?<picture>.*?</picture>(?:\s*</p>)?", re.DOTALL)
# GitHub-only status badges; the site has no use for them.
BADGES_RE = re.compile(r"<!-- BADGES_START.*?<!-- BADGES_END -->\n*", re.DOTALL)


def log(msg: str) -> None:
    print(f"build_docs: {msg}", file=sys.stderr)


def front_matter(title: str, weight: int, extra: str = "") -> str:
    title = title.replace('"', '\\"')
    return f'+++\ntitle = "{title}"\nweight = {weight}\n{extra}+++\n\n'


def write_page(rel: str, text: str) -> None:
    out = CONTENT / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")


def strip_leading_h1(body: str) -> str:
    lines = body.splitlines()
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if line.startswith("# "):
            return "\n".join(lines[i + 1 :]).lstrip("\n")
        break
    return body


def check_slug(path: str) -> str:
    return "/checks/" + Path(path).stem.lower() + "/"


def rewrite_links(body: str, src: Path) -> str:
    """Point repo-relative links at site pages, or at GitHub when unpublished."""

    def repl(m: re.Match[str]) -> str:
        target, _, frag = m.group(1).partition("#")
        rel = os.path.relpath(src.parent / target, REPO).replace(os.sep, "/")
        if rel.startswith("docs/checks/") and rel.endswith(".md"):
            dest = check_slug(rel)
        else:
            dest = SITE_LINKS.get(rel, f"{GH}/{rel}")
        return f"]({dest}{'#' + frag if frag else ''})"

    return LINK_RE.sub(repl, body)


def copy_prose() -> None:
    copied = 0
    for src, slug, title, weight in PROSE_PAGES:
        if not src.exists():
            log(f"skip missing {src.relative_to(REPO)}")
            continue
        body = src.read_text(encoding="utf-8")
        body = BADGES_RE.sub("", body)
        if slug == "overview":
            # <picture> follows the OS theme; the site has its own toggle, so
            # swap in the class-switched hero the CSS shows per variant.
            body = PICTURE_RE.sub("{{< brandhero >}}", body, count=1)
        body = rewrite_links(strip_leading_h1(body), src)
        write_page(f"{slug}.md", front_matter(title, weight) + body)
        copied += 1
    log(f"copied {copied} prose page(s)")


def copy_checks() -> None:
    pages = sorted((DOCS / "checks").glob("SSD-*.md"))
    write_page(
        "checks/_index.md",
        front_matter("Checks", 30, "alwaysopen = false\n")
        + "Each check id groups related findings; each finding carries a stable "
        "rule id (see the [rule catalog](/rules/)). Run `shorsighted explain "
        '<check>` for the same text in your terminal.\n\n{{% pages description="true" display="tree" %}}\n',
    )
    for i, src in enumerate(pages):
        text = src.read_text(encoding="utf-8")
        first = text.splitlines()[0].removeprefix("# ").strip()
        body = rewrite_links(strip_leading_h1(text), src)
        write_page(f"checks/{src.stem.lower()}.md", front_matter(first, 10 + i) + body)
    log(f"copied {len(pages)} check page(s)")


SNIPPET_LANG = {
    "nginx": "nginx",
    "apache": "apache",
    "aws": "bash",
    "aws-cli": "bash",
    "certbot": "bash",
    "openssl": "bash",
    "cert-manager": "yaml",
    "go": "go",
    "windows": "powershell",
    "openssl.cnf": "ini",
    "postfix": "ini",
    "postgres": "ini",
    "postgresql": "ini",
}


def chip_label(kind: str, label: str) -> str:
    return f'<span class="chip chip-{kind}">{label}</span>'


def chip(kind: str) -> str:
    return chip_label(kind, kind)


def load_catalog() -> dict[str, dict]:
    return yaml.safe_load((DATA / "remediations.yaml").read_text(encoding="utf-8"))


def load_deadlines() -> list[dict]:
    """Deadlines in page order (date, then id), shared by the page and llms.txt."""
    entries = yaml.safe_load((DATA / "deadlines.yaml").read_text(encoding="utf-8"))
    return sorted(entries, key=lambda e: (str(e["date"]), e["id"]))


def gen_rules() -> None:
    """One section per rule id, grouped by rule family (kex., chain., ...)."""
    catalog = load_catalog()
    families: dict[str, list[str]] = {}
    for rid in catalog:
        families.setdefault(rid.split(".", 1)[0], []).append(rid)
    counts: dict[str, int] = {}
    for entry in catalog.values():
        counts[entry.get("kind", "fix")] = counts.get(entry.get("kind", "fix"), 0) + 1
    lines = [
        front_matter("Rule catalog", 40),
        "Every finding carries a stable rule id (`rule` in JSON, SARIF and CSV). "
        "This page is generated from the bundled catalog, "
        f"[`remediations.yaml`]({GH}/src/shorsighted/data/remediations.yaml): the "
        "same guidance `shorsighted explain <rule>` prints and the HTML, Markdown "
        "and SARIF reports embed. The finding's own remediation text, specific to "
        "what was detected, comes first in a report; this adds the detail.\n",
        f"**{len(catalog)} rules**: "
        + ", ".join(
            f"{counts[k]} {chip(k)}" for k in ("fix", "plan", "note", "pass") if k in counts
        )
        + ". Override or extend entries with `--remediations FILE`; see "
        "[Remediation catalog](/remediations/).\n",
        "| Family | Rules |",
        "|---|---|",
    ]
    for fam, rids in families.items():
        lines.append(f"| `{fam}` | " + ", ".join(f"[`{r}`](#{anchor(r)})" for r in rids) + " |")
    for fam, rids in families.items():
        lines += ["", f"## `{fam}`", ""]
        for rid in rids:
            e = catalog[rid]
            lines += [
                f"### `{rid}` {{#{anchor(rid)}}}",
                "",
                f"{chip(e.get('kind', 'fix'))} **{e.get('title', '')}**",
                "",
            ]
            if e.get("why"):
                lines += [e["why"].strip(), ""]
            for n, step in enumerate(e.get("steps", []) or [], 1):
                lines.append(f"{n}. {step}")
            if e.get("steps"):
                lines.append("")
            for platform, code in (e.get("snippets") or {}).items():
                lang = SNIPPET_LANG.get(platform, "text")
                lines += [f"**{platform}**", "", f"```{lang}", str(code).rstrip(), "```", ""]
            refs = e.get("references") or []
            if refs:
                lines.append("References: " + " · ".join(f"<{r}>" for r in refs))
                lines.append("")
    write_page("rules.md", "\n".join(lines) + "\n")
    log(f"generated rule catalog ({len(catalog)} rules, {len(families)} families)")


def anchor(rule_id: str) -> str:
    return rule_id.replace(".", "-")


def gen_deadlines() -> None:
    entries = load_deadlines()
    verified = sum(1 for e in entries if e.get("verified"))
    lines = [
        front_matter("Deadlines", 50),
        "Every date ShorSighted reports comes from "
        f"[`deadlines.yaml`]({GH}/src/shorsighted/data/deadlines.yaml), and a "
        "finding's severity rises from *before* to *after* as its deadline "
        "approaches. `verified` entries cite a primary source (the standards "
        "body, vendor or regulator); unverified ones are marked and never count "
        "towards `--fail-on` unless you pass `--include-unverified`. "
        "`milestone` and `announcement` entries are context only and are never "
        "attached to findings. Run `shorsighted deadlines list` for the same "
        "data with days remaining.\n",
        f"**{len(entries)} entries**, {verified} verified against a primary source.\n",
        '<div class="nowrap-table">\n',
        "| Date | Deadline | Organization | Kind | Severity | Source |",
        "|---|---|---|---|---|---|",
    ]
    for e in entries:
        kind = e.get("kind", "deadline")
        sev = f"{chip(e['severity_before'])} → {chip(e['severity_after'])}"
        src = f"[{'verified' if e.get('verified') else 'unverified'}]({e['source_url']})"
        lines.append(
            f"| {e['date']} | [{e['title']}](#{e['id']}) | {e['org']} | {kind} | {sev} | {src} |"
        )
    lines += ["", "</div>", "", "## Details", ""]
    for e in entries:
        lines += [
            f"### {e['title']} {{#{e['id']}}}",
            "",
            f"`{e['id']}` · {e['date']} · applies to `{e['applies_to']}`"
            + (f" · rule `{json.dumps(e['rule'])}`" if e.get("rule") else ""),
            "",
        ]
        if e.get("notes"):
            lines += [str(e["notes"]).strip(), ""]
        lines += [f"Source: <{e['source_url']}>", ""]
    write_page("deadlines.md", "\n".join(lines))
    log(f"generated deadlines page ({len(entries)} entries)")


KEX_LABEL = {
    "pq_hybrid": ("pass", "post-quantum"),
    "legacy_draft_pq": ("medium", "draft PQ"),
    "classical_only": ("high", "classical"),
    "no_tls13": ("critical", "no TLS 1.3"),
    "error": ("info", "error"),
}


GRADES = ("A", "B", "C", "D", "F")


def grade_chip(grade: str) -> str:
    """A-F on the HTML report's green-to-red scale (chip-grade-* in custom.css)."""
    kind = f"grade-{grade}" if grade in GRADES else "info"
    return chip_label(kind, esc(grade))


RESULT_LABEL = {
    "agree": "pass",
    "disagree": "critical",
    "unreachable": "info",
    "intercepted": "medium",
}


def unreachable_reason(note: str) -> str:
    """Short reason for an unreachable row: 'timeout: connect timed out after 10s' -> 'timed out'."""
    n = note.lower()
    for key, text in (
        ("timed out", "timed out"),
        ("timeout", "timed out"),
        ("reset", "connection reset"),
        ("refused", "connection refused"),
        ("nxdomain", "no DNS record"),
        ("closed", "connection closed"),
    ):
        if key in n:
            return text
    return "no answer"


BADGE_LOGO = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
    '<defs><linearGradient id="g" x1="0" x2="1"><stop offset="0" stop-color="#a78bfa"/>'
    '<stop offset="1" stop-color="#22d3ee"/></linearGradient></defs>'
    '<path d="M1.5 12S5.5 4.5 12 4.5 22.5 12 22.5 12 18.5 19.5 12 19.5 1.5 12 1.5 12Z" '
    'fill="none" stroke="url(#g)" stroke-width="2"/>'
    '<circle cx="12" cy="12" r="4" fill="url(#g)"/>'
    '<circle cx="12" cy="12" r="1.6" fill="#0c0b1f"/></svg>'
)
# Badge and gauge color by post-quantum share, on the grade cutoffs.
SHARE_COLORS = (
    (90, "#1f9d55"),  # A
    (80, "#6cae2f"),  # B
    (70, "#d4a20b"),  # C
    (60, "#e8710a"),  # D
)
FAIL_COLOR = "#d0312d"  # F


def share_color(pct: int) -> str:
    """Badge and gauge color for a post-quantum share."""
    return next((c for floor, c in SHARE_COLORS if pct >= floor), FAIL_COLOR)


def pct(n: int, total: int) -> int:
    return round(100 * n / total) if total else 0


def rw_bar(parts: list[tuple[str, int, str]], *, legend: bool = True, thin: bool = False) -> str:
    """Stacked bar from (label, count, css class suffix) segments."""
    total = sum(n for _, n, _ in parts) or 1
    spans = "".join(
        f'<span class="rw-c-{cls}" style="width:{100 * n / total:.2f}%" '
        f'title="{esc(label)}: {n}"></span>'
        for label, n, cls in parts
        if n
    )
    out = f'<span class="rw-bar{" rw-bar-thin" if thin else ""}">{spans}</span>'
    if legend:
        out += (
            '<div class="rw-legend">'
            + "".join(
                f'<span><i class="rw-c-{cls}"></i>{esc(label)} <b>{n}</b></span>'
                for label, n, cls in parts
            )
            + "</div>"
        )
    return out


def kex_parts(rows: list[dict]) -> list[tuple[str, int, str]]:
    return [
        (KEX_LABEL[k][1], sum(r["kex"] == k for r in rows), k)
        for k in ("pq_hybrid", "legacy_draft_pq", "classical_only", "no_tls13")
    ]


def rw_dashboard(rows: list[dict], measured: list[dict]) -> str:
    """Summary cards and bars at the top of the real-world page."""
    pq = sum(r["kex"] == "pq_hybrid" for r in measured)
    share = pct(pq, len(measured))
    agree = sum(r["result"] == "agree" for r in measured)
    disagree = len(measured) - agree
    at_risk = sum(r["grade"] in ("D", "F") for r in measured)
    not_measured = len(rows) - len(measured)
    gauge = (
        f'<div class="rw-gauge" style="--p:{share};--c:{share_color(share)}" '
        f'role="img" aria-label="{share}% post-quantum"><span>{share}%</span></div>'
    )
    cards = [
        (
            "Post-quantum key exchange",
            f"{pq}<small> / {len(measured)}</small>",
            "measured endpoints negotiating ML-KEM",
            gauge,
        ),
        ("Targets", str(len(rows)), f"{len(measured)} measured, {not_measured} not", ""),
        (
            "Oracle agreement",
            f"{pct(agree, len(measured))}%",
            f"{agree} agree, {disagree} disagree",
            "",
        ),
        ("Grade D or F", str(at_risk), "high or critical finding open", ""),
    ]
    html_cards = "".join(
        f'<div class="rw-card{" rw-card-hero" if extra else ""}">{extra}<div>'
        f'<div class="rw-k">{k}</div><div class="rw-v">{v}</div>'
        f'<div class="rw-sub">{sub}</div></div></div>'
        for k, v, sub, extra in cards
    )
    grades = [(g, sum(r["grade"] == g for r in measured), f"grade-{g}") for g in GRADES]
    bars = (
        f'<div class="rw-card"><div><div class="rw-k">Key exchange ({len(measured)} measured)'
        f"</div>{rw_bar(kex_parts(measured))}</div></div>"
        f'<div class="rw-card"><div><div class="rw-k">Grades</div>{rw_bar(grades)}</div></div>'
    )
    return f'<div class="rw-cards">{html_cards}</div><div class="rw-cards rw-cards-2">{bars}</div>'


BADGE_FILE = HUGO_DIR / "static" / "badges" / "realworld.json"

# Categories of deliberately broken test hosts, kept out of the headline numbers.
FIXTURE_CATEGORIES = frozenset({"badssl"})


def write_realworld_badge(pq: int, measured: int) -> None:
    """shields.io endpoint JSON for the README's Real-world badge."""
    pct = round(100 * pq / measured) if measured else 0
    color = share_color(pct)
    badge = {
        "schemaVersion": 1,
        "label": "Real World PQ",
        "message": f"{pq}/{measured} ({pct}%)",
        "color": color,
        "labelColor": "#1b1640",
        "logoSvg": BADGE_LOGO,
    }
    BADGE_FILE.parent.mkdir(parents=True, exist_ok=True)
    BADGE_FILE.write_text(json.dumps(badge) + "\n", encoding="utf-8")


def oracle_name(version: str) -> str:
    """'OpenSSH_10.0p2 Debian-7+deb13u4' -> 'OpenSSH 10.0'; 'OpenSSL 3.5.10' stays."""
    m = re.match(r"(OpenSSL|LibreSSL|OpenSSH)[ _]([\d.]+)", version)
    if not m:
        return version
    num = m.group(2).rstrip(".")
    return f"{m.group(1)} {num}"


def rw_updated(stamp: str) -> str:
    """'Last scanned' notice. realworld.js adds local time and how long ago."""
    when = datetime.datetime.fromisoformat(stamp).astimezone(datetime.UTC)
    label = f"{when.day} {when:%b %Y, %H:%M} UTC"
    return (
        f'<div class="rw-updated" role="status"><strong>Last scanned</strong> '
        f'<time datetime="{esc(when.isoformat())}">{label}</time>'
        '<span class="rw-ago"></span></div>\n'
    )


def gen_realworld() -> None:
    """Live results from the differential suite (docs/realworld.json).

    The JSON is written by `python -m tests.realworld --summary docs/realworld.json`
    (by hand, or the Real-world workflow, hourly); this page only renders it.
    """
    src = DOCS / "realworld.json"
    if not src.exists():
        log("skip real-world page (docs/realworld.json missing)")
        return
    data = json.loads(src.read_text(encoding="utf-8"))
    rows: list[dict] = data["targets"]
    # Counts only; int() keeps a hand-edited summary from injecting markup.
    t = {k: int(v) for k, v in data["totals"].items()}
    # Unreachable and intercepted rows say nothing about the real server.
    measured = [r for r in rows if r["result"] in ("agree", "disagree")]
    sites = [r for r in rows if r["category"] not in FIXTURE_CATEGORIES]
    sites_measured = [r for r in measured if r["category"] not in FIXTURE_CATEGORIES]
    fixtures = len(rows) - len(sites)
    pq = sum(r["kex"] == "pq_hybrid" for r in sites_measured)
    oracles = " and ".join(map(esc, map(oracle_name, data.get("oracles", {}).values())))
    write_realworld_badge(pq, len(sites_measured))

    by_cat: dict[str, list[dict]] = {}
    for r in rows:
        by_cat.setdefault(r["category"], []).append(r)

    lines = [
        front_matter("Real-world results", 35),
        f"Every target in [`tests/realworld/targets/`]({TARGETS_URL}) is scanned by "
        "ShorSighted and, on "
        "the same IP, by an independent implementation (OpenSSL 3.5+, LibreSSL, "
        "OpenSSH). **Agree** means both saw the same key exchange, protocol "
        "versions, certificate and trust result. A **disagree** is a bug in one "
        "of the two and fails the suite. The table records what each site did on "
        "the date below. It doesn't rate the sites, and it changes whenever they "
        "change their configuration.\n",
        f'<p class="rw-run">ShorSighted {esc(data["tool_version"])}, checked against '
        f"{oracles or 'no oracle'}, from {esc(data['probed_from'])}</p>\n",
        rw_updated(data["generated_at"]),
        rw_dashboard(sites, sites_measured) + "\n",
        *(
            [
                f"The cards and badge leave out the {fixtures} badssl.com test hosts, which "
                "are misconfigured on purpose. They are still in the tables below.\n"
            ]
            if fixtures
            else []
        ),
        f"**{t['targets']} targets**: "
        + ", ".join(f"{t.get(r, 0)} {chip_label(RESULT_LABEL[r], r)}" for r in RESULT_LABEL)
        + (f", {t['flaky']} flaky once and agreed on retry" if t.get("flaky") else "")
        + f". {pq} of {len(sites_measured)} measured endpoints negotiated post-quantum key exchange.\n",
        *(
            [
                f"**{t['intercepted']} targets were not measured**: a TLS-inspecting "
                "proxy on the scanning network answered for them, so both tools saw "
                "the proxy's certificate and key exchange instead of the site's. "
                "They are left out of the counts above and below.\n"
            ]
            if t.get("intercepted")
            else []
        ),
        "## Reading the tables\n",
        "**Key exchange** answers the post-quantum question on its own:\n",
        f"- {chip_label('pass', 'post-quantum')}: the server negotiated an ML-KEM hybrid "
        "(`X25519MLKEM768` and friends)",
        f"- {chip_label('high', 'classical')}: TLS 1.3, but no hybrid",
        f"- {chip_label('critical', 'no TLS 1.3')}: hybrids can't be negotiated at all\n",
        "**Grade** covers everything ShorSighted checks on the endpoint (key exchange, "
        "certificate chain and lifetimes, protocol versions and ciphers, SSH "
        "algorithms), and is set by the single worst finding after "
        "[deadline escalation](/deadlines/):\n",
        "| Grade | Worst finding | Typical cause |",
        "|---|---|---|",
        f"| {grade_chip('A')} | {chip_label('info', 'info')} or none | post-quantum, clean chain; "
        "informational notes only |",
        f"| {grade_chip('B')} | {chip_label('low', 'low')} | a distant deadline, e.g. a P-256 CA on a "
        "non-browser protocol |",
        f"| {grade_chip('C')} | {chip_label('medium', 'medium')} | TLS 1.0/1.1 still enabled, or a P-256 "
        "CA chain before the browser distrust |",
        f"| {grade_chip('D')} | {chip_label('high', 'high')} | no post-quantum key exchange, "
        "no TLS 1.3, RC4 or NULL ciphers, an untrusted chain |",
        f"| {grade_chip('F')} | {chip_label('critical', 'critical')} | an expired certificate, "
        "or a certificate browsers will reject before it expires: Chrome and Edge distrust "
        "P-256 CA chains on 2027-03-15, and the finding escalates to critical within 180 days "
        "of that date |",
        "",
        "So a post-quantum endpoint can still be a C: `smtp.gmail.com:587` negotiates "
        "`X25519MLKEM768` but still accepts TLS 1.0 and 1.1. **Grade driven by** "
        "lists the rule(s) at the worst severity, linked to their fix in the "
        "[rule catalog](/rules/).\n",
        "## Key-exchange groups\n",
        "What the **Group** column means. Each group cell links here. "
        f"TLS codepoints are from the [IANA registry]({IANA_GROUPS}).\n",
        kex_groups_table(),
        "",
        "## By category\n",
        rw_updated(data["generated_at"]),
        '<div class="nowrap-table">\n',
        " | ".join(
            (
                "| Category",
                "Targets",
                "Post-quantum",
                "Mix",
                "Classical",
                "No TLS 1.3",
                "Not measured",
                "Disagree |",
            )
        ),
        "|---|---|---|---|---|---|---|---|",
    ]

    for cat, items in sorted(by_cat.items(), key=lambda kv: cat_label(kv[0])):
        ok = [r for r in items if r["result"] in ("agree", "disagree")]

        def n(kex: str, ok: list[dict] = ok) -> int:
            return sum(r["kex"] == kex for r in ok)

        share = f"{pct(n('pq_hybrid'), len(ok))}%" if ok else "-"
        lines.append(
            f'| <a href="#all-targets" data-rw-cat="{esc(cat)}">{esc(cat_label(cat))}</a> '
            f"| {len(items)} | {n('pq_hybrid')} ({share}) "
            f"| {rw_bar(kex_parts(ok), legend=False, thin=True)} "
            f"| {n('classical_only')} | {n('no_tls13')} | {len(items) - len(ok)} "
            f"| {sum(r['result'] == 'disagree' for r in items)} |"
        )
    lines += ["", "</div>", ""]

    disagreements = [r for r in rows if r["result"] == "disagree"]
    if disagreements:
        lines += ["## Open disagreements", ""]
        for r in disagreements:
            lines.append(f"- {esc(r['target'])}: " + "; ".join(map(esc, r["notes"])))
        lines.append("")

    lines += [
        "## All targets",
        "",
        rw_updated(data["generated_at"]),
        "Click a column header to sort (again to reverse). Filter by text or category,",
        "or click a company to show only its targets.",
        "",
        rw_controls(sorted(by_cat, key=cat_label)),
        "",
        rw_table_slot(rw_table(rows)),
        "",
        f'<script src="{site_base()}js/realworld.js?v={asset_hash("js/realworld.js")}" defer>'
        "</script>",
    ]
    write_page("realworld.md", "\n".join(lines) + "\n")
    log(f"generated real-world page ({len(rows)} targets, {len(by_cat)} categories)")


# Sort keys: best first, so ascending reads "good to bad".
KEX_ORDER = ["pq_hybrid", "legacy_draft_pq", "classical_only", "no_tls13", "error"]
RESULT_ORDER = ["disagree", "intercepted", "unreachable", "agree"]


RFC10024 = "https://datatracker.ietf.org/doc/rfc10024/"
RFC8422 = "https://datatracker.ietf.org/doc/rfc8422/"
IANA_GROUPS = (
    "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8"
)
OPENSSH_PQ = "https://www.openssh.com/pq.html"
SSH_MLKEM_DRAFT = "https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/"

# Every group the probes can report. TLS codepoints mirror
# src/shorsighted/probe/groups.py (test_docs_realworld keeps them in sync); the
# build only has PyYAML, so it can't import the package.
# (name, protocol, codepoint, KEX_LABEL key, meaning, reference)
KEX_GROUPS = [
    (
        "X25519MLKEM768",
        "TLS",
        0x11EC,
        "pq_hybrid",
        "X25519 combined with ML-KEM-768 (FIPS 203). The default hybrid, and the "
        "only one IANA marks Recommended.",
        RFC10024,
    ),
    (
        "SecP256r1MLKEM768",
        "TLS",
        0x11EB,
        "pq_hybrid",
        "NIST P-256 combined with ML-KEM-768: the hybrid for deployments that need "
        "FIPS-approved classical curves.",
        RFC10024,
    ),
    (
        "SecP384r1MLKEM1024",
        "TLS",
        0x11ED,
        "pq_hybrid",
        "NIST P-384 combined with ML-KEM-1024, the higher security level.",
        RFC10024,
    ),
    (
        "X25519Kyber768Draft00",
        "TLS",
        0x6399,
        "legacy_draft_pq",
        "Pre-standard Kyber draft, obsoleted by RFC 10024. Clients are dropping it, so "
        "move to X25519MLKEM768.",
        RFC10024,
    ),
    (
        "x25519",
        "TLS",
        0x001D,
        "classical_only",
        "Classical elliptic-curve Diffie-Hellman. A quantum computer could recover "
        "recorded sessions (harvest now, decrypt later).",
        RFC8422,
    ),
    (
        "secp256r1",
        "TLS",
        0x0017,
        "classical_only",
        "Classical NIST P-256 ECDH; quantum-vulnerable like x25519.",
        RFC8422,
    ),
    (
        "secp384r1",
        "TLS",
        0x0018,
        "classical_only",
        "Classical NIST P-384 ECDH; quantum-vulnerable like x25519.",
        RFC8422,
    ),
    (
        "mlkem768x25519-sha256",
        "SSH",
        None,
        "pq_hybrid",
        "ML-KEM-768 combined with X25519 (OpenSSH 9.9+).",
        OPENSSH_PQ,
    ),
    (
        "mlkem768nistp256-sha256",
        "SSH",
        None,
        "pq_hybrid",
        "ML-KEM-768 combined with NIST P-256.",
        SSH_MLKEM_DRAFT,
    ),
    (
        "mlkem1024nistp384-sha384",
        "SSH",
        None,
        "pq_hybrid",
        "ML-KEM-1024 combined with NIST P-384.",
        SSH_MLKEM_DRAFT,
    ),
    (
        "sntrup761x25519-sha512",
        "SSH",
        None,
        "pq_hybrid",
        "Streamlined NTRU Prime combined with X25519 (OpenSSH 8.5+). Post-quantum, but "
        "not a NIST standard, so it doesn't meet FIPS or CNSA 2.0 requirements.",
        OPENSSH_PQ,
    ),
]


def group_anchor(name: str) -> str:
    return "group-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def kex_groups_table() -> str:
    rows = []
    for name, proto, code, kex, meaning, ref in KEX_GROUPS:
        kind, label = KEX_LABEL[kex]
        cp = f"<code>0x{code:04X}</code>" if code is not None else ""
        rows.append(
            f'<tr id="{group_anchor(name)}"><td><code>{name}</code></td><td>{proto}</td>'
            f"<td>{cp}</td><td>{chip_label(kind, label)}</td>"
            f'<td class="rw-wrap">{meaning}</td><td><a href="{ref}">spec</a></td></tr>'
        )
    return (
        '<div class="nowrap-table"><table><thead><tr><th>Group</th><th>Protocol</th>'
        "<th>Codepoint</th><th>Type</th><th>Meaning</th><th>Reference</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def asset_hash(rel: str) -> str:
    """Short content hash for a static asset URL, so deploys bust browser caches."""
    return hashlib.sha256((HUGO_DIR / "static" / rel).read_bytes()).hexdigest()[:10]


def site_base() -> str:
    """Site root including the Pages subpath; raw HTML links don't get relURL."""
    path = urllib.parse.urlsplit(os.environ.get("HUGO_BASEURL", "/")).path.strip("/")
    return f"/{path}/" if path else "/"


# Display names where capitalizing the key gets it wrong.
CATEGORY_LABELS = {
    "ai": "AI",
    "apis": "APIs",
    "badssl": "BadSSL",
    "dns": "DNS",
    "iot": "IoT",
    "openapis": "OpenAPI",
    "osint": "OSINT",
    "pki": "PKI",
    "saas": "SaaS",
    "ssh": "SSH",
    "vpn": "VPN",
}


def cat_label(key: str) -> str:
    """Category (targets/ file name) as shown on the page: grocery -> Grocery."""
    return CATEGORY_LABELS.get(key, key.capitalize())


COMPANIES_FILE = REPO / "tests" / "realworld" / "companies.yaml"
COMPANY_DOMAINS: dict[str, list[str]] = yaml.safe_load(COMPANIES_FILE.read_text(encoding="utf-8"))
COMPANY_OF = {d: name for name, ds in COMPANY_DOMAINS.items() for d in ds}
# Second-level labels under a country code: example.co.uk is one site, not co.uk.
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "ne", "or", "go", "edu", "gob"}
ICON_DIR = HUGO_DIR / "static" / "icons"
# Magic bytes of the image types fetch_icons.py accepts.
ICON_MAGIC = (b"\x89PNG", b"\x00\x00\x01\x00", b"GIF8", b"\xff\xd8\xff", b"RIFF", b"BM")


def target_host(target: str) -> str:
    """smtps://smtp.yandex.com:465 -> smtp.yandex.com, pop3://pop.example:110 -> pop.example"""
    return re.sub(r"^[a-z][a-z0-9]*://", "", target).split("/")[0].rsplit(":", 1)[0].lower()


def base_domain(host: str) -> str:
    """api16.tiktokv.com -> tiktokv.com, www.sainsburys.co.uk -> sainsburys.co.uk"""
    if host in COMPANY_OF:
        return host
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def company(target: str) -> tuple[str, str]:
    """(company name, icon domain). Unlisted domains show as-is."""
    base = base_domain(target_host(target))
    return COMPANY_OF.get(base, base), base


def icon_index() -> dict[str, str]:
    """Icon domain -> file name, for icons fetch_icons.py saved."""
    if not ICON_DIR.is_dir():
        return {}
    return {p.stem: p.name for p in ICON_DIR.glob("*.png")}


def company_cell(target: str, icons: dict[str, str]) -> str:
    name, base = company(target)
    # Fall back to another domain of the same company.
    icon = next((d for d in (base, *COMPANY_DOMAINS.get(name, ())) if d in icons), "")
    img = ""
    if icon:
        img = (
            f'<img src="{site_base()}icons/{esc(icons[icon])}" alt="" width="16" height="16" '
            'loading="lazy" decoding="async">'
        )
    return (
        f'<td class="rw-co-cell" data-sort="{esc(name.lower())}"><button type="button" class="rw-co" '
        f'data-rw-co="{esc(name)}" title="Show only {esc(name)}">{img}{esc(name)}</button></td>'
    )


def rw_controls(categories: list[str]) -> str:
    options = "".join(f'<option value="{esc(c)}">{esc(cat_label(c))}</option>' for c in categories)
    return (
        '<div class="rw-controls">'
        '<span class="rw-search">'
        '<input id="rw-q" class="rw-filter" type="search" '
        'placeholder="Filter by target, rule, group..." aria-label="Filter targets">'
        '<button type="button" id="rw-q-clear" class="rw-clear" aria-label="Clear filter" '
        'title="Clear (Esc)" hidden>&times;</button></span>'
        '<select id="rw-cat" class="rw-filter rw-select" aria-label="Category">'
        f'<option value="">All categories</option>{options}</select>'
        '<button type="button" id="rw-co-chip" class="rw-co-chip" title="Show all companies" '
        "hidden></button>"
        '<span id="rw-count" class="rw-count" aria-live="polite"></span>'
        "</div>"
    )


TABLE_FILE = HUGO_DIR / "static" / "data" / "realworld-table.html"


RW_COLS = [
    ("Target", "text"),
    ("Company", "text"),
    ("Category", "text"),
    ("Grade", "text"),
    ("Grade driven by", "text"),
    ("Key exchange", "num"),
    ("Group", "text"),
    ("Oracle", "num"),
    ("Covers", "text"),
]
# Placeholder rows shown while the table file loads.
SKELETON_ROWS = 12


def rw_table_slot(table: str) -> str:
    """Write the table to its own file and return the placeholder that loads it.

    Relearn renders the sidebar after the content, so a large inline table
    delays the menu. The placeholder is a skeleton of the table so the page
    keeps its shape until realworld.js swaps the real rows in.
    """
    TABLE_FILE.parent.mkdir(parents=True, exist_ok=True)
    TABLE_FILE.write_text(table + "\n", encoding="utf-8")
    digest = hashlib.sha256(table.encode()).hexdigest()[:10]
    src = f"{site_base()}data/realworld-table.html?v={digest}"
    head = "".join(f"<th>{name}</th>" for name, _ in RW_COLS)
    row = "<tr>" + '<td><span class="rw-bone"></span></td>' * len(RW_COLS) + "</tr>"
    return (
        f'<div id="rw-table-slot" data-src="{src}" aria-busy="true">'
        '<div class="nowrap-table rw-skeleton" aria-hidden="true"><table class="rw-sortable">'
        f"<thead><tr>{head}</tr></thead><tbody>{row * SKELETON_ROWS}</tbody></table></div>"
        '<p class="rw-loading">Loading targets...</p>'
        f'<noscript><a href="{src}">Open the targets table</a></noscript></div>'
    )


def rw_table(rows: list[dict]) -> str:
    head = "".join(
        f'<th aria-sort="none"><button type="button" data-type="{t}">{name}</button></th>'
        for name, t in RW_COLS
    )
    rules_base = site_base() + "rules/#"
    known = {g[0] for g in KEX_GROUPS}
    icons = icon_index()
    body = []
    for r in rows:
        kind, label = KEX_LABEL.get(r["kex"], ("info", r["kex"]))
        if r["result"] == "unreachable" and r["kex"] == "error":
            label = "not measured"
        if r["result"] == "unreachable" and r["grade"] not in GRADES:
            reason = next((n for n in r.get("notes", []) if n), "no answer from the scan host")
            rules = f'<span class="rw-none" title="{esc(reason)}">{esc(unreachable_reason(reason))}</span>'
        elif r["grade"] == "A":
            # Older summaries still list info rules for an A; show a dash instead.
            rules = (
                '<span class="rw-none" title="No findings above info, so nothing '
                'lowers this grade">—</span>'
            )
        else:
            rules = "".join(
                f'<a class="rw-rule" href="{rules_base}{anchor(esc(rule))}">{esc(rule)}</a>'
                for rule in r.get("grade_rules", [])
            )
            if r.get("grade_deadline"):
                rules += f'<span class="rw-when">by {esc(r["grade_deadline"])}</span>'
        grade = r["grade"] if r["grade"] in GRADES else "Z"  # unmeasured last
        kex_rank = KEX_ORDER.index(r["kex"]) if r["kex"] in KEX_ORDER else len(KEX_ORDER)
        res = r["result"]
        res_rank = RESULT_ORDER.index(res) if res in RESULT_ORDER else len(RESULT_ORDER)
        group = f"<code>{esc(r['group'])}</code>" if r["group"] else ""
        if r["group"] in known:
            group = f'<a href="#{group_anchor(r["group"])}">{group}</a>'
        title = f' title="{esc("; ".join(r["notes"]))}"' if r.get("notes") else ""
        fixture = r["category"] in FIXTURE_CATEGORIES
        co = "" if fixture else company(r["target"])[0]
        co_cell = (
            '<td data-sort="~" class="rw-fixture">Test host</td>'
            if fixture
            else company_cell(r["target"], icons)
        )
        body.append(
            f'<tr data-cat="{esc(r["category"])}" data-co="{esc(co)}">'
            f'<td class="rw-target">{target_cell(r["target"])}</td>'
            f"{co_cell}"
            f"<td>{esc(cat_label(r['category']))}</td>"
            f'<td data-sort="{grade}">{grade_chip(r["grade"])}</td>'
            f"<td>{rules}</td>"
            f'<td data-sort="{kex_rank}">{chip_label(kind, esc(label))}</td>'
            f"<td>{group}</td>"
            f'<td data-sort="{res_rank}"{title}>'
            f"{chip_label(RESULT_LABEL.get(res, 'info'), esc(res))}</td>"
            f'<td class="rw-wrap">{esc(sentence_case(r["why"]))}</td>'
            "</tr>"
        )
    return (
        '<div class="nowrap-table"><table id="rw-table" class="rw-sortable">'
        f"<thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"
    )


def target_cell(target: str) -> str:
    """Target as a link to its site; ports other than 443 and non-HTTPS schemes stay text."""
    code = f"<code>{breakable(target)}</code>"
    host = target.removeprefix("https://").removesuffix(":443")
    if "://" in host or ":" in host:
        return code
    return f'<a href="https://{esc(host)}/" rel="noopener nofollow" target="_blank">{code}</a>'


def sentence_case(text: str) -> str:
    """Capitalize the first letter only: "one IP serves" -> "One IP serves"."""
    return text[:1].upper() + text[1:]


def breakable(host: str) -> str:
    """Escaped hostname with break opportunities after dots, for narrow columns."""
    return esc(host).replace(".", ".<wbr>")


def esc(value: object) -> str:
    """HTML-escape a value from the run summary for a Markdown table cell.

    Notes and errors carry text from remote servers, and the site renders raw
    HTML (unsafe = true), so nothing from the JSON goes in unescaped.
    """
    return html.escape(str(value)).replace("|", "&#124;")


def gen_schema() -> None:
    schema = DOCS / "report.schema.json"
    if not schema.exists():
        log("skip report schema (docs/report.schema.json missing)")
        return
    write_page(
        "report-schema.md",
        front_matter("Report schema", 55)
        + "JSON Schema for `--format json` (and each line of `--format jsonl`), "
        "generated from the `Report` model by `python scripts/gen_docs.py`. "
        f"[Raw file]({GH}/docs/report.schema.json).\n\n```json\n"
        + schema.read_text(encoding="utf-8").rstrip()
        + "\n```\n",
    )
    log("generated report schema page")


def copy_assets() -> None:
    src_dir = DOCS / "assets"
    dst = HUGO_DIR / "static" / "assets"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src_dir, dst)
    images = HUGO_DIR / "static" / "images"
    images.mkdir(parents=True, exist_ok=True)
    for name in ("favicon.svg", "logo.svg"):
        shutil.copy2(src_dir / "shorsighted-icon.svg", images / name)
    log(f"copied {len(list(dst.iterdir()))} asset(s) -> static/assets/")


LLMS_PAGES = [
    ("overview", "Overview", "what ShorSighted checks, how to install it, and how to scan."),
    ("cli", "CLI reference", "every command and flag."),
    ("checks", "Checks", "what each check id (SSD-KEX, SSD-CHAIN, ...) looks for."),
    (
        "rules",
        "Rule catalog",
        "every rule id with why it matters, fix steps, config snippets and references.",
    ),
    ("remediations", "Remediation catalog", "the catalog format and how to override it."),
    ("deadlines", "Deadlines", "the dated, sourced deadlines findings are tied to."),
    (
        "realworld",
        "Real-world results",
        "latest differential run: ShorSighted vs OpenSSL/OpenSSH on every curated public endpoint.",
    ),
    ("report-schema", "Report schema", "JSON Schema for the native report."),
    ("architecture", "Architecture", "how targets, probes, checks and reports fit together."),
]


def write_llms_txt() -> None:
    base = os.environ.get("HUGO_BASEURL", "/").rstrip("/") or SITE_URL.rstrip("/")
    lines = ["# ShorSighted", "", f"> {TAGLINE}", "", "## Guides", ""]
    lines += [f"- [{t}]({base}/{s}/): {d}" for s, t, d in LLMS_PAGES]

    # Every check, rule and deadline, so an assistant can cite the exact page
    # without crawling the site (llmstxt.org).
    lines += ["", "## Checks", ""]
    for src in sorted((DOCS / "checks").glob("SSD-*.md")):
        head = src.read_text(encoding="utf-8").splitlines()
        title = head[0].removeprefix("# ").strip()
        summary = next((ln.strip() for ln in head[1:] if ln.strip()), "")
        lines.append(f"- [{title}]({base}{check_slug(str(src))}): {summary}")

    catalog = load_catalog()
    lines += ["", "## Rules", ""]
    lines += [
        f"- [{rid}]({base}/rules/#{anchor(rid)}): {e.get('kind', 'fix')}, {e.get('title', '')}"
        for rid, e in catalog.items()
    ]

    entries = load_deadlines()
    lines += ["", "## Deadlines", ""]
    lines += [
        f"- [{e['title']}]({base}/deadlines/#{e['id']}): {e['date']}, {e['org']}"
        + ("" if e.get("verified") else " (unverified)")
        for e in entries
    ]
    (HUGO_DIR / "static" / "llms.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    log(f"wrote static/llms.txt ({len(catalog)} rules, {len(entries)} deadlines)")


def write_landing() -> None:
    write_page(
        "_index.md",
        front_matter(
            "ShorSighted",
            1,
            'description = "Post-quantum readiness for TLS and SSH endpoints, '
            'tied to dated, sourced deadlines."\nalwaysopen = true\n',
        )
        + "{{< brandhero >}}\n\n"
        + f"**{TAGLINE}**\n\n"
        "ShorSighted is a read-only CLI. For each endpoint it reports whether the "
        "key exchange is post-quantum (`X25519MLKEM768`, `mlkem768x25519-sha256`), "
        "whether the certificate chain stays trusted through the 2027 P-256 CA "
        "distrust and shrinking lifetimes, and how far authentication is from "
        "post-quantum. Every finding is tied to a dated, sourced deadline.\n\n"
        "Start with the [Overview](/overview/), see what each [check](/checks/) "
        "looks for, how to fix each finding in the [Rule catalog](/rules/), "
        "when it matters on the [Deadlines](/deadlines/) page, and how it "
        "compares with OpenSSL and OpenSSH on hundreds of public endpoints in "
        "[Real-world results](/realworld/).\n",
    )


def main() -> int:
    # Empty content/ in place rather than deleting it, so a running
    # `hugo server` keeps watching the same directory.
    CONTENT.mkdir(parents=True, exist_ok=True)
    for child in CONTENT.iterdir():
        shutil.rmtree(child) if child.is_dir() else child.unlink()
    copy_assets()
    write_landing()
    write_llms_txt()
    copy_prose()
    copy_checks()
    gen_rules()
    gen_deadlines()
    gen_schema()
    gen_realworld()
    log(f"content written to {CONTENT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
