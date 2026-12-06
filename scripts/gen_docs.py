"""Regenerate docs that are derived from code: report schema and per-check pages.

python scripts/gen_docs.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from shorsighted.checks.base import all_checks
from shorsighted.checks.docs import CHECK_DOCS
from shorsighted.models import Report

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"

# Terminal text uses "  * item" / "  1. item" with hanging indents and nested
# "      - item". Markdown needs list markers at the start and no hanging indent.
_ITEM = re.compile(r"^( *)(\*|-|\d+\.) (.*)$")
# Identifiers that should render as code: snake_case values (pq_hybrid,
# ca_key_algo), CLI flags, check ids, TLS group code points and rule ids.
_CODE = re.compile(
    r"(?<![`\w/.-])("
    r"<[a-z]+/>"
    r"|--[a-z][a-z0-9-]+"
    r"|SSD-[A-Z]+(?:-[A-Z]+)*"
    r"|0x[0-9A-Fa-f]{4}"
    r"|[a-z][a-z0-9]*(?:_[a-z0-9]+)+(?::\s?[a-z]+)?"
    r"|[A-Z][A-Z0-9]*_[A-Za-z0-9_]+"
    r"|[a-z]+\.[a-z0-9]+(?:-[a-z0-9]+)+"
    r")(?![`\w/-])"
)
_LABEL = re.compile(r"^(Fix|Verdicts|Note|Notes|Limits|Skipped|Scope|Grades?):\s")


def _inline(text: str) -> str:
    return _CODE.sub(r"`\1`", text.replace("->", "→"))


def to_markdown(text: str) -> str:
    """Turn `shorsighted explain` terminal text into Markdown."""
    paragraphs = re.split(r"\n\s*\n", text.strip())
    out: list[str] = []
    for i, para in enumerate(paragraphs):
        lines = para.splitlines()
        if not any(_ITEM.match(line) for line in lines):
            joined = " ".join(line.strip() for line in lines)
            if i == 0:
                out.append(f"**{_inline(joined)}**")
            else:
                out.append(_LABEL.sub(lambda m: f"**{m.group(1)}:** ", _inline(joined)))
            continue
        items: list[list] = []  # [depth, marker, text]
        intro: list[str] = []
        base: int | None = None
        for line in lines:
            m = _ITEM.match(line)
            if m:
                indent = len(m.group(1))
                base = indent if base is None else base
                depth = 0 if indent <= base else 1
                marker = m.group(2) if m.group(2)[0].isdigit() else "-"
                items.append([depth, marker, m.group(3).strip()])
            elif items:
                items[-1][2] += " " + line.strip()
            else:
                intro.append(line.strip())
        block = [_inline(" ".join(intro)), ""] if intro else []
        block += [f"{'   ' * depth}{marker} {_inline(t)}" for depth, marker, t in items]
        out.append("\n".join(block))
    return "\n\n".join(out) + "\n"


def check_page(cid: str) -> str:
    info = all_checks()[cid]
    body = to_markdown(CHECK_DOCS.get(cid, info.summary))
    return (
        f"# {cid}: {info.title}\n\n{info.summary}\n\n{body}\n"
        f"Run `shorsighted explain {cid}` for the same text in your terminal.\n"
    )


def main() -> None:
    schema = Report.model_json_schema()
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/cpeoples/shorsighted/blob/main/docs/report.schema.json",
        **schema,
    }
    (DOCS / "report.schema.json").write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
    (DOCS / "checks").mkdir(exist_ok=True)
    for cid in sorted(all_checks()):
        (DOCS / "checks" / f"{cid}.md").write_text(check_page(cid), encoding="utf-8")
    print(f"wrote docs/report.schema.json and {len(all_checks())} check pages")


if __name__ == "__main__":
    main()
