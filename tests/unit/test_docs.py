"""docs/ stays in sync with the code."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

from shorsighted.checks.base import all_checks
from shorsighted.models import Report

DOCS = Path(__file__).parents[2] / "docs"


def test_report_schema_is_current() -> None:
    on_disk = json.loads((DOCS / "report.schema.json").read_text(encoding="utf-8"))
    current = Report.model_json_schema()
    on_disk.pop("$schema", None)
    on_disk.pop("$id", None)
    assert on_disk == current, "regenerate with: python scripts/gen_docs.py"


def test_report_validates_against_schema() -> None:
    import datetime as dt

    schema = json.loads((DOCS / "report.schema.json").read_text(encoding="utf-8"))
    report = Report(tool_version="0", generated_at=dt.datetime(2026, 12, 5, tzinfo=dt.UTC))
    jsonschema.validate(json.loads(report.model_dump_json()), schema)


def test_every_check_documented() -> None:
    for cid in all_checks():
        assert (DOCS / "checks" / f"{cid}.md").exists(), cid


def test_check_pages_are_current() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "gen_docs", DOCS.parent / "scripts" / "gen_docs.py"
    )
    assert spec and spec.loader
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    for cid in all_checks():
        page = (DOCS / "checks" / f"{cid}.md").read_text(encoding="utf-8")
        assert page == gen.check_page(cid), f"{cid}: regenerate with python scripts/gen_docs.py"
        assert "```" not in page, f"{cid}: check pages render as Markdown, not a code block"


def test_cli_reference_is_current(tmp_path: Path) -> None:
    import subprocess
    import sys

    out = tmp_path / "cli.md"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "typer",
            "shorsighted.cli",
            "utils",
            "docs",
            "--name",
            "shorsighted",
            "--output",
            str(out),
        ],
        check=True,
        capture_output=True,
    )
    assert out.read_text(encoding="utf-8") == (DOCS / "cli.md").read_text(encoding="utf-8"), (
        "regenerate: python -m typer shorsighted.cli utils docs --name shorsighted --output docs/cli.md"
    )
