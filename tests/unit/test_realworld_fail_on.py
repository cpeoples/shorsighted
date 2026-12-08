"""When a real-world run fails: --fail-on and the previous summary."""

from __future__ import annotations

import json
from pathlib import Path

from tests.realworld.__main__ import failing, previous_disagreements
from tests.realworld.compare import Disagreement
from tests.realworld.runner import Entry, Outcome


def _oc(target: str, disagrees: bool) -> Outcome:
    d = [Disagreement("pq", "pq_hybrid", False)] if disagrees else []
    return Outcome(Entry(target, "web"), target, None, disagreements=d)


OUTCOMES = [_oc("new.example", True), _oc("again.example", True), _oc("ok.example", False)]


def test_any_fails_every_disagreement() -> None:
    assert [o.display for o in failing(OUTCOMES, "any", set())] == ["new.example", "again.example"]


def test_repeat_fails_only_what_disagreed_last_time() -> None:
    before = {"again.example", "ok.example"}
    assert [o.display for o in failing(OUTCOMES, "repeat", before)] == ["again.example"]


def test_never_fails_nothing() -> None:
    assert failing(OUTCOMES, "never", {"again.example"}) == []


def test_previous_disagreements(tmp_path: Path) -> None:
    p = tmp_path / "prev.json"
    rows = [
        {"target": "a.example", "result": "disagree"},
        {"target": "b.example", "result": "agree"},
    ]
    p.write_text(json.dumps({"targets": rows}))
    assert previous_disagreements(p) == {"a.example"}


def test_previous_missing_or_broken_is_empty(tmp_path: Path) -> None:
    assert previous_disagreements(None) == set()
    assert previous_disagreements(tmp_path / "nope.json") == set()
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert previous_disagreements(bad) == set()
    bad.write_text("[1, 2]")
    assert previous_disagreements(bad) == set()
