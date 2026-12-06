from __future__ import annotations

import datetime as dt

import pytest

from shorsighted.engine import clock
from shorsighted.engine.deadlines import (
    DeadlineError,
    DeadlineSet,
    issuance_cutoffs,
    load_bundled,
    load_file,
    merge,
    parse_deadlines,
)
from shorsighted.engine.scoring import escalate, score_finding, should_fail
from shorsighted.models import Deadline, DeadlineCategory, Finding, Severity


def _deadline(**kw: object) -> Deadline:
    base: dict[str, object] = {
        "id": "test",
        "org": "Test",
        "date": dt.date(2027, 3, 15),
        "applies_to": "ca_key_algo",
        "severity_before": "low",
        "severity_after": "critical",
        "source_url": "https://example.org",
        "verified": True,
    }
    base.update(kw)
    return Deadline.model_validate(base)


def test_bundled_deadlines_load_and_are_sourced() -> None:
    items = load_bundled()
    assert len(items) >= 15
    for d in items:
        assert d.source_url, f"{d.id} has no source_url"
        if d.verified:
            assert d.source_url.startswith("https://")


def test_bundled_has_unverified_marker() -> None:
    items = {d.id: d for d in load_bundled()}
    assert items["us-eo14412-contractors"].verified is False
    assert items["us-eo14412-contractors"].label.endswith("(unverified)")
    assert items["chrome-p256-ca-distrust"].label == "chrome-p256-ca-distrust"


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (181, Severity.LOW),
        (180, Severity.MEDIUM),
        (90, Severity.HIGH),
        (30, Severity.CRITICAL),
        (1, Severity.CRITICAL),
        (0, Severity.CRITICAL),
        (-1, Severity.CRITICAL),
    ],
)
def test_escalation_thresholds(days: int, expected: Severity) -> None:
    assert escalate(Severity.INFO, _deadline(), days) == expected


def test_escalation_cap_and_base_floor() -> None:
    d = _deadline(severity_before="info", severity_after="medium")
    assert escalate(Severity.INFO, d, 10) == Severity.MEDIUM
    # a base severity above severity_after is never lowered
    assert escalate(Severity.HIGH, d, 10) == Severity.HIGH
    assert escalate(Severity.HIGH, d, -5) == Severity.HIGH


@pytest.mark.parametrize(
    ("frozen", "expected"),
    [
        ("2026-09-15", Severity.HIGH),  # 181 days out -> severity_before
        ("2026-09-16", Severity.CRITICAL),  # 180 days -> bump, capped
        ("2027-03-16", Severity.CRITICAL),
    ],
)
def test_score_finding_with_freezegun(frozen: str, expected: Severity) -> None:
    from freezegun import freeze_time

    ds = DeadlineSet(load_bundled())
    f = Finding(
        id="SSD-CHAIN",
        severity=Severity.MEDIUM,
        target="x:443",
        title="t",
        deadline_id="chrome-p256-ca-distrust",
        remediation="r",
    )
    with freeze_time(frozen):
        scored = score_finding(f, ds)
        assert scored.severity == expected
        assert scored.days_until == (dt.date(2027, 3, 15) - clock.today()).days
        assert scored.deadline_source_url


def test_unverified_excluded_from_fail_on() -> None:
    ds = DeadlineSet([_deadline(id="u", verified=False, applies_to="policy")])
    f = Finding(
        id="SSD-X", severity=Severity.HIGH, target="t", title="t", deadline_id="u", remediation="r"
    )
    scored = score_finding(f, ds, today=dt.date(2026, 1, 1))
    assert not should_fail([scored], "medium")
    assert should_fail([scored], "medium", include_unverified=True)
    assert not should_fail([scored], "none", include_unverified=True)


def test_category_attachment_picks_nearest_upcoming() -> None:
    ds = DeadlineSet(load_bundled())
    f = Finding(
        id="SSD-KEX",
        severity=Severity.HIGH,
        target="t",
        title="t",
        applies_to=DeadlineCategory.KEX,
        evidence={"tls13": True},
        remediation="r",
    )
    scored = score_finding(f, ds, today=dt.date(2026, 12, 5))
    assert scored.deadline_id in {"us-eo14412-key-establishment", "eu-pqc-high-risk"}
    f2 = f.model_copy(update={"evidence": {"tls13": False}})
    assert score_finding(f2, ds, today=dt.date(2026, 12, 5)).deadline_id == "us-federal-tls13"


def test_after_all_deadlines_uses_most_recent() -> None:
    ds = DeadlineSet(
        [_deadline(id="a", date=dt.date(2020, 1, 1)), _deadline(id="b", date=dt.date(2021, 1, 1))]
    )
    assert ds.nearest(DeadlineCategory.CA_KEY_ALGO, dt.date(2030, 1, 1)).id == "b"  # type: ignore[union-attr]


def test_override_merges(tmp_path) -> None:  # type: ignore[no-untyped-def]
    p = tmp_path / "mine.yaml"
    p.write_bytes(
        b"\xef\xbb\xbf- id: chrome-p256-ca-distrust\r\n  org: Me\r\n  date: 2027-01-01\r\n"
        b"  applies_to: ca_key_algo\r\n  verified: false\r\n- id: extra\r\n  org: Me\r\n"
        b"  date: 2028-01-01\r\n  applies_to: policy\r\n"
    )
    merged = DeadlineSet.load(p)
    assert merged.get("chrome-p256-ca-distrust").date == dt.date(2027, 1, 1)  # type: ignore[union-attr]
    assert merged.get("extra") is not None
    assert merged.get("cabf-lifetime-100d") is not None
    replaced = DeadlineSet.load(p, replace=True)
    assert len(replaced) == 2
    assert merge([], load_file(p))[0].org == "Me"


@pytest.mark.parametrize(
    "text",
    [
        "- id: x\n  org: [unclosed\n",
        "{a: 1}",
        "- id: x\n  org: y\n  date: not-a-date\n  applies_to: kex\n",
        "- id: x\n  org: y\n  date: 2027-01-01\n  applies_to: bogus\n",
        "- {id: x, org: y, date: 2027-01-01, applies_to: kex}\n- {id: x, org: y, date: 2027-01-01, applies_to: kex}\n",
    ],
)
def test_invalid_deadlines_raise(text: str) -> None:
    with pytest.raises(DeadlineError):
        parse_deadlines(text)


def test_missing_file_raises(tmp_path) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(DeadlineError):
        load_file(tmp_path / "nope.yaml")


def test_empty_and_wrapped() -> None:
    assert parse_deadlines("") == []
    assert (
        len(parse_deadlines("deadlines:\n  - {id: x, org: y, date: 2027-01-01, applies_to: kex}\n"))
        == 1
    )


def test_computed_cutoffs_chrome_90d() -> None:
    d = DeadlineSet(load_bundled()).get("chrome-p256-ca-distrust")
    assert d is not None
    assert issuance_cutoffs(d)[90] == dt.date(2026, 12, 15)


def test_clock_injection() -> None:
    clock.set_clock(lambda: dt.datetime(2030, 1, 1))  # naive -> UTC
    try:
        assert clock.now().tzinfo is not None
        assert clock.today() == dt.date(2030, 1, 1)
    finally:
        clock.set_clock(None)


def _finding(**kw: object) -> Finding:
    base: dict[str, object] = {
        "id": "SSD-X",
        "severity": Severity.LOW,
        "target": "t",
        "title": "t",
        "remediation": "r",
    }
    base.update(kw)
    return Finding.model_validate(base)


def test_deadline_today_scores_as_passed_deadline() -> None:
    d = _deadline(date=dt.date(2027, 3, 15))
    scored = score_finding(_finding(deadline_id="test"), DeadlineSet([d]), dt.date(2027, 3, 15))
    assert scored.days_until == 0
    assert scored.severity == Severity.CRITICAL


def test_max_severity_caps_escalation_but_not_base() -> None:
    ds = DeadlineSet([_deadline()])
    today = dt.date(2027, 3, 1)
    capped = score_finding(_finding(deadline_id="test", max_severity="medium"), ds, today)
    assert capped.severity == Severity.MEDIUM
    above = _finding(deadline_id="test", severity="high", max_severity="low")
    assert score_finding(above, ds, today).severity == Severity.HIGH


def test_passed_finding_gets_deadline_but_keeps_severity() -> None:
    scored = score_finding(
        _finding(severity="info", passed=True, deadline_id="test"),
        DeadlineSet([_deadline()]),
        dt.date(2027, 3, 1),
    )
    assert scored.severity == Severity.INFO and scored.deadline_id == "test"


def test_unknown_deadline_id_falls_back_to_category() -> None:
    ds = DeadlineSet([_deadline(id="cat", applies_to="kex")])
    f = _finding(deadline_id="replaced-away", applies_to=DeadlineCategory.KEX)
    assert score_finding(f, ds, dt.date(2027, 1, 1)).deadline_id == "cat"
    unpinned = score_finding(_finding(deadline_id="gone"), ds, dt.date(2027, 1, 1))
    assert unpinned.deadline_id == "gone" and unpinned.deadline_date is None
    assert unpinned.severity == Severity.LOW


def test_milestones_never_attach() -> None:
    ds = DeadlineSet([_deadline(applies_to="kex", kind="milestone")])
    assert ds.nearest(DeadlineCategory.KEX, dt.date(2027, 1, 1)) is None


def test_verified_wins_tie_on_same_date() -> None:
    ds = DeadlineSet(
        [
            _deadline(id="a", applies_to="kex", verified=False),
            _deadline(id="b", applies_to="kex"),
        ]
    )
    assert ds.nearest(DeadlineCategory.KEX, dt.date(2027, 1, 1)).id == "b"  # type: ignore[union-attr]
    assert ds.nearest(DeadlineCategory.KEX, dt.date(2028, 1, 1)).id == "b"  # type: ignore[union-attr]


def test_merge_override_replaces_whole_entry() -> None:
    base = [_deadline(id="x", severity_after="critical", source_url="https://a")]
    merged = merge(base, [_deadline(id="x", severity_after="medium", source_url=None)])
    assert len(merged) == 1
    assert merged[0].severity_after == Severity.MEDIUM and merged[0].source_url is None
