"""Ad-hoc differential run: ``python -m tests.realworld [options] [host ...]``.

With no hosts it runs the curated targets/ directory. Disagreements are retried
once, after a short wait, before they count.

``--summary F`` writes the small per-target record the docs site publishes
(``docs/realworld.json``); ``--json F`` writes the full ShorSighted report.

``--fail-on`` sets when a disagreement fails the run (exit code 1):

* ``any`` (default): every disagreement fails.
* ``repeat``: only a target that also disagreed in ``--previous F`` (an earlier
  summary) fails. Others are printed as warnings.
* ``never``: disagreements are warnings only.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from tests.realworld import oracle as O
from tests.realworld.runner import Entry, Outcome, load_entries, run, summarize

FAIL_ON = ("any", "repeat", "never")


def _take(argv: list[str], flag: str) -> tuple[str | None, list[str]]:
    if flag not in argv:
        return None, argv
    i = argv.index(flag)
    if i + 1 == len(argv):
        print(f"{flag} needs a value\n\n{__doc__}", file=sys.stderr)
        raise SystemExit(2)
    return argv[i + 1], argv[:i] + argv[i + 2 :]


def previous_disagreements(path: Path | None) -> set[str]:
    """Targets the earlier summary recorded as disagreeing. Missing or unreadable is empty."""
    if path is None or not path.is_file():
        return set()
    try:
        rows = json.loads(path.read_text(encoding="utf-8")).get("targets", [])
    except (OSError, ValueError, AttributeError):
        return set()
    return {r["target"] for r in rows if isinstance(r, dict) and r.get("result") == "disagree"}


def failing(outcomes: list[Outcome], fail_on: str, before: set[str]) -> list[Outcome]:
    bad = [oc for oc in outcomes if oc.disagreements]
    if fail_on == "never":
        return []
    if fail_on == "repeat":
        return [oc for oc in bad if oc.entry.target in before]
    return bad


def _warn(oc: Outcome) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        detail = "; ".join(map(str, oc.disagreements))
        print(f"::warning title=Disagreement on {oc.display}::{detail}")


def main(argv: list[str]) -> int:
    out, argv = _take(argv, "--json")
    summary, argv = _take(argv, "--summary")
    prev, argv = _take(argv, "--previous")
    fail_on, argv = _take(argv, "--fail-on")
    fail_on = fail_on or "any"
    if fail_on not in FAIL_ON or any(a.startswith("-") for a in argv):
        print(__doc__, file=sys.stderr)
        return 2
    entries = [Entry(a, "cli") for a in argv] or load_entries()
    print(
        f"oracles: openssl={O.openssl_pq()} weak={O.openssl_weak()} ssh={O.openssh()}",
        file=sys.stderr,
    )
    if O.openssl_pq() is None:
        print("need OpenSSL 3.5+ (set SHORSIGHTED_OPENSSL)", file=sys.stderr)
        return 2
    before = previous_disagreements(Path(prev) if prev else None)
    outcomes, report = run(entries)
    summaries = {s.target: s for s in report.targets}
    findings: dict[str, list[str]] = {}
    for f in report.findings:
        if not f.passed:
            findings.setdefault(f.target, []).append(f"{f.severity.value}:{f.id}: {f.title}")

    for oc in outcomes:
        s = summaries.get(oc.display)
        k = oc.probe.kex[0] if oc.probe and oc.probe.kex else None
        verdict = k.status.value if k else ("ssh" if oc.probe and oc.probe.ssh else "-")
        mark = "!!" if oc.disagreements else ("--" if oc.unreachable else "ok")
        print(
            f"{mark} {oc.display[:40]:40} {s.grade if s else '-'} {verdict:15} {(k.group_name if k else '') or ''}"
        )
        for d in oc.disagreements:
            print(f"     -> {d}")
        for d in oc.flaky:
            print(f"     ~~ flaky (gone on retry): {d}")
        for lim in oc.limits:
            print(f"     .. oracle limit: {lim}")
        if oc.unreachable and oc.probe:
            print(f"     .. unreachable: {oc.probe.error}")
        for line in findings.get(oc.display, []):
            print(f"        {line[:110]}")

    bad = failing(outcomes, fail_on, before)
    for oc in outcomes:
        if oc.disagreements and oc not in bad:
            _warn(oc)
    reached = sum(not oc.unreachable for oc in outcomes)
    disagreeing = sum(bool(oc.disagreements) for oc in outcomes)
    print(f"\n{len(outcomes)} targets, {reached} reachable, {disagreeing} disagreeing")
    if disagreeing > len(bad):
        why = "first time in a row" if fail_on == "repeat" else "--fail-on never"
        print(f"{disagreeing - len(bad)} reported as warnings ({why})")
    if out:
        Path(out).write_text(json.dumps(report.model_dump(mode="json")))
    if summary:
        Path(summary).write_text(json.dumps(summarize(outcomes, report), indent=1) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
