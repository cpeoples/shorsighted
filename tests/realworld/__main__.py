"""Ad-hoc differential run: ``python -m tests.realworld [--json F] [--summary F] [host ...]``.

With no arguments it runs the curated targets/ directory. Exit code 1 if any target
disagrees with the independent implementation (after one retry).

``--summary F`` writes the small per-target record the docs site publishes
(``docs/realworld.json``); ``--json F`` writes the full ShorSighted report.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from tests.realworld import oracle as O
from tests.realworld.runner import Entry, load_entries, run, summarize


def _take(argv: list[str], flag: str) -> tuple[Path | None, list[str]]:
    if flag not in argv:
        return None, argv
    i = argv.index(flag)
    if i + 1 == len(argv):
        print(f"{flag} needs a file path\n\n{__doc__}", file=sys.stderr)
        raise SystemExit(2)
    return Path(argv[i + 1]), argv[:i] + argv[i + 2 :]


def main(argv: list[str]) -> int:
    out_path, argv = _take(argv, "--json")
    summary_path, argv = _take(argv, "--summary")
    if any(a.startswith("-") for a in argv):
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
    outcomes, report = run(entries)
    summaries = {s.target: s for s in report.targets}
    findings: dict[str, list[str]] = {}
    for f in report.findings:
        if not f.passed:
            findings.setdefault(f.target, []).append(f"{f.severity.value}:{f.id}: {f.title}")

    bad = 0
    for oc in outcomes:
        s = summaries.get(oc.display)
        k = oc.probe.kex[0] if oc.probe and oc.probe.kex else None
        verdict = k.status.value if k else ("ssh" if oc.probe and oc.probe.ssh else "-")
        mark = "!!" if oc.disagreements else ("--" if oc.unreachable else "ok")
        bad += bool(oc.disagreements)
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
    reached = sum(not oc.unreachable for oc in outcomes)
    print(f"\n{len(outcomes)} targets, {reached} reachable, {bad} disagreeing")
    if out_path:
        out_path.write_text(json.dumps(report.model_dump(mode="json")))
    if summary_path:
        summary_path.write_text(json.dumps(summarize(outcomes, report), indent=1) + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
