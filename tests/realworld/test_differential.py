"""Differential tests: ShorSighted vs. OpenSSL/OpenSSH on live public targets.

Opt-in: ``pytest -m realworld`` (needs network and OpenSSL 3.5+). Add targets
with ``SHORSIGHTED_REALWORLD_TARGETS=path`` (a YAML file mapping
categories to target lists, a directory like targets/, or one target per line).
"""

from __future__ import annotations

import pytest

from tests.realworld import oracle as O
from tests.realworld.runner import Entry, Outcome, load_entries, run

pytestmark = pytest.mark.realworld

ENTRIES = load_entries()


@pytest.fixture(scope="session")
def outcomes() -> dict[str, Outcome]:
    if O.openssl_pq() is None:
        pytest.skip("needs OpenSSL 3.5+ (set SHORSIGHTED_OPENSSL)")
    results, _ = run(ENTRIES)
    return {oc.entry.target: oc for oc in results}


@pytest.mark.parametrize("entry", ENTRIES, ids=[f"{e.group}:{e.target}" for e in ENTRIES])
def test_agrees_with_independent_implementation(entry: Entry, outcomes: dict[str, Outcome]) -> None:
    oc = outcomes[entry.target]
    if oc.unreachable:
        pytest.skip(f"unreachable from this network: {oc.probe.error if oc.probe else 'no probe'}")
    for limit in oc.limits:
        print(f"oracle limit: {limit}")
    assert not oc.disagreements, f"{oc.display} ({entry.why})\n  " + "\n  ".join(
        map(str, oc.disagreements)
    )
