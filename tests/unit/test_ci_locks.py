"""The hash-pinned CI installs in .github/*.txt match pyproject.toml.

Dependabot bumps the dev pins in pyproject.toml. CI installs from the locks, so
a lock left behind would test against the old version without saying so.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
LOCKS = ("dev", "runtime", "docs", "audit", "fuzz")


def pins(name: str) -> dict[str, str]:
    text = (ROOT / ".github" / f"{name}.txt").read_text(encoding="utf-8")
    return {
        canonicalize_name(n): v for n, v in re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)", text, re.M)
    }


def reqs(lines: list[str]) -> list[Requirement]:
    return [Requirement(line) for line in lines]


@pytest.mark.parametrize("lock", LOCKS)
def test_every_pin_has_a_hash(lock: str) -> None:
    text = (ROOT / ".github" / f"{lock}.txt").read_text(encoding="utf-8")
    blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text)
    unhashed = [b.split()[0] for b in blocks if "==" in b.split()[0] and "--hash=sha256:" not in b]
    assert not unhashed


def test_dev_lock_matches_the_dev_pins() -> None:
    lock = pins("dev")
    for r in reqs(PYPROJECT["project"]["optional-dependencies"]["dev"]):
        name = canonicalize_name(r.name)
        assert name in lock, f"{r.name} missing from .github/dev.txt"
        assert r.specifier.contains(lock[name]), (
            f"{r.name}: lock has {lock[name]}, pyproject wants {r.specifier}"
        )


@pytest.mark.parametrize("lock", ["dev", "runtime"])
def test_lock_satisfies_runtime_and_build_requirements(lock: str) -> None:
    got = pins(lock)
    for r in reqs(PYPROJECT["project"]["dependencies"] + PYPROJECT["build-system"]["requires"]):
        name = canonicalize_name(r.name)
        assert name in got, f"{r.name} missing from .github/{lock}.txt"
        assert r.specifier.contains(got[name]), (
            f"{r.name}: {lock}.txt has {got[name]}, need {r.specifier}"
        )


@pytest.mark.parametrize("lock", ["runtime", "audit", "fuzz"])
def test_lock_agrees_with_dev(lock: str) -> None:
    # They install into the same environments as dev.txt (realworld, release, fuzz).
    dev = pins("dev")
    clash = {n: (v, dev[n]) for n, v in pins(lock).items() if n in dev and dev[n] != v}
    assert not clash
