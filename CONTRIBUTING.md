# Contributing

## Setup

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff format --check . && ruff check . && mypy && pytest
```

CI runs the same four commands. `pytest` skips the opt-in suites by default:

```bash
docker compose -f docker/docker-compose.yml up -d --build --wait
pytest -m docker        # real OpenSSL 3.5, OpenSSH, Postfix and Dovecot servers
pytest -m network       # live public hosts (manual runs of CI)
pytest -m realworld     # differential tests against local OpenSSL/OpenSSH (manual)
```

The realworld suite needs OpenSSL 3.5+ on `PATH`, or its path in
`SHORSIGHTED_OPENSSL`. `SHORSIGHTED_OPENSSL_WEAK` points at a client that still
has RC4 and 3DES (usually LibreSSL). `SHORSIGHTED_REALWORLD_TARGETS` adds a
yaml or txt file of targets to the curated list, `SHORSIGHTED_REALWORLD_IPV6=1`
enables IPv6 and `SHORSIGHTED_REALWORLD_TIMEOUT` sets the per-connection
timeout. `python -m tests.realworld host ...` runs the same comparison ad hoc.

The curated targets live in `tests/realworld/targets/`, one file per category.
See the README there for the format.

## Building

ShorSighted is pure Python. Building needs Python 3.11 or newer and pip; the
build backend (`hatchling`, `hatch-vcs`) is fetched by pip from
`[build-system]` in `pyproject.toml`. Runtime libraries (typer, rich,
cryptography, boto3, pydantic, pyyaml, certifi, dnspython, idna) come from
`[project].dependencies`, and the dev tools from the `dev` extra. Nothing is
compiled and no SDK is needed beyond those packages.

```bash
pip install build
python -m build            # sdist and wheel in dist/
```

The version comes from the latest `vX.Y.Z` git tag, so a clone needs its tags
(`git fetch --tags`). Without one the version is `0.0.0`.

## Tests

`pytest` runs the unit suite (fake servers, no network) and fails below 88%
line coverage. In CI the unit suite runs on every pull request and push to
`main`, on Ubuntu and Windows with Python 3.11 to 3.14 and on macOS with
3.11 and 3.14 (pull requests). The Docker integration suite runs on pushes
to `main` and on pull requests labelled `integration`; the network suite
runs when CI is started by hand; the differential suite runs hourly in the
Real-world workflow. A pull request can
merge only when the `ci-ok` check is green. GitHub sometimes finds no macOS
runner and cancels the job before it starts; `ci-ok` allows that, with a
warning, but not a macOS test that runs and fails.

A failure prints the test and the assertion that broke. A snapshot failure
shows the diff between the stored output in `tests/unit/__snapshots__/` and
the new output: if the change is intended, run `pytest --snapshot-update` and
commit the diff. A coverage failure lists the files with uncovered lines.

### Test policy

Every major change adds or updates automated tests in the same pull request.
A major change is a new check, rule, collector, output format, CLI flag or
probe behavior, a change to a verdict, grade or exit code, or a bug fix.
Probe changes get a fake-server test in `tests/unit/` (and, when the bug came
from a real site, an entry in `tests/unit/test_live_regressions.py` naming the
site). Changes to report output update the snapshots. Pure refactors keep the
existing tests passing without changing them.

## Dependencies

Runtime dependencies are kept few and widely used: each one has to be
maintained, Apache-2.0-compatible and needed by a core feature. Add one in
`[project].dependencies` with a lower bound only; dev tools in the `dev` extra
are pinned exactly. pip installs everything from PyPI. Dependabot opens update
pull requests weekly (pip, GitHub Actions, the CI locks in `.github/`) and
monthly (Docker base images), and dependency review
blocks pull requests that add a vulnerable or disallowed-license package.
GitHub Actions are pinned to full commit SHAs and Docker base images to
digests. The release build installs its
frontend from hash-pinned requirements and records every runtime dependency
in the CycloneDX SBOM. See [SECURITY.md](SECURITY.md) for remediation times.

CI installs from hash-pinned locks in `.github/`, not straight from
`pyproject.toml`: `dev.txt` (lint and tests), `runtime.txt` (the real-world
scan), `docs.txt` (site build, link check) and `audit.txt` (release audit).
`tests/unit/test_ci_locks.py` fails if a lock falls behind `pyproject.toml`.
After changing a dependency, regenerate the locks with pip-tools on Python 3.12:

```sh
cd .github
pip-compile --allow-unsafe --generate-hashes --strip-extras --extra dev \
  --output-file=dev.txt ../pyproject.toml dev.in
pip-compile --allow-unsafe --generate-hashes --strip-extras -c dev.txt \
  --output-file=runtime.txt ../pyproject.toml runtime.in
pip-compile --allow-unsafe --generate-hashes --strip-extras -c dev.txt \
  --output-file=audit.txt audit.in
pip-compile --allow-unsafe --generate-hashes --strip-extras \
  --output-file=docs.txt docs.in
```

## Updating a deadline

Edit `src/shorsighted/data/deadlines.yaml`. Every entry needs `source_url`, and
`verified: true` only when that URL states the date itself (a vendor
announcement, ballot or policy text, not a news article).
`tests/unit/test_deadlines.py` validates the file. If report output changes,
run `pytest --snapshot-update` and review the diff under
`tests/unit/__snapshots__/`.

## Adding a check

A probe check is a pure function `(ProbeResult, CheckContext) -> list[Finding]`
decorated with `@register("SSD-XXX", title, summary)`. A config check takes
`(Inventory, CheckContext)` and uses `@register_config`. Neither may do I/O or
read the clock. Put it in `src/shorsighted/checks/<name>.py`, import it in
`checks/base.py::_load_builtin`, add its text to `checks/docs.py`, and run
`python scripts/gen_docs.py` to regenerate `docs/checks/` and
`docs/report.schema.json`. `tests/unit/test_docs.py` fails if they are stale.

## Changing CLI flags

Regenerate the CLI reference, which `tests/unit/test_docs.py` also checks:

```bash
python -m typer shorsighted.cli utils docs --name shorsighted --output docs/cli.md
```

## Adding an output format

Add `src/shorsighted/report/<format>.py` with a class decorated with
`@register("<format>")`, add it to `_BUILTIN` in `report/registry.py`, and add
a snapshot test.

## Cloud collectors

AWS collectors may only call `Describe*`, `List*` or `Get*` operations. The
client guard enforces this at runtime, and `tests/unit/test_aws.py` and
`tests/unit/test_iam_policy.py` check every call against moto and
`docs/iam-policy.json`. If you add a call, add its IAM action to the policy.
Azure and GCP collectors must go through `ReadOnlyClient.get` in
`sources/cloud/http.py`.

## Pull requests

Keep PRs focused, include tests, and describe any change to output or exit
codes. A pull request needs green required checks (`ci-ok`, CodeQL) and an
approving review from a code owner. See [GOVERNANCE.md](GOVERNANCE.md) for
roles.

Contributions are licensed under Apache-2.0, the project's license. Under
GitHub's Terms of Service (section D.6) opening a pull request asserts you
have the right to submit it under that license.
