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
pytest -m network       # live public hosts (nightly in CI)
pytest -m realworld     # differential tests against local OpenSSL/OpenSSH (manual)
```

The realworld suite needs OpenSSL 3.5+ on `PATH`, or its path in
`SHORSIGHTED_OPENSSL`. `SHORSIGHTED_OPENSSL_WEAK` points at a client that still
has RC4 and 3DES (usually LibreSSL). `SHORSIGHTED_REALWORLD_TARGETS` adds a
yaml or txt file of targets to the curated list, `SHORSIGHTED_REALWORLD_IPV6=1`
enables IPv6 and `SHORSIGHTED_REALWORLD_TIMEOUT` sets the per-connection
timeout. `python -m tests.realworld host ...` runs the same comparison ad hoc.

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
codes.
