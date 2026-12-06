## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] Tests cover the change (new behaviour, or a regression test for the bug).
- [ ] `ruff format --check . && ruff check . && mypy && pytest` pass locally.
- [ ] Output changes are described below (report fields, finding text, severities, exit codes).
- [ ] New rule ids have an entry in `src/shorsighted/data/remediations.yaml`.
- [ ] New AWS calls are read-only and their IAM action is in `docs/iam-policy.json`.
- [ ] Deadline changes cite a primary source; unconfirmed dates stay `verified: false`.
- [ ] `python scripts/gen_docs.py` was run if checks, CLI flags or the report schema changed.

## Output changes

<!-- "None", or before/after for anything a user or CI pipeline would see. -->
