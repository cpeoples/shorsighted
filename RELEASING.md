# Releasing

Releases are cut from a git tag. The version comes from the tag (hatch-vcs),
so there is nothing to bump in `pyproject.toml`; untagged builds get a
`0.x.y.devN` version.

## Cut a release

```bash
git switch main && git pull
git tag -a v0.1.0 -m "Release 0.1.0"
git push origin v0.1.0
```

Then on GitHub: **Releases → Draft a new release**, pick the tag, generate
notes, and edit them so they start with a `## Changelog` section listing the
functional changes and, separately, any security fixes (with advisory links)
and any version that stops receiving security updates (see
[SECURITY.md](SECURITY.md#supported-versions)). **Publish release**. Publishing triggers
[`.github/workflows/release.yml`](.github/workflows/release.yml):

| Job | What it does |
| --- | --- |
| `check` | ruff, mypy, unit tests, `pip-audit` of the runtime dependencies |
| `build` | sdist + wheel with a hash-pinned build frontend, `twine check --strict`, checks the built version equals the tag, CycloneDX SBOM |
| `publish-testpypi` | Trusted Publishing to TestPyPI |
| `smoke-test` | installs that exact version from TestPyPI on Python 3.11 and 3.14; checks entry points, bundled data, `explain`, and that every report format renders |
| `publish-pypi` | Trusted Publishing to PyPI, behind the `pypi` environment's required reviewer; PyPI also gets PEP 740 attestations |
| `provenance` | SLSA Build Level 3 provenance (`slsa-github-generator`), attached to the release |
| `sign-and-attest` | Sigstore signatures for the sdist, wheel and SBOM, attached to the release |

A failure at TestPyPI or in the smoke test stops before production.

## Dry run

**Actions → Release → Run workflow** with `publish_pypi` unchecked builds,
publishes a dev version to TestPyPI and smoke-tests it. Nothing is signed or
attached, and production PyPI is untouched.

## One-time setup

1. **PyPI and TestPyPI trusted publishers** (pypi.org → Your projects →
   Publishing; the same on test.pypi.org). Use a pending publisher before the
   first upload:
   - Project `shorsighted`, owner `cpeoples`, repository `shorsighted`
   - Workflow `release.yml`
   - Environment `pypi` (on TestPyPI: `testpypi`)
2. **GitHub environments** (Settings → Environments): create `testpypi` and
   `pypi`; give `pypi` a required reviewer and limit it to tags `v*`.
3. **Docs**: Settings → Pages → Source: GitHub Actions (for
   `.github/workflows/docs.yml`).
4. **Branch protection** (Settings → Branches, after the first push to `main`):
   - required checks `ci-ok` (lint, dependency review, the full test matrix
     and the action smoke test) and CodeQL's `analyze (python)` /
     `analyze (actions)`, with branches up to date before merging;
   - one approving review from a code owner (`.github/CODEOWNERS`), dismissed
     when new commits are pushed, and all review threads resolved;
   - linear history, no force pushes, no branch deletion;
   - leave "Do not allow bypassing" off, so a sole maintainer can merge their
     own PRs with `gh pr merge --admin`.

   Under Settings → Actions → General, require approval for fork PRs from
   first-time contributors.

## Verify a release

```bash
# SLSA L3 provenance
slsa-verifier verify-artifact shorsighted-0.1.0-py3-none-any.whl \
  --provenance-path shorsighted-0.1.0.intoto.jsonl \
  --source-uri github.com/cpeoples/shorsighted --source-tag v0.1.0

# Sigstore signature
python -m sigstore verify github shorsighted-0.1.0-py3-none-any.whl \
  --bundle shorsighted-0.1.0-py3-none-any.whl.sigstore.json \
  --repository cpeoples/shorsighted --ref refs/tags/v0.1.0
```

## Updating the build frontend lockfile

`.github/buildfrontend.txt` is hash-pinned and must be compiled on Linux
(it pulls Linux-only keyring dependencies):

```bash
docker run --rm -v "$PWD/.github:/w" -w /w python:3.12-slim sh -c \
  "pip install -q pip-tools && pip-compile --allow-unsafe --generate-hashes \
   --strip-extras --output-file=buildfrontend.txt buildfrontend.in"
```
