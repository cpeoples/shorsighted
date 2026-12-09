# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's
[Report a vulnerability](https://github.com/cpeoples/shorsighted/security/advisories/new)
button on the Security tab, not in a public issue. The security contact is the
maintainer, [@cpeoples](https://github.com/cpeoples) (see
[GOVERNANCE.md](GOVERNANCE.md)).

In scope: anything that makes ShorSighted modify cloud resources (AWS, Azure or
GCP), leak credentials or MCP config secrets, execute input, let `serve-mcp`
reach hosts its policy should refuse, or report a wrong "pass" (for example,
post-quantum key exchange that isn't negotiated).

Out of scope: findings about the endpoints you scan. Those are ShorSighted's
output, not vulnerabilities in it.

## Coordinated disclosure

| Step | Target |
| --- | --- |
| Acknowledge the report | 3 business days |
| Confirm or reject, with a severity (CVSS) | 10 days |
| Fix released: critical / high | 14 days / 30 days |
| Fix released: medium / low | 60 days / 90 days |
| Public advisory | when the fix is released, or 90 days after the report, whichever is first |

Reporters get a reply at each step and credit in the advisory unless they
ask otherwise. Disclose after the fix ships or after 90 days.

Fixed vulnerabilities are published as
[GitHub security advisories](https://github.com/cpeoples/shorsighted/security/advisories)
(with a CVE where one is assigned) and listed in the release notes of the
release that fixes them.

## Supported versions

| Version | Security fixes |
| --- | --- |
| Latest minor release (`0.x` latest) | Yes |
| Anything older | No |

Fixes go into a new patch release of the latest minor version only. A minor
version stops receiving security updates the day the next minor version is
released; that release's notes say so. Before 1.0 there are no long-term
support branches. The same rule covers bug fixes.

## Verifying a release

Every release on [GitHub Releases](https://github.com/cpeoples/shorsighted/releases)
carries, for its sdist, wheel and CycloneDX SBOM, a Sigstore bundle
(`*.sigstore.json`) and a SLSA Build Level 3 provenance file
(`shorsighted-<version>.intoto.jsonl`). The packages on PyPI also carry
PEP 740 attestations. All of them name the same signer: the `release.yml`
workflow of this repository, run for the release tag.

Check that a file is intact and was built by that workflow:

```bash
VERSION=0.1.0
pip install sigstore
python -m sigstore verify identity \
  --cert-identity "https://github.com/cpeoples/shorsighted/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  "shorsighted-${VERSION}-py3-none-any.whl"
```

Check the SLSA provenance (source repository, tag and builder) with
[slsa-verifier](https://github.com/slsa-framework/slsa-verifier):

```bash
slsa-verifier verify-artifact "shorsighted-${VERSION}-py3-none-any.whl" \
  --provenance-path "shorsighted-${VERSION}.intoto.jsonl" \
  --source-uri github.com/cpeoples/shorsighted \
  --source-tag "v${VERSION}"
```

A file that fails either check was not built by this project's release
pipeline. The provenance also lists each file's SHA-256.

## Dependency findings (SCA)

Every pull request runs
[dependency review](.github/workflows/ci.yml), a required check. It blocks the
merge when a change adds a dependency with a known vulnerability of moderate
severity or higher, or one under a denied license (GPL-2.0-only,
GPL-3.0-only, AGPL-3.0). Dependabot alerts and security updates cover what is
already merged.

| Finding | Remediation |
| --- | --- |
| Critical or high vulnerability in a dependency | Upgrade, replace or remove within 14 days |
| Moderate | Within 30 days |
| Low | Next routine update |
| Denied or unknown license | Not merged; an existing one is removed before the next release |

A vulnerable dependency that ShorSighted can't reach (the vulnerable function
is never called) may be kept only with a `not_affected` statement in
[`vex/shorsighted.openvex.json`](vex/shorsighted.openvex.json) explaining why.

No release is cut while a dependency has an open critical, high or moderate
alert without a fix or a VEX statement, or while a denied license is present.
The release workflow's `check` job and the required checks on `main` enforce
the same rules.

## Code findings (SAST)

CodeQL (Python and GitHub Actions) runs on every pull request and push, and
weekly. Its results are a required check: a new error-level finding blocks the
merge. ruff and mypy (strict) are required checks too.

OpenSSF Scorecard runs weekly and on every push to `main`. It checks the
repository settings and workflows (branch protection, pinned actions, token
permissions) and publishes to code scanning and
[scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/cpeoples/shorsighted).
It is not a required check, so a lower score never blocks a merge.

| Finding | Remediation |
| --- | --- |
| Critical, high or error-level | Fixed before merge; on `main`, within 14 days |
| Medium / warning | Within 30 days |
| Low / note | Fixed or dismissed with a reason at the next release |

A false positive is dismissed in code scanning with a written reason ("false
positive" or "used in tests"), never silenced in bulk.

## VEX

[`vex/shorsighted.openvex.json`](vex/shorsighted.openvex.json) is an
[OpenVEX](https://openvex.dev) document listing vulnerabilities in
ShorSighted's dependencies that don't affect it, each with a justification. It
is updated in the same pull request that decides a finding is not
exploitable.

## Secrets and credentials

- The repository holds no secrets. Publishing to PyPI and TestPyPI uses
  Trusted Publishing (OIDC), so there is no API token to store or rotate.
- Workflows use the short-lived `GITHUB_TOKEN`, read-only by default, with
  write scopes granted per job only where needed. Pull requests from forks
  get no secrets.
- Production publishing runs in the `pypi` environment, which needs the
  maintainer's approval.
- Secret scanning with push protection is enabled. A leaked credential is
  revoked immediately, then rotated and removed from history, and the
  incident is noted in the next release notes.
- Personal credentials (GitHub, PyPI) use two-factor authentication. If a
  secret is ever added, it goes in a GitHub environment secret scoped to the
  job that needs it and is rotated at least yearly or when a person with
  access leaves.
- ShorSighted itself never stores the cloud credentials it reads: they stay
  in the provider SDKs' standard locations, and MCP config values are
  redacted before use.

## Threat model

See [docs/threat-model.md](docs/threat-model.md).
