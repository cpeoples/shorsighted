# Governance

ShorSighted is maintained by one person. This file lists who has access to
what, what each role may do, and how someone gets more access.

## Members

| Member | Role | Access to sensitive resources |
| --- | --- | --- |
| [@cpeoples](https://github.com/cpeoples) | Maintainer | GitHub repository admin (settings, branch protection, environments, security advisories), PyPI and TestPyPI project owner, GitHub Pages |

Nobody else has write access to the repository, the PyPI project or the
release environments.

## Roles

- **Contributor**: anyone who opens an issue or pull request. No repository
  access; pull requests from forks run CI with a read-only token and no
  secrets.
- **Collaborator**: write access to the repository. May review and approve
  pull requests and triage issues. Cannot change settings, bypass branch
  protection or publish releases.
- **Maintainer**: everything a collaborator can do, plus repository settings,
  releases (approving the `pypi` environment), PyPI ownership and handling
  vulnerability reports (see [SECURITY.md](SECURITY.md)).

The maintainer is responsible for keeping CI, branch protection and the
security policy in force, triaging issues and reports, and cutting releases
as described in [RELEASING.md](RELEASING.md).

## Granting access

Before anyone gets collaborator or maintainer access, or access to a secret,
environment or the PyPI project, the existing maintainer reviews them:

1. A record of merged, reviewed contributions to this project over at least
   three months.
2. A confirmed identity: a GitHub account with two-factor authentication and
   a verifiable link to a real person or a known organization.
3. Agreement to follow [SECURITY.md](SECURITY.md) and this file.

Access starts at the lowest role that covers the work (collaborator before
maintainer) and is added in this file in the same pull request. Access is
removed when someone steps down or has been inactive for twelve months.

## Decisions

The maintainer decides, in public issues or pull requests. Changes to this
file go through a pull request like any other change.

## Review

Branch protection on `main` requires an approving review from a code owner
other than the pull request's author. While the project has one maintainer,
the maintainer merges their own pull requests with an admin override, which
GitHub logs on the pull request. When a second maintainer joins, both are
listed in `.github/CODEOWNERS` and the override stops being used for normal
changes.
