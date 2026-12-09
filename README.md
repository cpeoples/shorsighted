<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/cpeoples/shorsighted/main/docs/assets/brand-mark-light.svg">
    <img src="https://raw.githubusercontent.com/cpeoples/shorsighted/main/docs/assets/brand-mark.svg" alt="ShorSighted" width="480">
  </picture>
</p>

<!-- BADGES_START - stripped from the Hugo docs build; see .hugo/scripts/build_docs.py -->
<p align="center">
  <a href="https://github.com/cpeoples/shorsighted/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/cpeoples/shorsighted/ci.yml?branch=main&label=CI&style=flat-square&logo=github&logoColor=white" alt="CI" /></a>&nbsp;&nbsp;
  <a href="https://github.com/cpeoples/shorsighted/actions/workflows/codeql.yml"><img src="https://img.shields.io/github/actions/workflow/status/cpeoples/shorsighted/codeql.yml?branch=main&label=CodeQL&style=flat-square&logo=github&logoColor=white" alt="CodeQL" /></a>&nbsp;&nbsp;
  <a href="https://scorecard.dev/viewer/?uri=github.com/cpeoples/shorsighted"><img src="https://img.shields.io/ossf-scorecard/github.com/cpeoples/shorsighted?style=flat-square&label=OpenSSF%20Scorecard" alt="OpenSSF Scorecard" /></a>&nbsp;&nbsp;
  <a href="https://cpeoples.github.io/shorsighted/realworld/"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fcpeoples.github.io%2Fshorsighted%2Fbadges%2Frealworld.json&style=flat-square" alt="Real-world endpoints negotiating post-quantum key exchange" /></a>&nbsp;&nbsp;
  <a href="https://www.bestpractices.dev/en/projects/17555/baseline-3"><img src="https://img.shields.io/badge/OpenSSF%20Baseline-Level%203-blueviolet?style=flat-square" alt="OpenSSF Baseline Level 3" /></a>&nbsp;&nbsp;
  <a href="https://cpeoples.github.io/shorsighted/"><img src="https://img.shields.io/badge/docs-ShorSighted-blue?style=flat-square&logo=hugo&logoColor=white" alt="ShorSighted docs" /></a>&nbsp;&nbsp;
  <a href="https://github.com/cpeoples/shorsighted/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%20%C2%B7%203.12%20%C2%B7%203.13%20%C2%B7%203.14-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.11 to 3.14" /></a>&nbsp;&nbsp;
  <a href="https://github.com/cpeoples/shorsighted/blob/main/SECURITY.md#verifying-a-release"><img src="https://img.shields.io/badge/SLSA-Level%203-success?style=flat-square&logo=slsa&logoColor=white" alt="SLSA Build Level 3" /></a>&nbsp;&nbsp;
  <a href="https://github.com/cpeoples/shorsighted/releases/latest"><img src="https://img.shields.io/badge/SBOM-CycloneDX-success?style=flat-square&logo=cyclonedx&logoColor=white" alt="CycloneDX SBOM" /></a>&nbsp;&nbsp;
  <a href="https://github.com/cpeoples/shorsighted/blob/main/SECURITY.md#verifying-a-release"><img src="https://img.shields.io/badge/Sigstore-signed-success?style=flat-square&logo=sigstore&logoColor=white" alt="Sigstore signed" /></a>&nbsp;&nbsp;
  <a href="https://github.com/cpeoples/shorsighted/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square" alt="License Apache-2.0" /></a>
</p>
<!-- BADGES_END -->

ShorSighted is a read-only CLI that finds the TLS and SSH endpoints that will
break, or are already exposed, as the Web PKI and SSH move to post-quantum
cryptography. Give it hostnames, a file of targets, a cloud account or your AI
clients' MCP configs, and for each endpoint it reports:

- whether the key exchange is post-quantum (`X25519MLKEM768` for TLS,
  `mlkem768x25519-sha256` for SSH), which protects against "harvest now,
  decrypt later";
- whether the certificate chain will stay trusted (Chrome and Edge distrust
  ECDSA P-256 CA certificates on 2027-03-15, the same day CA/Browser Forum
  lifetimes drop to 100 days);
- how far authentication is from post-quantum (RSA/ECDSA vs ML-DSA, SHA-1,
  weak keys, legacy TLS).

Each finding is tied to a dated, sourced deadline, and its severity rises as
the deadline approaches.

```text
$ shorsighted scan url shop.example.com ssh://git.example.com
 Target                    Grade  Status  Crit  High  Med  Low  Nearest deadline
 shop.example.com:443      F      fail    2     1     0    1    chrome-p256-ca-distrust 2027-03-15 (100d)
 ssh://git.example.com:22  B      fail    0     0     0    1    eu-pqc-high-risk 2030-12-31 (1487d)
 ...
```

## Install

Requires Python 3.11+ on Linux, macOS or Windows.

```bash
pipx install shorsighted        # or: pip install shorsighted
shorsighted --version           # `shor` is a short alias
```

The TLS key-exchange probe builds its own ClientHello and the SSH probe parses
the server's KEXINIT itself, so results don't depend on the local OpenSSL and
are the same on every platform.

## Usage

```bash
# Hosts, URLs, host:port, [IPv6]:port, ssh:// and STARTTLS schemes
shorsighted scan url example.com https://api.example.com:8443/health ssh://bastion.example.com
shorsighted scan url smtp://mx.example.com imap://mail.example.com postgres://db.example.com

# A domain's mail servers: MX hosts plus RFC 6186 SRV records
shorsighted scan mail example.com

# A file (txt, csv, yaml or json), or stdin with "-"
shorsighted scan file targets.txt
subfinder -d example.com -silent | shorsighted scan file - -f jsonl

# Cloud inventories and MCP client configs
shorsighted scan aws --profile prod --regions us-east-1,eu-west-1
shorsighted scan azure
shorsighted scan gcp --projects shop-prod
shorsighted scan mcp

# Everything declared in a config file, including cloud and MCP sources
shorsighted scan --config shorsighted.yaml

# CI gate: exit 1 on high or worse, SARIF for GitHub code scanning
shorsighted scan file targets.txt --fail-on high -f sarif -o shorsighted.sarif
```

The same commands work in PowerShell, for example
`Get-Content .\targets.txt | shorsighted scan file -`, then check
`$LASTEXITCODE`.

[`docs/cli.md`](docs/cli.md) lists every command and flag. Run
`shorsighted explain SSD-KEX` (or any check ID) for a check's details.

## Checks

| Check | Looks at |
|---|---|
| [`SSD-KEX`](docs/checks/SSD-KEX.md) | TLS 1.3 key exchange on every resolved IP: ML-KEM hybrids, the legacy Kyber draft, or classical only |
| [`SSD-CHAIN`](docs/checks/SSD-CHAIN.md) | Key and signature algorithm of every certificate, P-256 CA distrust, chain verification |
| [`SSD-LIFE`](docs/checks/SSD-LIFE.md) | Expiry, SAN coverage, CA/B Forum SC-081 lifetime limits |
| [`SSD-TLS`](docs/checks/SSD-TLS.md) | TLS 1.3 support, TLS 1.0/1.1, SNI, and whether STARTTLS services offer TLS at all |
| [`SSD-SSH`](docs/checks/SSD-SSH.md) | SSH key exchange, host keys and ciphers from the server's KEXINIT (no login) |
| [`SSD-AWS-CONFIG`](docs/checks/SSD-AWS-CONFIG.md) | ELB, CloudFront and API Gateway TLS policies, ACM certificates, EC2 SSH exposure |
| [`SSD-CLOUD-CONFIG`](docs/checks/SSD-CLOUD-CONFIG.md) | Azure and GCP TLS minimums, self-managed certificates, SSH exposure |
| [`SSD-MCP`](docs/checks/SSD-MCP.md) | Remote MCP servers and the OAuth servers they advertise |

## STARTTLS and mail

ShorSighted runs the protocol's own plaintext upgrade, then sends the same raw
ClientHello it uses on port 443. It never logs in or sends mail.

| Protocol | Scheme | Default port |
|---|---|---|
| SMTP | `smtp://`, `submission://` | 25, 587 |
| IMAP | `imap://` | 143 |
| POP3 | `pop3://` | 110 |
| FTP | `ftp://` | 21 |
| LDAP | `ldap://` | 389 |
| PostgreSQL | `postgres://` | 5432 |
| XMPP | `xmpp://`, `xmpp-server://` | 5222, 5269 |

Well-known ports imply the protocol (`mx.example.com:25`), and `protocol:` in a
csv or yaml file overrides it. Implicit-TLS ports (465, 993, 995, 636, 990) are
probed like 443.

`scan mail DOMAIN` reads the domain's MX records (SMTP on port 25, null MX
honoured) and, unless `--mx-only` is given, the RFC 6186 SRV records for
submission, IMAP and POP3. `scan aws` turns Route53 MX records into SMTP
targets.

Most home networks and cloud providers block outbound port 25, so MX probes
from a laptop or a default VPC usually time out. The timeout is reported with
a hint, not as a verdict.

Tested against real daemons (Alpine 3.24, OpenSSL 3.5):

| Server | Default | Fix |
|---|---|---|
| Postfix 3.11 | `X25519MLKEM768` (`tls_eecdh_auto_curves = ?X25519MLKEM768:DEFAULT`) | leave `tls_eecdh_auto_curves` at its default, or include `X25519MLKEM768` |
| Postfix 3.10 and older | classical: `tls_eecdh_auto_curves` has no ML-KEM group | `postconf -e 'tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1'` |
| Dovecot 2.4 | `X25519MLKEM768` on IMAP, POP3 and IMAPS | leave `ssl_curve_list` empty, or include `X25519MLKEM768` |

## Deadlines

Every date is in [`deadlines.yaml`](src/shorsighted/data/deadlines.yaml) with
its source URL and a `verified` flag.

```bash
shorsighted deadlines list
shorsighted deadlines show chrome-p256-ca-distrust      # includes computed issuance cutoffs
shorsighted scan url example.com --deadlines ours.yaml  # merge your own dates
```

Severity rises one level at 180, 90 and 30 days before a deadline and reaches
its final level on the date. Unverified deadlines are labelled and don't count
toward `--fail-on` unless you pass `--include-unverified`.

## Target files and config

| Format | Content |
|---|---|
| txt | one target per line, `#` comments |
| csv | a `host` column, optionally `port`, `sni`, `tags`, `owner`, `protocol` |
| yaml / json | a list, or `{targets: [...], groups: {name: {owner, tags, file, targets}}}` |

Targets are lowercased, IDNA-encoded and de-duplicated on protocol, host, port
and SNI. Invalid lines are reported with `file:line` and skipped (`--strict`
makes them fail the run). Runs over 5,000 targets print a warning, and runs
over 50,000 need `--yes` or `--max-targets`.

A config file (`--config` on `scan`) has four top-level keys:

- `defaults`: `ports`, `timeout`, `concurrency`, `per_host`, `rate`, `format`,
  `fail_on`, `trust_store`, `ca_bundle`, `resolver`, `expiry_warn_days`,
  `deadlines`, `remediations`. Flags override them; file paths are relative to
  the config file.
- `targets` and `groups`: same as a yaml target file. Group `file:` paths are
  relative to the config file.
- `sources`: inventories to collect.
  - `aws`: `profiles`, `regions`, `services` (`route53`, `elb`, `cloudfront`,
    `apigw`, `acm`, `ec2`), `assume_role`, `accounts_file`, `include_private`,
    `no_probe`
  - `azure`: `subscriptions`, `services` (`dns`, `frontdoor`, `appgw`,
    `appservice`, `nsg`), `include_private`, `no_probe`
  - `gcp`: `projects`, `services` (`dns`, `lb`, `certs`, `firewall`),
    `include_private`, `no_probe`
  - `mcp`: `files`, `project`, `use_defaults`, `follow_oauth`, `no_probe`

Unknown keys and service names are errors. `sources` is only read by
`shorsighted scan --config FILE` with no subcommand; `scan --config FILE url
...` uses the file's defaults and targets but not its sources. See
[`examples/shorsighted.yaml`](examples/shorsighted.yaml).

## Output

`-f` selects `table` (the default; plain text when piped), `json` (schema:
[`docs/report.schema.json`](docs/report.schema.json)), `jsonl` (one line per
target as it finishes), `sarif`, `csv`, `markdown` or `html`. Without `-f`, the
`--output` extension picks the format (`.json`, `.jsonl`, `.sarif`, `.csv`,
`.md`, `.html`); anything else is a table. `--sarif-output FILE` also writes
SARIF from the same scan.

The HTML report is one self-contained file with no scripts or external
requests. It color-codes each target's A-F grade and each finding's severity,
lists fixes ranked by severity and by how many targets each would raise a
grade, and has Auto / Light / Dark themes:

```sh
shorsighted scan file -o report.html targets.txt
```

### Remediations

Every finding has a stable rule id (`kex.classical-only`, `life.expired`, ...).
The bundled remediation catalog adds how-to steps, config snippets (nginx,
Apache, HAProxy, sshd, AWS, ...) and references for each one, shown in the
HTML report's "How to fix" dropdowns and by `shorsighted explain <rule>`
(`explain --rules` lists them). It also splits the report into fixes, planning
items, and scan notes (such as TLS interception on the scanning network).

`--remediations FILE` overrides or extends entries, for example to replace the
fix text with your runbook link. The override reaches every output format. See
[`docs/remediations.md`](docs/remediations.md) and
[`examples/remediations.yaml`](examples/remediations.yaml).

Exit codes: 0 no findings at or above `--fail-on`, 1 findings at or above it,
2 usage, config, input or credential error, 3 internal error (a bug; please
report it). Unreachable hosts are reported, not
fatal. Color follows `--no-color` and the `NO_COLOR` environment variable.

## Cloud inventories

Discovery is read-only, then ShorSighted probes the public endpoints it found.
Internal load balancers and private DNS zones are skipped unless
`--include-private` is given (they are then reported config-only), and
`--no-probe` reports configuration without connecting to anything. A service
the credential can't read becomes a warning and the scan continues.

### AWS

Every boto3 client refuses operations that aren't `Describe*`, `List*` or
`Get*` (plus `sts:AssumeRole` and `sts:GetCallerIdentity`). The scanned
identity needs only [`docs/iam-policy.json`](docs/iam-policy.json).

```bash
shorsighted scan aws --profile prod --profile staging --regions us-east-1,us-west-2
shorsighted scan aws --assume-role arn:aws:iam::123456789012:role/ShorSightedReadOnly
shorsighted scan aws --accounts-file accounts.yaml --elb --acm --no-probe
```

Credentials come from the standard boto3 chain (`AWS_PROFILE`,
`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`, SSO, instance
or container roles) or `--profile` (repeatable). `--assume-role` assumes a role
from each profile; the calling identity needs `sts:AssumeRole` on it. An
accounts file lists `name`, `role_arn` or `profile`, and optional
`external_id` and `regions` per account (see
[`examples/accounts.yaml`](examples/accounts.yaml)). An account whose role
or profile can't be used is skipped with a warning; the others are still
scanned.

Without `--regions`, every region enabled for the account is scanned
(`ec2:DescribeRegions`). CloudFront's ACM certificates are always read from
us-east-1. GovCloud and China partitions get correct ARNs.

### Azure

The Azure collector calls the ARM REST API directly through an HTTPS client
that only sends `GET` and doesn't follow redirects. Grant the built-in
**Reader** role on the subscriptions to scan. Credentials, first match wins:

| Source | Variables |
|---|---|
| Access token | `AZURE_ACCESS_TOKEN` |
| Service principal | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, optional `AZURE_AUTHORITY_HOST` for sovereign clouds |
| Azure CLI | `az login` |
| Managed identity | `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` (App Service, Functions); on a VM, `AZURE_USE_MANAGED_IDENTITY` or `MSI_ENDPOINT` selects the instance metadata service at 169.254.169.254 |

The CLI is used whenever `az` is on `PATH`, even if it isn't logged in, so on a
VM with managed identity either remove `az` from `PATH` or set
`AZURE_ACCESS_TOKEN`.

```bash
shorsighted scan azure                                   # every enabled subscription
shorsighted scan azure --subscriptions <id>,<id> --services frontdoor,appgw,appservice
```

### GCP

The same GET-only client calls the Cloud Resource Manager, Compute, Cloud DNS
and Certificate Manager APIs. `roles/viewer` is enough. Narrower:
`roles/browser` (to list projects; not needed with `--projects`),
`roles/compute.viewer`, `roles/dns.reader` and
`roles/certificatemanager.viewer`. Credentials, first match wins:

| Source | Variables |
|---|---|
| Access token | `GOOGLE_OAUTH_ACCESS_TOKEN` |
| Credentials file | `GOOGLE_APPLICATION_CREDENTIALS` (service-account key or authorized-user file) |
| Application default credentials | `gcloud auth application-default login`, read from `$CLOUDSDK_CONFIG` (default `~/.config/gcloud`) |
| gcloud CLI | `gcloud auth login` |

Service-account keys request the `cloud-platform.read-only` scope. User
credentials and the gcloud CLI carry whatever scopes they were granted, so
rely on the IAM role to limit access.

```bash
shorsighted scan gcp                                     # every active project
shorsighted scan gcp --projects shop-prod --services lb,certs --no-probe
```

Post-quantum key exchange on Azure and GCP is decided by the provider's edge,
not by a setting, so the SSD-KEX probe of each discovered hostname is the
verdict.

## MCP

Remote MCP servers carry prompts, tool results and bearer tokens over TLS, so
they have the same exposure as any other endpoint. `scan mcp` reads the
user-level Cursor, Claude Desktop, Claude Code, VS Code, Windsurf and Gemini
CLI configs, then probes each remote server and the OAuth authorization
servers it advertises.

```bash
shorsighted scan mcp
shorsighted scan mcp --project . --config-file ./team-mcp.json
shorsighted scan mcp --no-probe          # config findings only, no network
```

Only scheme, host and port are taken from server URLs. Paths, query strings,
`headers`, `env` and stdio arguments are never recorded. Behind a
TLS-inspecting proxy, targets are reported as "not measured" rather than graded
against the proxy's certificate.

ShorSighted is also an MCP server, with the tools `scan_endpoints`,
`explain_check`, `list_deadlines` and `audit_mcp_configs`:

```json
{ "mcpServers": { "shorsighted": {
    "command": "shorsighted",
    "args": ["serve-mcp", "--allow", "*.example.com", "--max-targets", "20"] } } }
```

Every address the probe connects to is checked at connect time, so a host
that resolves (or later re-resolves) to a private, loopback, link-local or
cloud-metadata address is refused unless `--allow-private` is set or the
address is in an allowed CIDR. Only TLS, SSH and STARTTLS ports are probed
(`--allow-port` adds more), and each server session has a target budget, so a
prompt-injected agent can't use it to scan an internal network or sweep ports.
Cloud scans are not exposed.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - uses: cpeoples/shorsighted@v0.1.0
        with:
          targets: targets.txt      # or urls: "example.com ssh://git.example.com", or config: shorsighted.yaml
          fail-on: high
```

All inputs and outputs are in [`action.yml`](action.yml).

## Scope and safety

Each TLS target gets a few handshakes per IP (key exchange, certificate chain,
and legacy-version checks unless `--skip-legacy-tls`), and each SSH target one
banner and KEXINIT read. There are no logins or exploits, and no HTTP requests
except `scan mcp`'s one GET of `/.well-known/oauth-protected-resource` per
remote server (`--no-oauth` skips it).
Concurrency defaults to 20 targets and 2 connections per host and per IP;
`--rate` caps new connections per second. Cipher-suite enumeration and
vulnerability checks are out of scope (use testssl.sh or sslyze). Only scan
systems you own or are authorized to test.

## Development

See [`CONTRIBUTING.md`](CONTRIBUTING.md),
[`docs/architecture.md`](docs/architecture.md),
[`docs/threat-model.md`](docs/threat-model.md),
[`GOVERNANCE.md`](GOVERNANCE.md) and, for cutting a release,
[`RELEASING.md`](RELEASING.md). Report vulnerabilities as described in
[`SECURITY.md`](SECURITY.md).

The documentation site (Hugo + the Relearn theme, deployed to GitHub Pages by
`.github/workflows/docs.yml`) is generated from this README, `docs/` and the
bundled rule and deadline data. To preview it:

```bash
git submodule update --init          # Relearn theme, first time only
python .hugo/scripts/build_docs.py   # regenerate .hugo/content/
hugo server -s .hugo
```

Brand assets in `docs/assets/` come from `python .hugo/scripts/make_brand.py`.

## License

Apache-2.0
