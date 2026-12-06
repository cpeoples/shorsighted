"""CLI commands: scan (config, url, mail, file, aws, azure, gcp, mcp), deadlines, explain, serve-mcp."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, TypeVar

import typer
from pydantic import BaseModel, ValidationError
from rich.console import Console
from rich.table import Table

from shorsighted import __version__
from shorsighted import cli_options as o
from shorsighted.checks.base import all_checks
from shorsighted.checks.docs import CHECK_DOCS
from shorsighted.cli_common import EXIT_ERROR, EXIT_OK, UsageError, color_enabled
from shorsighted.cli_run import execute, guard
from shorsighted.config import AwsSource, AzureSource, GcpSource, McpSource, load_config
from shorsighted.engine import clock
from shorsighted.engine.deadlines import DeadlineSet, issuance_cutoffs
from shorsighted.engine.remediations import Catalog, Remediation
from shorsighted.mcp_server import DEFAULT_PORTS, ScanPolicy, ServerConfig, serve
from shorsighted.sources import configured
from shorsighted.sources.args import from_args
from shorsighted.sources.files import Parsed, load_file
from shorsighted.sources.inventory import Inventory
from shorsighted.sources.stdin import from_stdin

NoProbe = Annotated[
    bool, typer.Option("--no-probe", help="Config only: don't connect to anything.")
]
# Cloud inventories have no --sni or --strict.
_CLOUD_OMIT = {"sni", "strict"}


def _csv(value: str | None) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()] if value else []


S = TypeVar("S", bound=BaseModel)


@dataclass(frozen=True)
class ScanGroup:
    """What the `scan` callback hands its subcommands: --config and the `scan`-level options."""

    config: Path | None = None
    opts: o.ScanOpts = field(default_factory=o.ScanOpts)


def _scan_group(ctx: typer.Context) -> ScanGroup:
    parent = ctx.parent
    return parent.obj if parent is not None and isinstance(parent.obj, ScanGroup) else ScanGroup()


def _source(model: type[S], **values: Any) -> S:
    """Build a config source model from CLI flags; validation errors name the flag."""
    try:
        return model(**values)
    except ValidationError as exc:
        problems = []
        for e in exc.errors():
            flag = "--" + str(e["loc"][0]).replace("_", "-") if e["loc"] else model.__name__
            problems.append(f"{flag}: {e['msg'].removeprefix('Value error, ')}")
        raise UsageError("; ".join(problems)) from exc


def _run(
    ctx: typer.Context,
    opts: o.ScanOpts,
    parsed: Parsed,
    *,
    input_uri: str | None = None,
    inventories: Sequence[Inventory] = (),
    no_probe: bool = False,
) -> int:
    """Run a subcommand's scan with `scan`-level options and --config targets merged in."""
    group = _scan_group(ctx)
    cfg = None
    if group.config is not None:
        cfg, from_config = load_config(group.config)
        from_config.extend(parsed)
        parsed = from_config
    return execute(
        opts.over(group.opts),
        parsed,
        cfg,
        input_uri=input_uri,
        inventories=inventories,
        no_probe=no_probe,
    )


@o.scan_app.callback(invoke_without_command=True)
@o.scan_options(
    only={"format", "output", "sarif_output", "fail_on", "include_unverified", "no_color", "quiet"}
)
def scan(ctx: typer.Context, opts: o.ScanOpts, config: o.Config = None) -> None:
    """Scan everything in --config (targets, groups and cloud sources), or use a subcommand."""
    ctx.obj = ScanGroup(config, opts)
    if ctx.invoked_subcommand is not None:
        return
    if config is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(EXIT_ERROR)

    def run() -> int:
        cfg, parsed = load_config(config)
        inventories = configured.collect_configured(cfg.sources, config.parent)
        return execute(opts, parsed, cfg, input_uri=config.name, inventories=inventories)

    guard(run)


@o.scan_app.command("url")
@o.scan_options()
def scan_url(
    ctx: typer.Context,
    opts: o.ScanOpts,
    targets: Annotated[
        list[str] | None,
        typer.Argument(
            help=(
                "Hosts, host:port, URLs, [ipv6]:port, ssh://host, or STARTTLS services "
                "(smtp:// imap:// pop3:// ftp:// ldap:// postgres:// xmpp://, or a "
                "well-known port such as host:587). mail://domain discovers MX/SRV hosts."
            )
        ),
    ] = None,
    domains: Annotated[
        list[str] | None, typer.Option("--domains", help="Comma-separated hosts.")
    ] = None,
) -> None:
    """Scan hosts given on the command line."""

    def run() -> int:
        parsed = from_args(targets or [], domains or [])
        if not parsed.inputs and not parsed.issues and _scan_group(ctx).config is None:
            raise UsageError("no targets given (pass hosts or --domains)")
        return _run(ctx, opts, parsed)

    guard(run)


@o.scan_app.command("mail")
@o.scan_options(omit={"ports", "sni", "strict", "yes"})
def scan_mail(
    ctx: typer.Context,
    opts: o.ScanOpts,
    domains: Annotated[
        list[str], typer.Argument(metavar="DOMAINS...", help="Mail domains, e.g. gmail.com.")
    ],
    mx_only: Annotated[
        bool,
        typer.Option("--mx-only", help="Only MX hosts (SMTP/25); skip RFC 6186 SRV discovery."),
    ] = False,
) -> None:
    """Discover and scan a domain's mail servers.

    MX hosts are probed with SMTP STARTTLS on port 25. Unless --mx-only is
    given, RFC 6186 SRV records add submission (587/465), IMAP (143/993) and
    POP3 (110/995). Null MX and "service not provided" SRV records are honoured.
    Outbound port 25 is blocked on most home and cloud networks.
    """

    def run() -> int:
        scheme = "mx" if mx_only else "mail"
        parsed = from_args([f"{scheme}://{d.strip()}" for d in domains if d.strip()])
        if not parsed.inputs and not parsed.issues:
            raise UsageError("no mail domains given")
        return _run(ctx, opts, parsed)

    guard(run)


@o.scan_app.command("file")
@o.scan_options()
def scan_file(
    ctx: typer.Context,
    opts: o.ScanOpts,
    path: Annotated[
        str, typer.Argument(help="Targets file (.txt .csv .yaml .json), or - for stdin.")
    ],
    input_format: o.InFmt = None,
) -> None:
    """Scan targets from a file, or from stdin with '-'."""

    def run() -> int:
        if path == "-":
            return _run(ctx, opts, from_stdin(fmt=input_format))
        file = Path(path)
        return _run(ctx, opts, load_file(file, input_format), input_uri=file.as_posix())

    guard(run)


@o.scan_app.command("aws")
@o.scan_options(omit=_CLOUD_OMIT)
def scan_aws(
    ctx: typer.Context,
    opts: o.ScanOpts,
    profile: Annotated[
        list[str] | None, typer.Option("--profile", help="AWS profile (repeatable).")
    ] = None,
    regions: Annotated[
        str | None,
        typer.Option(
            "--regions",
            help="Comma-separated regions, or 'all'. Default: every region enabled for the account.",
        ),
    ] = None,
    route53: Annotated[bool, typer.Option("--route53", help="Route53 public zones.")] = False,
    elb: Annotated[bool, typer.Option("--elb", help="ALB/NLB and Classic ELB.")] = False,
    cloudfront: Annotated[bool, typer.Option("--cloudfront", help="CloudFront.")] = False,
    apigw: Annotated[bool, typer.Option("--apigw", help="API Gateway custom domains.")] = False,
    acm: Annotated[bool, typer.Option("--acm", help="ACM certificates (config only).")] = False,
    ec2: Annotated[
        bool, typer.Option("--ec2", help="EC2 instances with SSH (22) open to the internet.")
    ] = False,
    all_services: Annotated[
        bool, typer.Option("--all", help="All services (the default when none is given).")
    ] = False,
    assume_role: Annotated[
        str | None, typer.Option("--assume-role", help="Role ARN to assume (read-only).")
    ] = None,
    accounts_file: Annotated[
        Path | None, typer.Option("--accounts-file", help="YAML list of accounts/roles.")
    ] = None,
    include_private: Annotated[
        bool,
        typer.Option("--include-private", help="Report private zones/internal LBs (config only)."),
    ] = False,
    no_probe: NoProbe = False,
) -> None:
    """Inventory AWS read-only, then probe what it finds.

    Uses only Describe, List and Get calls.
    """

    def run() -> int:
        services = {
            "route53": route53,
            "elb": elb,
            "cloudfront": cloudfront,
            "apigw": apigw,
            "acm": acm,
            "ec2": ec2,
        }
        source = _source(
            AwsSource,
            profiles=profile or [],
            regions=_csv(regions),
            services=[] if all_services else [name for name, on in services.items() if on],
            assume_role=assume_role,
            accounts_file=str(accounts_file) if accounts_file else None,
            include_private=include_private,
            no_probe=no_probe,
        )
        inventory = configured.collect_aws(source)
        return _run(ctx, opts, Parsed(), inventories=[inventory], no_probe=no_probe)

    guard(run)


@o.scan_app.command("azure")
@o.scan_options(omit=_CLOUD_OMIT)
def scan_azure(
    ctx: typer.Context,
    opts: o.ScanOpts,
    subscriptions: Annotated[
        str | None,
        typer.Option(
            "--subscriptions",
            help="Comma-separated subscription IDs. Default: every subscription the credential can read.",
        ),
    ] = None,
    services: Annotated[
        str | None,
        typer.Option(
            "--services", help="Comma-separated: dns,frontdoor,appgw,appservice,nsg (default: all)."
        ),
    ] = None,
    include_private: Annotated[
        bool, typer.Option("--include-private", help="Report private DNS zones (config only).")
    ] = False,
    no_probe: NoProbe = False,
) -> None:
    """Inventory Azure read-only, then probe what it finds.

    Uses only HTTPS GET and needs the Reader role. Credentials:
    AZURE_TENANT_ID/AZURE_CLIENT_ID/AZURE_CLIENT_SECRET, `az login`,
    managed identity, or AZURE_ACCESS_TOKEN.
    """

    def run() -> int:
        source = _source(
            AzureSource,
            subscriptions=_csv(subscriptions),
            services=_csv(services),
            include_private=include_private,
            no_probe=no_probe,
        )
        inventory = configured.collect_azure(source)
        return _run(ctx, opts, Parsed(), inventories=[inventory], no_probe=no_probe)

    guard(run)


@o.scan_app.command("gcp")
@o.scan_options(omit=_CLOUD_OMIT)
def scan_gcp(
    ctx: typer.Context,
    opts: o.ScanOpts,
    projects: Annotated[
        str | None,
        typer.Option(
            "--projects",
            help="Comma-separated project IDs. Default: every active project the credential can read.",
        ),
    ] = None,
    services: Annotated[
        str | None,
        typer.Option("--services", help="Comma-separated: dns,lb,certs,firewall (default: all)."),
    ] = None,
    include_private: Annotated[
        bool, typer.Option("--include-private", help="Report private DNS zones (config only).")
    ] = False,
    no_probe: NoProbe = False,
) -> None:
    """Inventory GCP read-only, then probe what it finds.

    Uses only HTTPS GET with the cloud-platform.read-only scope. Credentials:
    GOOGLE_APPLICATION_CREDENTIALS, `gcloud auth application-default login`,
    `gcloud auth login`, or GOOGLE_OAUTH_ACCESS_TOKEN.
    """

    def run() -> int:
        source = _source(
            GcpSource,
            projects=_csv(projects),
            services=_csv(services),
            include_private=include_private,
            no_probe=no_probe,
        )
        inventory = configured.collect_gcp(source)
        return _run(ctx, opts, Parsed(), inventories=[inventory], no_probe=no_probe)

    guard(run)


@o.scan_app.command("mcp")
@o.scan_options(omit=_CLOUD_OMIT)
def scan_mcp(
    ctx: typer.Context,
    opts: o.ScanOpts,
    config_file: Annotated[
        list[Path] | None,
        typer.Option(
            "--config-file", help="MCP client config to read (repeatable; any client's format)."
        ),
    ] = None,
    project: Annotated[
        Path | None,
        typer.Option(
            "--project",
            help="Also read project-level configs (.cursor/mcp.json, .mcp.json, .vscode/mcp.json).",
        ),
    ] = None,
    no_defaults: Annotated[
        bool,
        typer.Option(
            "--no-defaults", help="Only read --config-file / --project, not the user-level configs."
        ),
    ] = False,
    no_oauth: Annotated[
        bool,
        typer.Option(
            "--no-oauth",
            help="Don't fetch /.well-known/oauth-protected-resource to find auth servers.",
        ),
    ] = False,
    no_probe: NoProbe = False,
) -> None:
    """Find the remote MCP servers your AI clients use, then probe them.

    Reads Cursor, Claude Desktop, Claude Code, VS Code, Windsurf and Gemini CLI
    configs, and also probes the OAuth authorization servers they advertise.
    Only scheme, host and port are taken from the config files. URL paths,
    query strings, env and headers (where API keys live) are never read or
    reported.
    """

    def run() -> int:
        source = _source(
            McpSource,
            files=[str(f) for f in config_file or []],
            project=str(project) if project else None,
            use_defaults=not no_defaults,
            follow_oauth=not no_oauth,
            no_probe=no_probe,
        )
        inventory = configured.collect_mcp(source)
        return _run(ctx, opts, Parsed(), inventories=[inventory], no_probe=no_probe)

    guard(run)


@o.deadlines_app.command("list")
def deadlines_list(
    deadlines: o.Deadlines = None,
    replace_deadlines: o.ReplaceDl = False,
    format: Annotated[str | None, typer.Option("--format", "-f", help="table|json")] = None,
    no_color: o.NoColor = False,
    announcements: Annotated[
        bool, typer.Option("--announcements/--no-announcements", help="Include announcements.")
    ] = True,
) -> None:
    """List every deadline with its date, days remaining and source."""

    def run() -> int:
        fmt = format or "table"
        if fmt not in ("table", "json"):
            raise UsageError(f"invalid --format {fmt!r} for deadlines list (expected table|json)")
        ds = DeadlineSet.load(deadlines, replace_deadlines)
        today = clock.today()
        items = [d for d in ds if announcements or d.kind.value != "announcement"]
        if fmt == "json":
            rows = [
                d.model_dump(mode="json") | {"days_until": (d.date - today).days} for d in items
            ]
            typer.echo(json.dumps(rows, indent=2))
            return EXIT_OK
        table = Table(title=f"Deadlines ({', '.join(ds.sources)})")
        for col in ("ID", "Date", "Days", "Org", "Applies to", "Kind", "Verified", "Source"):
            table.add_column(col, overflow="fold")
        for d in items:
            table.add_row(
                d.id,
                str(d.date),
                str((d.date - today).days),
                d.org,
                d.applies_to.value,
                d.kind.value,
                "yes" if d.verified else "no",
                d.source_url or "",
            )
        Console(no_color=not color_enabled(no_color), highlight=False).print(table)
        return EXIT_OK

    guard(run)


@o.deadlines_app.command("show")
def deadlines_show(
    deadline_id: Annotated[str, typer.Argument(help="Deadline id, e.g. chrome-p256-ca-distrust.")],
    deadlines: o.Deadlines = None,
    replace_deadlines: o.ReplaceDl = False,
) -> None:
    """Show one deadline, including computed issuance cutoffs."""

    def run() -> int:
        ds = DeadlineSet.load(deadlines, replace_deadlines)
        d = ds.get(deadline_id)
        if d is None:
            raise UsageError(f"unknown deadline {deadline_id!r}; see `shorsighted deadlines list`")
        days = (d.date - clock.today()).days
        lines = [
            d.id,
            f"  title:      {d.title}",
            f"  org:        {d.org}",
            f"  date:       {d.date} ({days} days)",
            f"  kind:       {d.kind.value}",
            f"  applies to: {d.applies_to.value}",
            f"  rule:       {json.dumps(d.rule) if d.rule else '-'}",
            f"  severity:   {d.severity_before.value} -> {d.severity_after.value}",
            f"  verified:   {'yes' if d.verified else 'NO (unverified)'}",
            f"  source:     {d.source_url or '-'}",
        ]
        cutoffs = issuance_cutoffs(d)
        if cutoffs:
            lines.append("  computed:   certificates from an affected CA, issued on or after:")
            lines += [
                f"                {v}  with a {n}-day lifetime, are still valid on {d.date}"
                for n, v in sorted(cutoffs.items(), reverse=True)
            ]
        if d.notes:
            lines.append(f"  notes:      {d.notes}")
        typer.echo("\n".join(lines))
        return EXIT_OK

    guard(run)


@o.app.command("explain")
def explain(
    check_id: Annotated[
        str | None,
        typer.Argument(help="Check id (SSD-KEX) or rule id (kex.classical-only)."),
    ] = None,
    rules: Annotated[
        bool, typer.Option("--rules", help="List every rule id with its kind and fix title.")
    ] = False,
    remediations: o.Remediations = None,
) -> None:
    """Explain what a check looks for, or how to fix one rule's findings."""

    def run() -> int:
        cat = Catalog.load(remediations)
        if rules:
            width = max(map(len, cat.entries))
            for rule, item in sorted(cat.entries.items()):
                typer.echo(f"{rule:<{width}}  {item.kind.value:<4}  {item.title}")
            return EXIT_OK
        if check_id is None:
            raise UsageError("give a check id or rule id, or pass --rules")
        entry = cat.get(check_id.lower())
        if entry is not None:
            typer.echo(_render_rule(check_id.lower(), entry))
            return EXIT_OK
        cid = check_id.upper()
        info = all_checks().get(cid)
        if info is None:
            known = ", ".join(sorted(all_checks()))
            raise UsageError(
                f"unknown check or rule {check_id!r}; known checks: {known} "
                "(rule ids: shorsighted explain --rules)"
            )
        typer.echo(f"{cid}: {info.title}\n\n{CHECK_DOCS.get(cid, info.summary).strip()}")
        prefix = _RULE_PREFIX.get(cid)
        if prefix:
            own = sorted(r for r in cat.entries if r.startswith(prefix + "."))
            typer.echo("\nRules: " + ", ".join(own))
        return EXIT_OK

    guard(run)


_RULE_PREFIX = {
    "SSD-KEX": "kex",
    "SSD-TLS": "tls",
    "SSD-SSH": "ssh",
    "SSD-LIFE": "life",
    "SSD-CHAIN": "chain",
    "SSD-AWS-CONFIG": "aws",
    "SSD-CLOUD-CONFIG": "cloud",
    "SSD-MCP": "mcp",
}


def _render_rule(rule: str, e: Remediation) -> str:
    out = [f"{rule} ({e.kind.value}): {e.title}"]
    if e.remediation:
        out.append(f"\n{e.remediation}")
    if e.why:
        out.append(f"\n{e.why}")
    if e.steps:
        out.append("\nSteps:\n" + "\n".join(f"  {i}. {s}" for i, s in enumerate(e.steps, 1)))
    if e.snippets:
        out.append("\nSnippets:\n" + "\n".join(f"  {k}: {v}" for k, v in e.snippets.items()))
    if e.runbook:
        out.append(f"\nRunbook: {e.runbook}")
    if e.references:
        out.append("\nReferences:\n" + "\n".join(f"  {r}" for r in e.references))
    return "\n".join(out)


@o.app.command("serve-mcp")
def serve_mcp(
    allow: Annotated[
        list[str] | None,
        typer.Option(
            "--allow",
            help="Host glob (*.example.com) or CIDR agents may scan (repeatable). Default: any public host.",
        ),
    ] = None,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="Permit hosts that resolve to private/loopback/link-local addresses.",
        ),
    ] = False,
    max_targets: Annotated[
        int, typer.Option("--max-targets", min=1, max=500, help="Targets allowed per tool call.")
    ] = 10,
    allow_port: Annotated[
        list[int] | None,
        typer.Option(
            "--allow-port",
            min=1,
            max=65535,
            help="Port to allow besides the TLS, SSH and STARTTLS defaults (repeatable).",
        ),
    ] = None,
    timeout: o.Timeout = None,
    trust_store: o.Trust = None,
    deadlines: o.Deadlines = None,
) -> None:
    """Run an MCP server on stdio so AI agents can call ShorSighted.

    Tools: scan_endpoints, explain_check, list_deadlines, audit_mcp_configs.
    Cloud scans are not exposed. Example Cursor config (~/.cursor/mcp.json):
    {"mcpServers": {"shorsighted": {"command": "shorsighted", "args": ["serve-mcp", "--allow", "*.example.com"]}}}
    """

    def run() -> int:
        try:
            policy = ScanPolicy(
                allow=[a.strip().lower() for a in allow or [] if a.strip()],
                allow_private=allow_private,
                max_targets=max_targets,
                ports=DEFAULT_PORTS | set(allow_port or ()),
            )
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        serve(
            ServerConfig(
                policy=policy,
                timeout=timeout or ServerConfig.timeout,
                trust_store=trust_store or ServerConfig.trust_store,
                deadlines=deadlines,
            )
        )
        return EXIT_OK

    guard(run)


@o.app.callback(invoke_without_command=True)
def root(
    version: Annotated[bool, typer.Option("--version", help="Show the version and exit.")] = False,
) -> None:
    """ShorSighted: post-quantum readiness for TLS and SSH endpoints."""
    if version:
        typer.echo(f"shorsighted {__version__}")
        raise typer.Exit(EXIT_OK)
