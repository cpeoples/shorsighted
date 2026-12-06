"""Run one scan from parsed CLI options; map expected errors to exit code 2."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from shorsighted.checks.base import run_config_checks
from shorsighted.cli_common import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    Collected,
    UsageError,
    build_targets,
    color_enabled,
    open_output,
)
from shorsighted.cli_options import ScanOpts
from shorsighted.config import ConfigError, Defaults, ShorSightedConfig, pick
from shorsighted.engine.deadlines import DeadlineError
from shorsighted.engine.remediations import RemediationError
from shorsighted.pipeline import ResumeError, Scan, ScanOptions, TargetSink
from shorsighted.probe.resolve import ResolveOptions
from shorsighted.probe.truststore import TrustStoreError
from shorsighted.protocols import MAIL_DISCOVERY
from shorsighted.report import registry
from shorsighted.report.progress import ProgressSink, is_tty
from shorsighted.report.registry import SEVERITIES
from shorsighted.sources.cloud.auth import CredentialError
from shorsighted.sources.cloud.http import CloudApiError
from shorsighted.sources.errors import SourceError
from shorsighted.sources.files import Parsed
from shorsighted.sources.inventory import Inventory
from shorsighted.targets.mail import expand_mail
from shorsighted.targets.normalize import NormalizeError, parse_ports

FAIL_ON = ("none", *SEVERITIES)


def parse_rate(value: str | float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, int | float):
        rate = float(value)
    else:
        text = value.strip().lower().removesuffix("/s")
        try:
            rate = float(text)
        except ValueError as exc:
            raise UsageError(f"invalid --rate {value!r} (expected e.g. 10/s)") from exc
    if rate <= 0:
        raise UsageError("--rate must be positive")
    return rate


def err(msg: str) -> None:
    # soft_wrap: long paths and ARNs stay on one line, so they can be copied.
    Console(stderr=True, highlight=False, soft_wrap=True).print(
        f"[red]error:[/red] {escape(msg)}", markup=True
    )


def _path(value: str | None) -> Path | None:
    return Path(value) if value else None


def _expand_mail(col: Collected, opts: ScanOptions, max_targets: int | None, quiet: bool) -> None:
    """Replace mail://, mx:// domains with the MX / SRV endpoints DNS returns."""
    ropts = ResolveOptions(opts.resolver, opts.ipv4, opts.ipv6, opts.timeout)
    exp = asyncio.run(expand_mail(col.targets, ropts))
    col.targets = exp.targets
    col.warnings += exp.warnings
    if max_targets is not None and len(col.targets) > max_targets:
        raise UsageError(
            f"{len(col.targets)} targets after mail discovery exceeds --max-targets {max_targets}"
        )
    if not quiet:
        con = Console(stderr=True, highlight=False)
        for note in exp.notes:
            con.print(f"note: {note}", style="dim", markup=False)


def _format_for(output: Path | None) -> str | None:
    return registry.BY_SUFFIX.get(output.suffix.lower()) if output else None


def execute(
    flags: ScanOpts,
    parsed: Parsed,
    cfg: ShorSightedConfig | None = None,
    input_uri: str | None = None,
    inventories: Sequence[Inventory] = (),
    no_probe: bool = False,
) -> int:
    d = cfg.defaults if cfg else Defaults()
    # An explicit --format wins, then the --output extension, then the config default.
    fmt = pick(flags.format or _format_for(flags.output), d.format, "table")
    fail_on = pick(flags.fail_on, d.fail_on, ScanOptions.fail_on)
    if fail_on not in FAIL_ON:
        raise UsageError(f"invalid --fail-on {fail_on!r} (expected {'|'.join(FAIL_ON)})")
    if flags.ipv4_only and flags.ipv6_only:
        raise UsageError("--ipv4-only and --ipv6-only are mutually exclusive")
    ports = parse_ports(flags.ports or d.ports)
    try:
        reporter = registry.get(fmt)
    except ValueError as exc:  # unknown --format
        raise UsageError(str(exc)) from exc
    col = build_targets(
        parsed,
        ports,
        flags.strict,
        flags.max_targets,
        flags.yes,
        [i for inv in inventories for i in inv.inputs],
    )
    if flags.sni:
        for t in col.targets:
            if t.protocol not in ("ssh", *MAIL_DISCOVERY):
                t.sni = flags.sni
    if no_probe:
        for t in col.targets:
            t.probe_skipped = t.probe_skipped or "no_probe"
    per_host = pick(flags.per_host, d.per_host, ScanOptions.per_host)
    opts = ScanOptions(
        concurrency=pick(flags.concurrency, d.concurrency, ScanOptions.concurrency),
        per_host=per_host,
        per_ip=per_host,
        rate=parse_rate(flags.rate or d.rate),
        timeout=pick(flags.timeout, d.timeout, ScanOptions.timeout),
        resolver=pick(flags.resolver, d.resolver, ScanOptions.resolver),
        ipv4=not flags.ipv6_only,
        ipv6=not flags.ipv4_only,
        trust_store=pick(flags.trust_store, d.trust_store, ScanOptions.trust_store),
        ca_bundle=flags.ca_bundle or _path(d.ca_bundle),
        deadlines=flags.deadlines or _path(d.deadlines),
        replace_deadlines=flags.replace_deadlines,
        remediations=flags.remediations or _path(d.remediations),
        expiry_warn_days=pick(flags.expiry_days, d.expiry_warn_days, ScanOptions.expiry_warn_days),
        fail_on=fail_on,
        include_unverified=flags.include_unverified,
        check_legacy_versions=not flags.skip_legacy_tls,
        resume=flags.resume,
    )
    if any(t.protocol in MAIL_DISCOVERY for t in col.targets):
        _expand_mail(col, opts, flags.max_targets, flags.quiet)
    scan = Scan(opts)
    config_findings = run_config_checks(inventories, scan.ctx)
    color = color_enabled(flags.no_color)
    warnings = [*col.warnings, *(w for inv in inventories for w in inv.warnings)]
    if not flags.quiet:
        warn_console = Console(stderr=True, highlight=False)
        for w in warnings:
            warn_console.print(f"warning: {w}", style="yellow", markup=False)
    out = open_output(flags.output)
    try:
        ctx = registry.ReportContext(
            scan.deadlines,
            color=color,
            input_uri=input_uri,
            show_passed=flags.show_passed,
            remediations=scan.remediations,
        )
        reporter.start(out, ctx)
        progress = ProgressSink(
            len(col.targets), enabled=not flags.quiet and is_tty(sys.stderr), color=color
        )
        sinks: list[TargetSink] = [progress]
        if reporter.streaming:
            sinks.append(reporter)
        with progress:
            report, failed = asyncio.run(
                scan.run(
                    col.targets,
                    sinks=sinks,
                    retain=not reporter.streaming or flags.sarif_output is not None,
                    extra_findings=config_findings,
                    warnings=warnings,
                )
            )
        reporter.finish(report)
        if flags.sarif_output is not None:
            sarif = registry.get("sarif")
            with open_output(flags.sarif_output, "--sarif-output") as fh:
                sarif.start(fh, ctx)
                sarif.finish(report)
    finally:
        if out is not sys.stdout:
            out.close()
    return EXIT_FINDINGS if failed else EXIT_OK


EXPECTED_ERRORS = (
    UsageError,
    ConfigError,
    SourceError,
    DeadlineError,
    RemediationError,
    TrustStoreError,
    NormalizeError,
    CredentialError,
    CloudApiError,
    ResumeError,
)


def guard(fn: Callable[[], int]) -> None:
    """Run a command body; expected errors -> message + exit 2."""
    try:
        code = fn()
    except EXPECTED_ERRORS as exc:
        err(str(exc))
        raise typer.Exit(EXIT_ERROR) from exc
    raise typer.Exit(code)
