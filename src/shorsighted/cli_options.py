"""Typer apps and the option types shared by every scan command."""

from __future__ import annotations

import dataclasses
import functools
import inspect
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, get_type_hints

import typer

app = typer.Typer(
    name="shorsighted",
    help=(
        "Find endpoints that will break, or are already exposed, as the Web PKI "
        "(and SSH) move to post-quantum cryptography."
    ),
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
scan_app = typer.Typer(help="Scan hosts, files, cloud inventories, or everything in --config.")
deadlines_app = typer.Typer(
    help="List and inspect the dated, sourced deadlines.", no_args_is_help=True
)
app.add_typer(scan_app, name="scan")
app.add_typer(deadlines_app, name="deadlines")

FORMATS = "table|json|jsonl|sarif|csv|markdown|html (default: from --output extension, else table)"

Fmt = Annotated[str | None, typer.Option("--format", "-f", help=FORMATS)]
Out = Annotated[Path | None, typer.Option("--output", "-o", help="Write the report to a file.")]
FailOn = Annotated[
    str | None,
    typer.Option(help="Exit 1 on findings at/above: critical|high|medium|low|info|none."),
]
IncUnverified = Annotated[
    bool, typer.Option("--include-unverified", help="Let unverified deadlines count for --fail-on.")
]
Ports = Annotated[str | None, typer.Option("--ports", help="Comma-separated ports, default 443.")]
Concurrency = Annotated[int | None, typer.Option(help="Global concurrent targets (default 20).")]
PerHost = Annotated[
    int | None,
    typer.Option("--per-host", help="Max concurrent probes per host and per IP (default 2)."),
]
Rate = Annotated[str | None, typer.Option(help="Global start rate cap, e.g. 10/s.")]
Timeout = Annotated[
    float | None, typer.Option(help="Per-connection timeout in seconds (default 5).")
]
Sni = Annotated[str | None, typer.Option(help="Override SNI for every TLS target.")]
V4 = Annotated[bool, typer.Option("--ipv4-only", help="Only probe A records.")]
V6 = Annotated[bool, typer.Option("--ipv6-only", help="Only probe AAAA records.")]
Trust = Annotated[str | None, typer.Option("--trust-store", help="bundled (certifi) | system.")]
CaBundle = Annotated[
    Path | None, typer.Option("--ca-bundle", help="Custom PEM bundle of trusted roots.")
]
Resolver = Annotated[
    str | None, typer.Option(help="DNS resolver IP (default: system resolver config).")
]
Deadlines = Annotated[
    Path | None, typer.Option("--deadlines", help="Deadline override YAML (merged with bundled).")
]
ReplaceDl = Annotated[
    bool, typer.Option("--replace-deadlines", help="Use --deadlines instead of the bundled file.")
]
Remediations = Annotated[
    Path | None,
    typer.Option(
        "--remediations",
        help="Remediation override YAML: per-rule fix text, runbook links, steps (merged with bundled).",
    ),
]
ExpiryDays = Annotated[
    int | None, typer.Option("--expiry-days", help="Warn when a cert expires within N days (30).")
]
Strict = Annotated[
    bool, typer.Option("--strict", help="Invalid input lines fail the run (exit 2).")
]
MaxT = Annotated[int | None, typer.Option("--max-targets", help="Refuse to run above N targets.")]
Yes = Annotated[bool, typer.Option("--yes", "-y", help="Allow more than 50,000 targets.")]
Resume = Annotated[
    Path | None,
    typer.Option("--resume", help="State file; skip targets completed in a previous run."),
]
NoColor = Annotated[bool, typer.Option("--no-color", help="Disable color (also honours NO_COLOR).")]
Quiet = Annotated[
    bool, typer.Option("--quiet", "-q", help="No progress bar or warnings on stderr.")
]
ShowPassed = Annotated[
    bool, typer.Option("--show-passed", help="Include passing checks in table/csv/markdown.")
]
FastTls = Annotated[
    bool, typer.Option("--skip-legacy-tls", help="Don't probe TLS 1.0/1.1/1.2 support.")
]
InFmt = Annotated[
    str | None, typer.Option("--input-format", help="txt|csv|yaml|json (default: by extension).")
]
Config = Annotated[
    Path | None,
    typer.Option("--config", "-c", help="shorsighted.yaml with defaults, groups and sources."),
]
SarifOut = Annotated[
    Path | None,
    typer.Option("--sarif-output", help="Also write SARIF here (same scan, no second probe)."),
]


@dataclass(frozen=True)
class ScanOpts:
    """Options shared by the scan commands, in --help order.

    Each field becomes a Typer option through `scan_options`; unset options are None or False.
    """

    ports: Ports = None
    format: Fmt = None
    output: Out = None
    sarif_output: SarifOut = None
    fail_on: FailOn = None
    include_unverified: IncUnverified = False
    concurrency: Concurrency = None
    per_host: PerHost = None
    rate: Rate = None
    timeout: Timeout = None
    sni: Sni = None
    ipv4_only: V4 = False
    ipv6_only: V6 = False
    trust_store: Trust = None
    ca_bundle: CaBundle = None
    resolver: Resolver = None
    deadlines: Deadlines = None
    replace_deadlines: ReplaceDl = False
    remediations: Remediations = None
    expiry_days: ExpiryDays = None
    strict: Strict = False
    max_targets: MaxT = None
    yes: Yes = False
    resume: Resume = None
    skip_legacy_tls: FastTls = False
    show_passed: ShowPassed = False
    no_color: NoColor = False
    quiet: Quiet = False

    def over(self, parent: ScanOpts) -> ScanOpts:
        """These options on top of `parent`'s; unset (None/False) ones keep the parent's value."""
        set_here = {
            f.name: value
            for f in dataclasses.fields(self)
            if (value := getattr(self, f.name)) is not None and value is not False
        }
        return dataclasses.replace(parent, **set_here)


def scan_options(
    *, omit: Collection[str] = (), only: Collection[str] | None = None
) -> Callable[[Callable[..., None]], Callable[..., None]]:
    """Add the ScanOpts fields to a command's options and pass their values as `opts: ScanOpts`.

    Typer reads options from the function signature, so the shared ones are appended
    to the signature Typer sees, after the command's own parameters.
    """
    hints = get_type_hints(ScanOpts, include_extras=True)
    known = {f.name: f for f in dataclasses.fields(ScanOpts)}
    unknown = (set(omit) | set(only or ())) - known.keys()
    if unknown:
        raise ValueError(f"unknown scan options: {sorted(unknown)}")
    shared = [
        inspect.Parameter(
            name, inspect.Parameter.KEYWORD_ONLY, annotation=hints[name], default=f.default
        )
        for name, f in known.items()
        if name not in omit and (only is None or name in only)
    ]

    def decorate(fn: Callable[..., None]) -> Callable[..., None]:
        signature = inspect.signature(fn, eval_str=True)
        own = [p for p in signature.parameters.values() if p.name != "opts"]

        @functools.wraps(fn)
        def command(*args: Any, **kwargs: Any) -> None:
            opts = ScanOpts(**{p.name: kwargs.pop(p.name) for p in shared})
            fn(*args, opts=opts, **kwargs)

        command.__signature__ = signature.replace(parameters=[*own, *shared])  # type: ignore[attr-defined]
        return command

    return decorate
