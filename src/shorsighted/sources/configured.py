"""Build inventories from source models, whether declared in a config file or built from CLI flags."""

from __future__ import annotations

from pathlib import Path

from shorsighted.config import AwsSource, AzureSource, GcpSource, McpSource, Sources
from shorsighted.sources import azure, gcp, mcp
from shorsighted.sources.inventory import Inventory


def collect_configured(sources: Sources, base: Path) -> list[Inventory]:
    """Collect every declared source. Relative paths resolve against the config file's directory."""
    out: list[Inventory] = []
    if sources.aws is not None:
        out.append(collect_aws(sources.aws, base))
    if sources.azure is not None:
        out.append(collect_azure(sources.azure))
    if sources.gcp is not None:
        out.append(collect_gcp(sources.gcp))
    if sources.mcp is not None:
        out.append(collect_mcp(sources.mcp, base))
    return out


def collect_aws(src: AwsSource, base: Path = Path()) -> Inventory:
    # boto3 takes ~0.3s to import; only pay for it when AWS is used.
    from shorsighted.sources.aws.collect import AwsOptions, collect

    inv = collect(
        AwsOptions(
            **src.model_dump(exclude={"no_probe", "profiles", "accounts_file"}),
            profiles=list(src.profiles) or [None],
            accounts_file=(base / src.accounts_file) if src.accounts_file else None,
        )
    )
    return _maybe_skip(inv, src.no_probe)


def collect_azure(src: AzureSource) -> Inventory:
    inv = azure.collect(azure.AzureOptions(**src.model_dump(exclude={"no_probe"})))
    return _maybe_skip(inv, src.no_probe)


def collect_gcp(src: GcpSource) -> Inventory:
    inv = gcp.collect(gcp.GcpOptions(**src.model_dump(exclude={"no_probe"})))
    return _maybe_skip(inv, src.no_probe)


def collect_mcp(src: McpSource, base: Path = Path()) -> Inventory:
    inv = mcp.collect(
        mcp.McpOptions(
            files=[base / f for f in src.files],
            project=(base / src.project) if src.project else None,
            use_defaults=src.use_defaults,
            follow_oauth=src.follow_oauth and not src.no_probe,
        )
    )
    return _maybe_skip(inv, src.no_probe)


def _maybe_skip(inv: Inventory, no_probe: bool) -> Inventory:
    if no_probe:
        inv.skip_probes()
    return inv
