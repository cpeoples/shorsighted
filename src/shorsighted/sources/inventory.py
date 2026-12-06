"""What a cloud or config source found: probe targets plus configuration facts."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from shorsighted.models import RawInput


class Fact(BaseModel):
    """One configuration fact about one resource, evaluated by a config check without network I/O."""

    kind: str  # namespaced by source: elbv2_listener, azure_appgw, gcp_ssl_policy, mcp_remote, ...
    account: str | None = None  # AWS account, Azure subscription or GCP project
    region: str | None = None
    resource: str  # ARN, resource id, or client:server for MCP
    name: str = ""
    internal: bool = False
    data: dict[str, Any] = Field(default_factory=dict)


class Inventory(BaseModel):
    inputs: list[RawInput] = Field(default_factory=list)
    facts: list[Fact] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    # What was inventoried (e.g. AWS account -> regions), so a skipped region reads as skipped, not empty.
    scope: dict[str, list[str]] = Field(default_factory=dict)

    def extend(self, other: Inventory) -> None:
        self.inputs += other.inputs
        self.facts += other.facts
        self.warnings += other.warnings
        for key, items in other.scope.items():
            mine = self.scope.setdefault(key, [])
            mine += [i for i in items if i not in mine]

    def skip_probes(self, reason: str = "no_probe") -> None:
        for raw in self.inputs:
            raw.probe_skipped = raw.probe_skipped or reason
