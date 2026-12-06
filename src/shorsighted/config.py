"""shorsighted.yaml loader and flag > config > default precedence."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from shorsighted.sources import aws, azure, gcp
from shorsighted.sources.errors import SourceError
from shorsighted.sources.files import Parsed, parse_structured, read_text


class ConfigError(Exception):
    """Invalid configuration (exit code 2)."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Defaults(_Strict):
    ports: list[int] | None = None
    timeout: float | None = None
    concurrency: int | None = None
    per_host: int | None = None
    rate: float | None = None
    format: str | None = None
    fail_on: str | None = None
    trust_store: str | None = None
    ca_bundle: str | None = None
    resolver: str | None = None
    expiry_warn_days: int | None = None
    deadlines: str | None = None
    remediations: str | None = None


class _Source(_Strict):
    """Fields shared by every source. ``no_probe`` applies to that source's targets only."""

    no_probe: bool = False


class _CloudSource(_Source):
    """Field names match the collector's options dataclass, so configured.py passes them through."""

    KNOWN_SERVICES: ClassVar[tuple[str, ...]] = ()

    services: list[str] = Field(default_factory=list)  # default: all
    include_private: bool = False

    @field_validator("services")
    @classmethod
    def _known_services(cls, v: list[str]) -> list[str]:
        unknown = sorted(set(v) - set(cls.KNOWN_SERVICES))
        if unknown:
            raise ValueError(
                f"unknown service(s) {', '.join(unknown)} "
                f"(expected {', '.join(cls.KNOWN_SERVICES)})"
            )
        return v


class AwsSource(_CloudSource):
    KNOWN_SERVICES = aws.ALL_SERVICES

    profiles: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)  # default / "all": every enabled region
    assume_role: str | None = None
    accounts_file: str | None = None  # relative to the config file

    @field_validator("regions")
    @classmethod
    def _region_names(cls, v: list[str]) -> list[str]:
        bad = [r for r in v if r != "all" and not aws.REGION_RE.match(r)]
        if bad:
            raise ValueError(f"invalid region name(s) {', '.join(map(repr, bad))}")
        return v

    @field_validator("assume_role")
    @classmethod
    def _role_arn(cls, v: str | None) -> str | None:
        if v is not None and not aws.ROLE_ARN_RE.match(v):
            raise ValueError(f"invalid role ARN {v!r}")
        return v


class AzureSource(_CloudSource):
    KNOWN_SERVICES = azure.ALL_SERVICES

    subscriptions: list[str] = Field(default_factory=list)  # default: all visible


class GcpSource(_CloudSource):
    KNOWN_SERVICES = gcp.ALL_SERVICES

    projects: list[str] = Field(default_factory=list)  # default: all visible


class McpSource(_Source):
    files: list[str] = Field(default_factory=list)  # relative to the config file
    project: str | None = None  # relative to the config file
    use_defaults: bool = True  # also read the user-level client configs
    follow_oauth: bool = True


class Sources(_Strict):
    aws: AwsSource | None = None
    azure: AzureSource | None = None
    gcp: GcpSource | None = None
    mcp: McpSource | None = None


class ShorSightedConfig(_Strict):
    defaults: Defaults = Field(default_factory=Defaults)
    targets: list[Any] = Field(default_factory=list)
    groups: dict[str, Any] = Field(default_factory=dict)
    sources: Sources = Field(default_factory=Sources)


def load_config(path: Path) -> tuple[ShorSightedConfig, Parsed]:
    try:
        text = read_text(path)
    except SourceError as exc:
        raise ConfigError(str(exc)) from exc
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path.name}: invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path.name}: top level must be a mapping")
    try:
        cfg = ShorSightedConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"{path.name}: {exc}") from exc
    # Like group files and source paths, default file paths are relative to the config.
    d = cfg.defaults
    for name in ("ca_bundle", "deadlines", "remediations"):
        if (value := getattr(d, name)) is not None:
            setattr(d, name, str(path.parent / value))
    try:
        parsed = parse_structured(
            {"targets": cfg.targets, "groups": cfg.groups},
            path.name,
            path.parent,
            source="config",
            _including=frozenset({path.resolve()}),
        )
    except SourceError as exc:
        raise ConfigError(str(exc)) from exc
    return cfg, parsed


def pick(flag: Any, config_value: Any, default: Any) -> Any:
    """Flag beats config, config beats the built-in default."""
    if flag is not None:
        return flag
    if config_value is not None:
        return config_value
    return default
