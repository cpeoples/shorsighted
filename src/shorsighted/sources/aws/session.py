"""AWS sessions: profiles, regions, assume-role, accounts file, and the read-only guard.

Every client ShorSighted creates goes through :func:`client`, which installs a
``before-call`` hook that refuses any operation that isn't Describe*/List*/Get*
(plus sts:AssumeRole/GetCallerIdentity to obtain credentials).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import boto3
import yaml
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from shorsighted.sources.aws import REGION_RE, ROLE_ARN_RE
from shorsighted.sources.errors import SourceError
from shorsighted.sources.files import read_text

READ_ONLY_PREFIXES = ("Describe", "List", "Get")
ALLOWED_EXTRA = {"AssumeRole", "GetCallerIdentity"}
BOTO_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10}, user_agent_extra="shorsighted"
)

ACCESS_DENIED = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnrecognizedClientException",
    "AuthorizationError",
    "InvalidClientTokenId",
    "OptInRequired",
    "SubscriptionRequiredException",
}


class ReadOnlyViolation(RuntimeError):
    pass


def is_read_only(operation: str) -> bool:
    return operation.startswith(READ_ONLY_PREFIXES) or operation in ALLOWED_EXTRA


def _guard(model: Any = None, **_: Any) -> None:
    name = getattr(model, "name", "")
    if not is_read_only(name):
        raise ReadOnlyViolation(f"refusing non-read-only AWS call {name!r}")


@dataclass
class Account:
    session: boto3.session.Session
    label: str  # profile / account id / role name, for provenance
    account_id: str | None = None
    regions: list[str] = field(default_factory=list)


def tags(acct: Account, service: str, region: str | None = None) -> list[str]:
    """RawInput tags, same shape as the Azure/GCP ones: account scope, region, service."""
    out = [f"aws:account:{acct.account_id or acct.label}"]
    if region:
        out.append(f"aws:region:{region}")
    return [*out, f"aws:{service}"]


def client(session: boto3.session.Session, service: str, region: str | None = None) -> Any:
    c = session.client(service, region_name=region, config=BOTO_CONFIG)  # type: ignore[call-overload]
    c.meta.events.register("before-call.*.*", _guard)
    return c


def partition(session: boto3.session.Session, region: str) -> str:
    """ARN partition for a region: aws, aws-us-gov (GovCloud), aws-cn (China), ..."""
    try:
        return str(session.get_partition_for_region(region))
    except Exception:  # unknown region names, old botocore
        if region.startswith("us-gov-"):
            return "aws-us-gov"
        if region.startswith("cn-"):
            return "aws-cn"
        return "aws"


def _assume(
    base: boto3.session.Session, role_arn: str, external_id: str | None = None
) -> boto3.session.Session:
    sts = client(base, "sts")
    kw: dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": "shorsighted-readonly",
        "DurationSeconds": 3600,
    }
    if external_id:
        kw["ExternalId"] = external_id
    creds = sts.assume_role(**kw)["Credentials"]
    return boto3.session.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=base.region_name,
    )


def _account_id(session: boto3.session.Session) -> str | None:
    try:
        return str(client(session, "sts").get_caller_identity()["Account"])
    except (ClientError, BotoCoreError):
        return None


def load_accounts_file(path: Path) -> list[dict[str, Any]]:
    try:
        data = yaml.safe_load(read_text(path)) or []
    except yaml.YAMLError as exc:
        raise SourceError(f"{path}: invalid YAML: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("accounts", [])
    if not isinstance(data, list):
        raise SourceError(f"{path}: expected a list of accounts")
    out: list[dict[str, Any]] = []
    for i, item in enumerate(data, start=1):
        if isinstance(item, str):
            item = {"role_arn": item}
        if not isinstance(item, dict) or not (item.get("role_arn") or item.get("profile")):
            raise SourceError(f"{path}: account #{i} needs role_arn or profile")
        if item.get("role_arn") and not ROLE_ARN_RE.match(str(item["role_arn"])):
            raise SourceError(f"{path}: account #{i}: invalid role ARN {item['role_arn']!r}")
        regions = item.get("regions") or []
        if not isinstance(regions, list) or not all(
            isinstance(r, str) and (r == "all" or REGION_RE.match(r)) for r in regions
        ):
            raise SourceError(f"{path}: account #{i}: regions must be a list of region names")
        out.append(item)
    return out


SessionFactory = Callable[[str | None], boto3.session.Session]


def default_factory(profile: str | None) -> boto3.session.Session:
    return boto3.session.Session(profile_name=profile) if profile else boto3.session.Session()


def accounts(
    profiles: list[str | None],
    assume_role: str | None = None,
    accounts_file: Path | None = None,
    factory: SessionFactory = default_factory,
    on_error: Callable[[str, ClientError | BotoCoreError], None] | None = None,
) -> Iterator[Account]:
    """Yield one Account per profile (and per accounts-file entry).

    A failed AssumeRole for an accounts-file entry goes to ``on_error`` (label,
    exception) and the other entries still run, the way one inaccessible Azure
    subscription or GCP project doesn't stop the rest. Without ``on_error``, or
    for --profile / --assume-role, the error propagates.
    """
    for profile in profiles or [None]:
        base = factory(profile)
        if assume_role:
            sess = _assume(base, assume_role)
            match = ROLE_ARN_RE.match(assume_role)
            yield Account(
                sess,
                f"{profile or 'default'}->{assume_role.rsplit('/', 1)[-1]}",
                match.group(1) if match else _account_id(sess),
            )
        else:
            yield Account(base, profile or "default", _account_id(base))
    if accounts_file:
        for item in load_accounts_file(accounts_file):
            role = item.get("role_arn")
            label = item.get("name") or (role or item.get("profile") or "account")
            try:
                base = factory(item.get("profile"))
                sess = _assume(base, role, item.get("external_id")) if role else base
            except (ClientError, BotoCoreError) as exc:
                if on_error is None:
                    raise
                on_error(label, exc)
                continue
            m = ROLE_ARN_RE.match(role) if role else None
            yield Account(
                sess,
                label,
                m.group(1) if m else _account_id(sess),
                list(item.get("regions") or []),
            )


def error_code(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "ClientError"))
    return type(exc).__name__
