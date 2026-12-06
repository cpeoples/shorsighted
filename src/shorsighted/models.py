"""Data models for a scan.

RawInput -> Target -> ProbeResult -> Finding -> ScoredFinding -> Report
"""

from __future__ import annotations

import datetime as dt
import re
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from shorsighted.protocols import IMPLICIT_TLS_LABEL, is_starttls, service_name

SCHEMA_VERSION = 1


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    def bump(self, steps: int, cap: Severity | None = None) -> Severity:
        idx = min(self.rank + max(steps, 0), len(_SEVERITY_ORDER) - 1)
        out = _SEVERITY_ORDER[idx]
        if cap is not None and out.rank > cap.rank:
            return self if self.rank > cap.rank else cap
        return out

    @classmethod
    def max(cls, *items: Severity) -> Severity:
        return max(items, key=lambda s: s.rank)


_SEVERITY_ORDER: list[Severity] = [
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]


class DeadlineCategory(StrEnum):
    LEAF_LIFETIME = "leaf_lifetime"
    CA_KEY_ALGO = "ca_key_algo"
    KEX = "kex"
    SIGNATURE_ALGO = "signature_algo"
    POLICY = "policy"


class DeadlineKind(StrEnum):
    DEADLINE = "deadline"  # something breaks or becomes non-compliant on this date
    MILESTONE = "milestone"  # a vendor/program roadmap target; listed, never scored
    ANNOUNCEMENT = "announcement"


class Deadline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    org: str
    title: str = ""
    date: dt.date
    kind: DeadlineKind = DeadlineKind.DEADLINE
    applies_to: DeadlineCategory
    rule: dict[str, Any] = Field(default_factory=dict)
    severity_before: Severity = Severity.LOW
    severity_after: Severity = Severity.HIGH
    source_url: str | None = None
    verified: bool = False
    notes: str = ""

    @property
    def label(self) -> str:
        return self.id if self.verified else f"{self.id} (unverified)"


class Provenance(BaseModel):
    """Where a target came from (argument, file line, AWS record...)."""

    model_config = ConfigDict(frozen=True)

    source: str  # "arg", "file", "stdin", "config", "aws:route53", "aws:elbv2", ...
    detail: str = ""  # file:line, zone/record, resource ARN, ...


class RawInput(BaseModel):
    value: str
    source: str = "arg"
    location: str = ""  # e.g. "targets.txt:12"
    port: int | None = None
    protocol: str | None = None
    sni: str | None = None
    tags: list[str] = Field(default_factory=list)
    owner: str | None = None
    probe_skipped: str | None = None
    resource: str | None = None


class Target(BaseModel):
    host: str
    port: int = 443
    # tls | ssh | a STARTTLS protocol (smtp imap pop3 ftp ldap postgres xmpp xmpp-server)
    # | mail / mx (discovery placeholders, expanded before probing)
    protocol: str = "tls"
    sni: str | None = None
    tags: list[str] = Field(default_factory=list)
    owner: str | None = None
    provenance: list[Provenance] = Field(default_factory=list)
    probe_skipped: str | None = None  # e.g. "internal"
    resources: list[str] = Field(default_factory=list)

    @property
    def key(self) -> tuple[str, int, str]:
        if self.protocol == "ssh":
            return (self.host, self.port, "ssh")
        name = self.sni or self.host
        if self.protocol != "tls":
            return (self.host, self.port, f"{self.protocol}:{name}")
        return (self.host, self.port, name)

    @property
    def server_name(self) -> str:
        return self.sni or self.host

    @property
    def starttls(self) -> str | None:
        return self.protocol if is_starttls(self.protocol) else None

    @property
    def is_web(self) -> bool:
        """HTTPS-style endpoint, where browser root-program rules apply."""
        return self.protocol == "tls" and self.port not in IMPLICIT_TLS_LABEL

    @property
    def protocol_label(self) -> str:
        return service_name(self.protocol, self.port)

    @property
    def display(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        base = f"{host}:{self.port}"
        if self.protocol != "tls":
            base = f"{self.protocol}://{base}"
        elif self.port in IMPLICIT_TLS_LABEL:
            base = f"{IMPLICIT_TLS_LABEL[self.port]}://{base}"
        if self.sni and self.sni != self.host:
            base += f" (sni={self.sni})"
        return base


class KexStatus(StrEnum):
    PQ_HYBRID = "pq_hybrid"
    LEGACY_DRAFT_PQ = "legacy_draft_pq"
    CLASSICAL_ONLY = "classical_only"
    NO_TLS13 = "no_tls13"
    ERROR = "error"


class ProbeStatus(StrEnum):
    OK = "ok"
    DNS_ERROR = "dns_error"
    TLS_ERROR = "tls_error"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


# Network failure kinds raised by the probes (NetError.kind).
NetErrorKind = Literal[
    "timeout",
    "refused",
    "reset",
    "unreachable",
    "closed",
    "starttls_not_offered",
    "starttls_rejected",
    "starttls_protocol",
    "starttls_closed",
]


class KexProbe(BaseModel):
    """Result of the raw ClientHello probe against one IP."""

    ip: str
    status: KexStatus
    selected_group: int | None = None
    group_name: str | None = None
    tls_version: str | None = None
    hello_retry: bool = False
    alert: str | None = None
    error: str | None = None
    error_kind: NetErrorKind | None = None
    attempts: list[dict[str, Any]] = Field(default_factory=list)
    # Only set when STARTTLS failed before TLS started (e.g. not offered).
    starttls_greeting: str | None = None
    starttls_capabilities: list[str] = Field(default_factory=list)


class SshProbe(BaseModel):
    """Result of reading an SSH server's banner and KEXINIT on one IP."""

    ip: str
    banner: str | None = None
    software: str | None = None
    kex_algorithms: list[str] = Field(default_factory=list)
    host_key_algorithms: list[str] = Field(default_factory=list)
    ciphers: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    error: str | None = None
    error_kind: NetErrorKind | None = None


class CertInfo(BaseModel):
    position: str  # leaf | intermediate | root
    subject: str
    issuer: str
    serial: str
    sha256: str
    key_type: str  # rsa | ec | ed25519 | ed448 | ml-dsa | slh-dsa | unknown
    key_size: int | None = None
    curve: str | None = None
    key_oid: str | None = None
    signature_algorithm: str
    signature_oid: str
    signature_hash: str | None = None
    ski: str | None = None
    aki: str | None = None
    not_before: dt.datetime
    not_after: dt.datetime
    is_ca: bool = False
    self_signed: bool = False
    san: list[str] = Field(default_factory=list)
    from_trust_store: bool = False

    @property
    def validity_days(self) -> float:
        return (self.not_after - self.not_before).total_seconds() / 86400.0


class TlsVersionSupport(BaseModel):
    tls13: bool | None = None
    tls12: bool | None = None
    tls11: bool | None = None
    tls10: bool | None = None
    # Cipher suite the server chose per pre-1.3 version ("TLSv1.2": "ECDHE-RSA-RC4-SHA").
    ciphers: dict[str, str] = Field(default_factory=dict)
    # Weak suite the server accepts when a client offers nothing else, per version.
    weak_accepted: dict[str, str] = Field(default_factory=dict)


class StartTlsInfo(BaseModel):
    """What the plaintext side of a STARTTLS service said before the upgrade."""

    protocol: str
    offered: bool | None = None  # False: the service only speaks plaintext
    greeting: str | None = None
    software: str | None = None  # best-effort, from the greeting (postfix, dovecot, ...)
    capabilities: list[str] = Field(default_factory=list)
    error: str | None = None


class ChainObservation(BaseModel):
    ip: str
    leaf_sha256: str | None = None
    leaf_not_after: dt.datetime | None = None
    served: int = 0
    verified: bool | None = None
    verify_error: str | None = None
    error: str | None = None


class ProbeResult(BaseModel):
    target: Target
    status: ProbeStatus = ProbeStatus.OK
    error: str | None = None
    ips: list[str] = Field(default_factory=list)
    kex: list[KexProbe] = Field(default_factory=list)
    ssh: list[SshProbe] = Field(default_factory=list)
    chain: list[CertInfo] = Field(default_factory=list)
    chain_error: str | None = None
    # How the chain was obtained: "tls" (Python ssl handshake) or "raw_tls12"
    # (read from a plaintext TLS <= 1.2 Certificate message, for servers that
    # the ssl module refuses).
    chain_source: str | None = None
    chain_verified: bool | None = None
    # True when the chain leads to a root in the trust store (even if it then
    # fails on expiry or hostname); False for self-signed / private-CA chains.
    chain_anchored: bool | None = None
    verify_error: str | None = None
    hostname_match: bool | None = None
    tls_versions: TlsVersionSupport = Field(default_factory=TlsVersionSupport)
    sni_required: bool | None = None
    starttls: StartTlsInfo | None = None
    trust_store: str = "bundled"
    duration_ms: float = 0.0
    # The chain above comes from ips[0]; these are the other addresses
    # (load-balancer nodes often differ: one serving a stale or leaf-only chain).
    other_chains: list[ChainObservation] = Field(default_factory=list)


class Finding(BaseModel):
    id: str  # check id, e.g. SSD-KEX
    # Stable id of the specific condition within the check (e.g. kex.classical-only).
    # Keys the remediation catalog and user overrides; never changes with wording.
    rule: str | None = None
    severity: Severity
    target: str
    title: str
    detail: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    deadline_id: str | None = None
    applies_to: DeadlineCategory | None = None
    remediation: str
    passed: bool = False
    # Deadline escalation never raises the severity above this (e.g. a distrust
    # date that the deployed certificate expires before).
    max_severity: Severity | None = None
    tags: list[str] = Field(default_factory=list)
    owner: str | None = None


class ScoredFinding(Finding):
    base_severity: Severity
    deadline_date: dt.date | None = None
    days_until: int | None = None
    deadline_verified: bool | None = None
    deadline_source_url: str | None = None
    runbook: str | None = None  # from a --remediations override


class TargetSummary(BaseModel):
    target: str
    status: str  # pass | fail | error | timeout | skipped
    grade: str  # A-F or "-"
    counts: dict[str, int] = Field(default_factory=dict)
    nearest_deadline: str | None = None
    nearest_deadline_date: dt.date | None = None
    nearest_deadline_days: int | None = None
    tags: list[str] = Field(default_factory=list)
    owner: str | None = None
    duration_ms: float = 0.0
    error: str | None = None


# --- Remediation catalog entries (data/remediations.yaml) ---


class Kind(StrEnum):
    FIX = "fix"  # the service owner should change something
    PLAN = "plan"  # no action yet; track it
    NOTE = "note"  # about the scan or context, not a change to the target
    PASS = "pass"  # noqa: S105 - a finding kind, not a password


_HTTP_URL = re.compile(r"https?://[^\s<>\"'`]+$")


def check_urls(urls: list[str]) -> list[str]:
    bad = [u for u in urls if not _HTTP_URL.match(u)]
    if bad:
        raise ValueError(f"not an http(s) URL: {', '.join(bad)}")
    return urls


class Remediation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Kind
    title: str
    why: str = ""
    steps: tuple[str, ...] = ()
    snippets: dict[str, str] = Field(default_factory=dict)
    references: tuple[str, ...] = ()
    # Set by user overrides only.
    remediation: str | None = None  # replaces the finding's own fix text
    runbook: str | None = None

    @field_validator("references")
    @classmethod
    def _refs(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(check_urls(list(v)))

    @field_validator("runbook")
    @classmethod
    def _runbook(cls, v: str | None) -> str | None:
        if v is not None:
            check_urls([v])
        return v


# Keys of Report.totals, in display order.
TOTAL_KEYS = ("pass", "fail", "error", "timeout", "skipped")


class Report(BaseModel):
    schema_version: int = SCHEMA_VERSION
    tool_version: str
    generated_at: dt.datetime
    trust_store: str = "bundled"
    deadlines_source: list[str] = Field(default_factory=list)
    targets: list[TargetSummary] = Field(default_factory=list)
    findings: list[ScoredFinding] = Field(default_factory=list)
    totals: dict[str, int] = Field(default_factory=dict)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    slowest: list[dict[str, Any]] = Field(default_factory=list)
    dns_failures: list[str] = Field(default_factory=list)
    tls_failures: list[str] = Field(default_factory=list)
    probes: list[ProbeResult] = Field(default_factory=list)
    # How-to guidance (bundled catalog + --remediations overrides) for every
    # non-passing rule in this report, keyed by Finding.rule.
    remediations: dict[str, Remediation] = Field(default_factory=dict)
