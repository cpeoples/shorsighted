"""SSD-KEX: post-quantum key exchange (harvest-now, decrypt-later)."""

from __future__ import annotations

from shorsighted.checks.base import CheckContext, register
from shorsighted.models import (
    DeadlineCategory,
    Finding,
    KexStatus,
    ProbeResult,
    ProbeStatus,
    Severity,
)
from shorsighted.probe.groups import SECP256R1

CHECK_ID = "SSD-KEX"

_VERDICTS: dict[KexStatus, tuple[Severity, str, str]] = {
    KexStatus.PQ_HYBRID: (
        Severity.INFO,
        "Post-quantum hybrid key exchange negotiated ({group})",
        "None needed.",
    ),
    KexStatus.LEGACY_DRAFT_PQ: (
        Severity.MEDIUM,
        "Legacy draft PQ key exchange only ({group}); upgrade to X25519MLKEM768",
        "Upgrade the TLS stack so it negotiates X25519MLKEM768 (codepoint 0x11EC); "
        "X25519Kyber768Draft00 is obsolete and being removed from clients.",
    ),
    KexStatus.CLASSICAL_ONLY: (
        Severity.HIGH,
        "No post-quantum key exchange: traffic is exposed to harvest-now, decrypt-later",
        "Enable X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls, or a PQ "
        "load balancer/CDN policy).",
    ),
    KexStatus.NO_TLS13: (
        Severity.HIGH,
        "TLS 1.3 not supported, so post-quantum hybrids cannot be negotiated",
        "Enable TLS 1.3, then X25519MLKEM768.",
    ),
}

# Where the PQ switch lives for the usual daemons behind each STARTTLS protocol.
_POSTFIX_FIX = "postconf -e 'tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1'"
_DOVECOT_HINT = (
    " Dovecot 2.4 with OpenSSL 3.5+ negotiates X25519MLKEM768 by default (verified) "
    "unless ssl_curve_list pins classical groups; empty it or add X25519MLKEM768."
)
_PROTOCOL_HINTS: dict[str, str] = {
    "smtp": (
        " Postfix 3.11+ offers X25519MLKEM768 by default on OpenSSL 3.5+; 3.10 and "
        f"older (verified on 3.10) stay classical. Run {_POSTFIX_FIX}. "
        "Other MTAs: make sure the configured group/curve list includes X25519MLKEM768."
    ),
    "imap": _DOVECOT_HINT,
    "pop3": _DOVECOT_HINT,
    "postgres": (
        " PostgreSQL 18+ (verified on 19): its default ssl_groups (X25519:prime256v1) "
        "has no ML-KEM, so set ssl_groups = 'X25519MLKEM768:X25519:prime256v1' "
        "(OpenSSL 3.5+). PostgreSQL 17 and older accept a single EC curve in "
        "ssl_ecdh_curve and cannot negotiate ML-KEM (a group list there stops the "
        "server starting): upgrade to 18+."
    ),
    "ldap": (
        " OpenLDAP on OpenSSL 3.5+ negotiates X25519MLKEM768 by default (verified on "
        "2.6), so a classical result means TLSECName / olcTLSECName pins classical "
        "groups (add X25519MLKEM768 first or remove it) or OpenSSL is older than 3.5."
    ),
}
# Keyed on the product detected from the greeting; wins over the protocol hint.
_SOFTWARE_HINTS: dict[str, str] = {
    "postfix": (
        " Detected Postfix. 3.11+ defaults tls_eecdh_auto_curves to "
        "?X25519MLKEM768:DEFAULT (verified on 3.11), so a classical result means the "
        "setting was overridden or OpenSSL is older than 3.5. 3.10 and older default "
        "to classical groups only. Fix: "
        f"{_POSTFIX_FIX} and "
        "postfix reload (needs OpenSSL 3.5+)."
    ),
    "exim": (
        " Detected Exim: build against OpenSSL 3.5+ and check tls_eccurve does not pin "
        "a classical curve."
    ),
    "dovecot": (
        " Detected Dovecot: 2.4 with OpenSSL 3.5+ negotiates X25519MLKEM768 by default "
        "(verified), so a classical result means ssl_curve_list pins classical groups "
        "or OpenSSL is older than 3.5."
    ),
    "sendmail": " Detected Sendmail: rebuild against OpenSSL 3.5+ (default groups include it).",
    "microsoft-exchange": (
        " Detected Microsoft Exchange: TLS is provided by Windows SChannel. On Windows "
        "Server 2025 with KB5099536 (July 2026) or later, enable it with "
        "Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0 (or the ECC Curve Order "
        "Group Policy) and reboot; ML-KEM groups are off by default. Older Windows "
        "Server releases have no ML-KEM: front the service with a PQ-capable TLS proxy."
    ),
    "google": " Detected a Google-operated service: Google manages its TLS configuration.",
    "vsftpd": " Detected vsftpd: rebuild against OpenSSL 3.5+.",
    "proftpd": " Detected ProFTPD: use OpenSSL 3.5+ and check TLSECDHCurve does not pin a curve.",
}


def _remediation(status: KexStatus, result: ProbeResult, base: str) -> str:
    if status not in (KexStatus.CLASSICAL_ONLY, KexStatus.LEGACY_DRAFT_PQ):
        return base
    software = result.starttls.software if result.starttls else None
    if software and software in _SOFTWARE_HINTS:
        return base + _SOFTWARE_HINTS[software]
    return base + _PROTOCOL_HINTS.get(result.target.protocol, "")


@register(
    CHECK_ID,
    "Post-quantum key exchange",
    "Raw ClientHello probe of every resolved IP to see whether X25519MLKEM768 is negotiated.",
)
def check_kex(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    if result.status != ProbeStatus.OK or not result.kex:
        return []
    target = result.target.display
    findings: list[Finding] = []

    by_status: dict[KexStatus, list[str]] = {}
    for k in result.kex:
        by_status.setdefault(k.status, []).append(k.ip)
    inconsistent = len({s for s in by_status if s != KexStatus.ERROR}) > 1

    for status, ips in by_status.items():
        sample = next(k for k in result.kex if k.status == status)
        evidence: dict[str, object] = {
            "status": status.value,
            "ips": ips,
            "selected_group": sample.group_name,
            "selected_group_code": f"0x{sample.selected_group:04x}"
            if sample.selected_group is not None
            else None,
            "tls_version": sample.tls_version,
            "hello_retry": sample.hello_retry,
            "tls13": status != KexStatus.NO_TLS13,
            "attempts": sample.attempts,
        }
        if status == KexStatus.ERROR:
            errors = [k for k in result.kex if k.status == KexStatus.ERROR]
            local_unreachable = all(k.error_kind == "unreachable" for k in errors)
            have_verdict = any(s != KexStatus.ERROR for s in by_status)
            if local_unreachable and have_verdict:
                v6 = all(":" in ip for ip in ips)
                findings.append(
                    Finding(
                        id=CHECK_ID,
                        rule="kex.unreachable-ips",
                        severity=Severity.INFO,
                        target=target,
                        title=f"{len(ips)} {'IPv6 ' if v6 else ''}address(es) unreachable from this host",
                        detail="No route from the scanning machine; the verdict above comes from the reachable IPs.",
                        evidence={**evidence, "error": sample.error},
                        remediation=(
                            "Scan from a host with IPv6 connectivity, or pass --ipv4-only."
                            if v6
                            else "Check routing/firewalls between the scanner and these IPs."
                        ),
                    )
                )
                continue
            findings.append(
                Finding(
                    id=CHECK_ID,
                    rule="kex.inconclusive",
                    severity=Severity.MEDIUM if sample.tls_version else Severity.LOW,
                    target=target,
                    title=f"Key exchange probe inconclusive on {len(ips)} IP(s)",
                    detail=sample.error or "",
                    evidence={**evidence, "error": sample.error},
                    remediation=(
                        "Check for firewalls or middleboxes dropping large (PQ) ClientHellos; "
                        "rerun with a longer --timeout."
                    ),
                )
            )
            continue
        severity, title, remediation = _VERDICTS[status]
        detail = f"Observed on {len(ips)} of {len(result.kex)} resolved IP(s)."
        if sample.error:  # how a verdict was reached despite an odd response
            detail += f" {sample.error[0].upper()}{sample.error[1:]}."
            evidence["note"] = sample.error
        findings.append(
            Finding(
                id=CHECK_ID,
                rule=f"kex.{status.value.replace('_', '-')}",
                severity=severity,
                target=target,
                title=title.format(group=sample.group_name),
                detail=detail,
                evidence=evidence,
                applies_to=None if status == KexStatus.PQ_HYBRID else DeadlineCategory.KEX,
                remediation=_remediation(status, result, remediation),
                passed=status == KexStatus.PQ_HYBRID,
            )
        )

    p256 = [
        k.ip
        for k in result.kex
        if k.status in (KexStatus.CLASSICAL_ONLY, KexStatus.NO_TLS13)
        and k.selected_group == SECP256R1.code
    ]
    if p256:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="kex.p256-fallback",
                severity=Severity.INFO,
                # Context, not a verdict: no published attack or official
                # statement names P-256 as weakened (see the catalog entry).
                max_severity=Severity.INFO,
                target=target,
                title="Classical key exchange uses P-256 (secp256r1)",
                detail=(
                    "Offered post-quantum hybrids, X25519, P-256 and P-384, the server picked "
                    "P-256. NSA's December "
                    "2026 advisory leaves P-256 out of its approved curves, and Firefox now "
                    "prefers P-384 over X25519 and P-256 when post-quantum key exchange is "
                    "unavailable. Reports that P-256 is weakened are unconfirmed; this does "
                    "not affect the grade."
                ),
                evidence={"selected_group": SECP256R1.name, "ips": p256},
                remediation=(
                    "Enable X25519MLKEM768 first; for the classical fallback, prefer "
                    "secp384r1 ahead of X25519 and P-256."
                ),
            )
        )

    if inconsistent:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="kex.inconsistent",
                severity=Severity.MEDIUM,
                target=target,
                title="Inconsistent key exchange across IPs (load balancer / CDN nodes differ)",
                evidence={s.value: ips for s, ips in by_status.items()},
                remediation="Roll the PQ-capable TLS configuration out to every node behind this name.",
            )
        )
    return findings
