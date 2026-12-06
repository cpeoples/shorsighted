"""SSD-TLS: protocol hygiene (context for the PQ verdict, not a full TLS scanner)."""

from __future__ import annotations

from shorsighted.checks.base import CheckContext, register
from shorsighted.models import Finding, KexStatus, ProbeResult, ProbeStatus, Severity
from shorsighted.probe.clienthello import WEAK_SUITES
from shorsighted.protocols import STARTTLS, service_name

CHECK_ID = "SSD-TLS"

_PLAINTEXT_FIX: dict[str, str] = {
    "smtp": (
        "Enable STARTTLS with a certificate (Postfix: smtpd_tls_security_level = may and "
        "smtpd_tls_chain_files; Exim: tls_advertise_hosts = * with tls_certificate). "
        "Consider MTA-STS or DANE so senders refuse to downgrade."
    ),
    "imap": "Enable TLS (Dovecot: ssl = yes / ssl = required) and prefer IMAPS on 993.",
    "pop3": "Enable TLS (Dovecot: ssl = yes / ssl = required) and prefer POP3S on 995.",
    "ftp": "Enable FTPS (vsftpd: ssl_enable=YES; ProFTPD: TLSEngine on), or move to SFTP.",
    "ldap": "Install a server certificate and enable StartTLS, or serve LDAPS on 636.",
    "postgres": "Set ssl = on (with ssl_cert_file/ssl_key_file) and require hostssl in pg_hba.conf.",
    "xmpp": "Enable STARTTLS and set it as required (c2s_require_encryption / starttls_required).",
    "xmpp-server": "Enable STARTTLS and require it for s2s (s2s_require_encryption).",
}


def _starttls_findings(result: ProbeResult, target: str) -> list[Finding]:
    st = result.starttls
    if st is None or st.offered is None:
        return []
    label = STARTTLS.get(st.protocol, st.protocol)
    evidence = {
        "protocol": st.protocol,
        "offered": st.offered,
        "greeting": st.greeting,
        "software": st.software,
        "capabilities": st.capabilities,
    }
    if st.offered is False:
        return [
            Finding(
                id=CHECK_ID,
                rule="tls.plaintext",
                severity=Severity.HIGH,
                target=target,
                title=f"{service_name(st.protocol)} service does not offer STARTTLS: traffic is sent in plaintext",
                detail=(
                    (st.error or "").removeprefix("starttls_not_offered: ")
                    + ". Everything on this connection, including credentials, can be read "
                    "today; post-quantum key exchange is moot until TLS is enabled."
                ),
                evidence={**evidence, "error": st.error},
                remediation=_PLAINTEXT_FIX.get(st.protocol, "Enable TLS on this service."),
            )
        ]
    return [
        Finding(
            id=CHECK_ID,
            rule="tls.starttls-offered",
            severity=Severity.INFO,
            target=target,
            title=f"STARTTLS offered ({label})",
            evidence=evidence,
            remediation="None needed.",
            passed=True,
        )
    ]


_LEGACY_TLS_FIX: dict[str, str] = {
    "postfix": (
        "Postfix allows TLS 1.0+ by default: postconf -e 'smtpd_tls_protocols = >=TLSv1.2' "
        "'smtpd_tls_mandatory_protocols = >=TLSv1.2' && postfix reload. (On port 25, "
        "very old senders then fall back to plaintext.)"
    ),
    "dovecot": "Set ssl_min_protocol = TLSv1.2 (the Dovecot 2.4 default).",
}

# Weak suite kind -> (severity, reason), least to most severe.
_WEAK: dict[str, tuple[Severity, str]] = {
    "3des": (Severity.MEDIUM, "64-bit block cipher, vulnerable to Sweet32"),
    "rc4": (Severity.HIGH, "RC4 is broken and prohibited by RFC 7465"),
    "null": (Severity.HIGH, "no encryption: traffic is readable on the wire"),
}
_WEAK_RANK = {kind: rank for rank, kind in enumerate(_WEAK)}
_STEP_DOWN = {Severity.HIGH: Severity.MEDIUM, Severity.MEDIUM: Severity.LOW}


def _weak_ciphers(ciphers: dict[str, str]) -> list[tuple[str, str, str]]:
    by_name = {name: kind for name, kind in WEAK_SUITES.values()}
    return [(ver, name, by_name[name]) for ver, name in sorted(ciphers.items()) if name in by_name]


@register(
    CHECK_ID,
    "TLS protocol hygiene",
    "STARTTLS availability, TLS 1.3 support, TLS 1.0/1.1 still enabled, and SNI handling.",
)
def check_tls(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    if result.status != ProbeStatus.OK:
        return []
    target = result.target.display
    v = result.tls_versions
    findings: list[Finding] = _starttls_findings(result, target)
    if result.starttls is not None and result.starttls.offered is False:
        return findings
    enabled = [name for name, on in (("TLS 1.0", v.tls10), ("TLS 1.1", v.tls11)) if on]
    if enabled and v.tls12 is False and v.tls13 is False:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="tls.legacy-only",
                severity=Severity.HIGH,
                target=target,
                title=f"Only deprecated protocols supported ({', '.join(enabled)}; no TLS 1.2 or 1.3)",
                detail=(
                    "Current browsers, Java 17+, Python and Go clients refuse TLS 1.0/1.1, so "
                    "they cannot connect; clients that can are using RFC 8996-deprecated protocols."
                ),
                evidence={"tls10": v.tls10, "tls11": v.tls11, "tls12": False, "tls13": False},
                remediation="Upgrade the TLS stack to one that supports TLS 1.2 and 1.3.",
            )
        )
        enabled = []  # covered above
    weak = _weak_ciphers(v.ciphers)
    # Only accepted when a client offers nothing else: legacy clients are exposed,
    # modern ones never negotiate it, so one step below the negotiated severity.
    fallback = [
        (ver, name, kind)
        for ver, name, kind in _weak_ciphers(v.weak_accepted)
        if ver not in {w[0] for w in weak}
    ]
    if weak or fallback:
        _, worst_name, worst_kind = max(weak or fallback, key=lambda w: _WEAK_RANK[w[2]])
        severity, reason = _WEAK[worst_kind]
        if not weak:
            severity = _STEP_DOWN[severity]
        verb = "negotiated" if weak else "accepted"
        detail = "; ".join(f"{ver}: {name}" for ver, name, _ in weak)
        if fallback:
            detail = "; ".join(
                filter(
                    None,
                    [
                        detail,
                        "accepted when the client offers only weak suites: "
                        + ", ".join(f"{ver}: {name}" for ver, name, _ in fallback),
                    ],
                )
            )
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="tls.weak-cipher",
                severity=severity,
                target=target,
                title=f"Weak cipher {verb}: {worst_name} ({reason})",
                detail=detail,
                evidence={"negotiated": dict(v.ciphers), "weak_accepted": dict(v.weak_accepted)},
                remediation=(
                    "Remove NULL, RC4 and 3DES suites; allow only AEAD suites "
                    "(AES-GCM, ChaCha20-Poly1305) with ECDHE."
                ),
            )
        )
    if enabled:
        software = result.starttls.software if result.starttls else None
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="tls.legacy-enabled",
                severity=Severity.MEDIUM,
                target=target,
                title=f"Deprecated protocol(s) still enabled: {', '.join(enabled)}",
                detail="TLS 1.0 and 1.1 are deprecated (RFC 8996).",
                evidence={"tls10": v.tls10, "tls11": v.tls11},
                remediation=_LEGACY_TLS_FIX.get(
                    software or "", "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3."
                ),
            )
        )
    if v.tls13 is True:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="tls.tls13",
                severity=Severity.INFO,
                target=target,
                title="TLS 1.3 supported",
                evidence={"tls13": True, "tls12": v.tls12},
                remediation="None needed.",
                passed=True,
            )
        )
    elif v.tls13 is False:
        # SSD-KEX already scores this as the reason PQ is impossible; don't count it twice.
        scored_by_kex = any(k.status == KexStatus.NO_TLS13 for k in result.kex)
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="tls.no-tls13",
                severity=Severity.INFO if scored_by_kex else Severity.HIGH,
                target=target,
                title="TLS 1.3 not supported",
                detail="Scored under SSD-KEX." if scored_by_kex else "",
                evidence={"tls13": False, "tls12": v.tls12},
                remediation="Enable TLS 1.3 (required for post-quantum hybrid key exchange).",
            )
        )
    if result.sni_required is True:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="tls.sni-required",
                severity=Severity.INFO,
                target=target,
                title="Server requires SNI (handshakes without server_name fail)",
                evidence={"sni_required": True},
                remediation="None needed for modern clients; legacy clients without SNI will fail.",
            )
        )
    return findings
