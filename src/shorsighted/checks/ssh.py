"""SSD-SSH: post-quantum key exchange and host keys on SSH servers."""

from __future__ import annotations

from shorsighted.checks.base import CheckContext, register
from shorsighted.models import (
    DeadlineCategory,
    Finding,
    ProbeResult,
    ProbeStatus,
    Severity,
    SshProbe,
)

CHECK_ID = "SSD-SSH"

# ML-KEM hybrids (FIPS 203). Names from OpenSSH 9.9+/10.x and
# draft-ietf-sshm-mlkem-hybrid-kex.
MLKEM_KEX = {
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
}
# Streamlined NTRU Prime hybrid (OpenSSH 8.5+, default 9.0-9.9). Post-quantum,
# but not a NIST standard, so it doesn't satisfy FIPS/CNSA requirements.
SNTRUP_KEX = {"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
}
WEAK_HOST_KEYS = {
    "ssh-dss": ("DSA", Severity.HIGH),
    "ssh-rsa": ("RSA with SHA-1 signatures", Severity.MEDIUM),
}
PQ_HOST_KEY_MARKERS = ("mldsa", "slhdsa", "ml-dsa", "slh-dsa")
WEAK_CIPHERS = {"3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc"}


def _sample(probes: list[SshProbe]) -> SshProbe | None:
    return next((p for p in probes if p.kex_algorithms), None)


@register(
    CHECK_ID,
    "SSH post-quantum readiness",
    "Reads the SSH server's KEXINIT to see whether ML-KEM hybrid key exchange is offered.",
)
def check_ssh(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    if result.target.protocol != "ssh" or result.status != ProbeStatus.OK:
        return []
    target = result.target.display
    sample = _sample(result.ssh)
    if sample is None:
        err = next((s.error for s in result.ssh if s.error), "no KEXINIT received")
        return [
            Finding(
                id=CHECK_ID,
                rule="ssh.inconclusive",
                severity=Severity.LOW,
                target=target,
                title="SSH probe inconclusive",
                detail=err,
                evidence={"ips": [s.ip for s in result.ssh], "error": err},
                remediation="Check that the port speaks SSH and isn't filtered; rerun with a longer --timeout.",
            )
        ]
    kex = set(sample.kex_algorithms)
    evidence: dict[str, object] = {
        "banner": sample.banner,
        "software": sample.software,
        "kex_algorithms": sample.kex_algorithms,
        "host_key_algorithms": sample.host_key_algorithms,
        "ips": [s.ip for s in result.ssh],
    }
    findings: list[Finding] = []
    mlkem = sorted(kex & MLKEM_KEX)
    sntrup = sorted(kex & SNTRUP_KEX)
    if mlkem:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.mlkem",
                severity=Severity.INFO,
                target=target,
                title=f"Post-quantum ML-KEM hybrid key exchange offered ({', '.join(mlkem)})",
                evidence=evidence,
                remediation="None needed.",
                passed=True,
            )
        )
    elif sntrup:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.sntrup-only",
                severity=Severity.LOW,
                target=target,
                title=f"Post-quantum key exchange via NTRU Prime only ({', '.join(sntrup)})",
                detail=(
                    "sntrup761x25519 protects against harvest-now, decrypt-later, but it is not a "
                    "NIST (FIPS 203) algorithm, so it won't satisfy FIPS/CNSA 2.0 requirements."
                ),
                evidence=evidence,
                applies_to=DeadlineCategory.KEX,
                remediation="Upgrade to OpenSSH 9.9+ (10.0+ makes mlkem768x25519-sha256 the default).",
            )
        )
    else:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.classical-only",
                severity=Severity.HIGH,
                target=target,
                title="No post-quantum SSH key exchange: sessions exposed to harvest-now, decrypt-later",
                evidence=evidence,
                applies_to=DeadlineCategory.KEX,
                remediation="Upgrade to OpenSSH 10.0+ or enable mlkem768x25519-sha256 in KexAlgorithms.",
            )
        )

    weak = sorted(kex & WEAK_KEX)
    if weak:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.sha1-kex",
                severity=Severity.MEDIUM,
                target=target,
                title=f"SHA-1 Diffie-Hellman key exchange still offered ({', '.join(weak)})",
                evidence={"weak_kex": weak},
                remediation="Remove SHA-1 DH groups from KexAlgorithms.",
            )
        )
    weak_ciphers = sorted(set(sample.ciphers) & WEAK_CIPHERS)
    if weak_ciphers:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.weak-cipher",
                severity=Severity.MEDIUM,
                target=target,
                title=f"Weak SSH ciphers offered ({', '.join(weak_ciphers)})",
                evidence={"weak_ciphers": weak_ciphers},
                remediation="Allow only AEAD ciphers (chacha20-poly1305, aes-gcm) and aes-ctr.",
            )
        )
    for alg, (label, severity) in WEAK_HOST_KEYS.items():
        if alg in sample.host_key_algorithms:
            findings.append(
                Finding(
                    id=CHECK_ID,
                    rule="ssh.weak-host-key",
                    severity=severity,
                    target=target,
                    title=f"Weak host key algorithm offered: {alg} ({label})",
                    evidence={"host_key_algorithms": sample.host_key_algorithms},
                    remediation=f"Remove {alg} from HostKeyAlgorithms; use ssh-ed25519 or rsa-sha2-512.",
                )
            )
    pq_hostkeys = [
        h for h in sample.host_key_algorithms if any(m in h for m in PQ_HOST_KEY_MARKERS)
    ]
    classical = [h for h in sample.host_key_algorithms if h not in pq_hostkeys]
    if pq_hostkeys:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.pq-host-key",
                severity=Severity.INFO,
                target=target,
                title=f"Post-quantum host key offered ({', '.join(pq_hostkeys)})",
                evidence={"host_key_algorithms": sample.host_key_algorithms},
                remediation="None needed.",
                passed=True,
            )
        )
    elif classical:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.classical-host-keys",
                severity=Severity.INFO,
                target=target,
                title="Quantum-vulnerable SSH host keys only",
                detail="All offered host key algorithms are RSA/ECDSA/EdDSA.",
                evidence={"host_key_algorithms": sample.host_key_algorithms},
                applies_to=DeadlineCategory.SIGNATURE_ALGO,
                remediation="Plan for ML-DSA hybrid host keys (e.g. OpenSSH's ssh-mldsa44-ed25519) once your clients support them.",
            )
        )
    kex_sets = {tuple(s.kex_algorithms) for s in result.ssh if s.kex_algorithms}
    if len(kex_sets) > 1:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="ssh.inconsistent",
                severity=Severity.MEDIUM,
                target=target,
                title="Inconsistent SSH key exchange across IPs",
                evidence={s.ip: s.kex_algorithms for s in result.ssh},
                remediation="Apply the same sshd configuration on every node behind this name.",
            )
        )
    return findings
