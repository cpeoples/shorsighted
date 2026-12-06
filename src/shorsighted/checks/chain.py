"""SSD-CHAIN: certificate chain algorithms."""

from __future__ import annotations

import datetime as dt
from typing import Any

from shorsighted.checks.base import CheckContext, register
from shorsighted.checks.lifetime import hostname_matches
from shorsighted.engine.deadlines import issuance_cutoffs
from shorsighted.models import (
    CertInfo,
    Deadline,
    DeadlineCategory,
    Finding,
    ProbeResult,
    Severity,
)
from shorsighted.probe.certinfo import PQ_SIGNATURE_OIDS

CHECK_ID = "SSD-CHAIN"

QUANTUM_VULNERABLE = {"rsa", "ec", "ed25519", "ed448", "dsa"}
PQ_KEYS = {"ml-dsa", "slh-dsa"}
# Minimum RSA modulus for public TLS (CA/B Forum BR 6.1.5); also applied to ACM key algorithms.
MIN_RSA_BITS = 2048

# TODO(MTC): detect Merkle Tree Certificates once the wire format settles
# (https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/). MTCs are
# negotiated in TLS rather than sent as an X.509 chain, so detection belongs in the probe.


def describe_key(c: CertInfo) -> str:
    if c.key_type == "rsa":
        return f"RSA-{c.key_size}"
    if c.key_type == "ec":
        return f"ECDSA {c.curve}"
    if c.key_type in PQ_KEYS:
        return c.curve or c.key_type.upper()
    return c.key_type.upper()


def _cert_evidence(c: CertInfo) -> dict[str, object]:
    return {
        "position": c.position,
        "subject": c.subject,
        "issuer": c.issuer,
        "key": describe_key(c),
        "key_type": c.key_type,
        "curve": c.curve,
        "key_size": c.key_size,
        "signature_algorithm": c.signature_algorithm,
        "sha256": c.sha256,
        "ski": c.ski,
        "aki": c.aki,
        "not_after": c.not_after.isoformat(),
        "from_trust_store": c.from_trust_store,
    }


def _is_ca_cert(c: CertInfo) -> bool:
    return c.position != "leaf" or c.is_ca


@register(
    CHECK_ID,
    "Certificate chain algorithms",
    "Flags CA keys facing distrust deadlines, weak keys, SHA-1, and quantum-vulnerable signatures.",
)
def check_chain(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    target = result.target.display
    findings: list[Finding] = []
    if result.chain_error and not result.chain:
        return []
    chain = result.chain

    # Root programs only govern publicly trusted chains.
    if result.chain_anchored is not False:
        findings.extend(_distrust_findings(result, ctx))

    # A root's self-signature is never verified, so SHA-1 there is harmless.
    for c in chain:
        if c.key_type == "rsa" and c.key_size is not None and c.key_size < MIN_RSA_BITS:
            findings.append(
                Finding(
                    id=CHECK_ID,
                    rule="chain.rsa-weak",
                    severity=Severity.HIGH,
                    target=target,
                    title=f"RSA key under {MIN_RSA_BITS} bits ({c.position}: RSA-{c.key_size})",
                    detail=f"RSA keys under {MIN_RSA_BITS} bits are not acceptable for public TLS.",
                    evidence=_cert_evidence(c),
                    remediation="Replace the key with ECDSA P-384 or RSA-3072+ and reissue.",
                )
            )
        if (c.signature_hash or "").lower() == "sha1" and not c.self_signed:
            findings.append(
                Finding(
                    id=CHECK_ID,
                    rule="chain.sha1",
                    severity=Severity.HIGH,
                    target=target,
                    title=f"SHA-1 signature on {c.position} certificate",
                    detail=f"{c.subject} is signed with {c.signature_algorithm}.",
                    evidence=_cert_evidence(c),
                    remediation="Reissue the certificate with a SHA-256 or stronger signature.",
                )
            )

    pq = [c for c in chain if c.key_type in PQ_KEYS or c.signature_oid in PQ_SIGNATURE_OIDS]
    vulnerable = [c for c in chain if c.key_type in QUANTUM_VULNERABLE]
    if chain and not vulnerable and pq:
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="chain.pq-auth",
                severity=Severity.INFO,
                target=target,
                title="Post-quantum authentication (ML-DSA/SLH-DSA) throughout the chain",
                evidence={"certificates": [_cert_evidence(c) for c in pq]},
                remediation="None needed. Keep a classical fallback for clients without PQ support.",
                passed=True,
            )
        )
    elif vulnerable:
        algos = sorted({describe_key(c) for c in vulnerable})
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="chain.quantum-vulnerable-auth",
                severity=Severity.INFO,
                target=target,
                title=f"Quantum-vulnerable authentication ({', '.join(algos)})",
                detail=(
                    f"{len(vulnerable)} of {len(chain)} certificates use RSA/ECDSA/EdDSA keys, "
                    "which a cryptographically relevant quantum computer can forge."
                    + (f" {len(pq)} certificate(s) already use ML-DSA/SLH-DSA." if pq else "")
                ),
                evidence={
                    "algorithms": algos,
                    "pq_certificates": len(pq),
                    "chain_length": len(chain),
                },
                applies_to=DeadlineCategory.SIGNATURE_ALGO,
                remediation=(
                    "Plan for post-quantum certificates (Merkle Tree Certificates / ML-DSA) "
                    "as your CA makes them available."
                ),
            )
        )

    # A trusted chain that fails only on hostname or validity dates is reported by
    # SSD-LIFE, so decide from the same leaf data it judges, not the verifier's wording.
    leaf = result.chain[0] if result.chain else None
    lifetime_only = (
        result.chain_anchored is True
        and leaf is not None
        and (
            not leaf.not_before <= ctx.now <= leaf.not_after
            or result.hostname_match is False
            or bool(leaf.san and not hostname_matches(result.target.server_name, leaf.san))
        )
    )
    if result.chain_verified is False and not lifetime_only:
        served = [c for c in result.chain if not c.from_trust_store]
        incomplete = len(served) == 1 and not served[0].self_signed
        findings.append(
            Finding(
                id=CHECK_ID,
                rule="chain.leaf-only" if incomplete else "chain.untrusted",
                severity=Severity.HIGH,
                target=target,
                title=(
                    "Server sends only the leaf certificate (intermediate missing)"
                    if incomplete
                    else "Certificate chain does not verify against the trust store"
                ),
                detail=(
                    (result.verify_error or "")
                    + (
                        ". Browsers that fetch missing intermediates (AIA) may still connect; "
                        "most API clients, mobile apps and curl/OpenSSL fail."
                        if incomplete
                        else ""
                    )
                ),
                evidence={"trust_store": result.trust_store, "certificates_served": len(served)},
                remediation="Serve the full intermediate chain from a publicly trusted CA.",
            )
        )
    findings += _node_chain_findings(result, target)
    return findings


def _node_chain_findings(result: ProbeResult, target: str) -> list[Finding]:
    """Load-balancer nodes behind one name that serve a broken or different chain."""
    others = [o for o in result.other_chains if o.error is None]
    if not others or not result.chain:
        return []
    primary_ip = result.ips[0] if result.ips else "first IP"
    broken = [o for o in others if o.verified is False] if result.chain_verified else []
    out: list[Finding] = []
    if broken:
        out.append(
            Finding(
                id=CHECK_ID,
                rule="chain.node-untrusted",
                severity=Severity.HIGH,
                target=target,
                title=f"{len(broken)} of {len(others) + 1} server IPs serve a chain that does not verify",
                detail="; ".join(
                    f"{o.ip}: {o.verify_error or 'verification failed'}" for o in broken
                ),
                evidence={
                    "first_ip": primary_ip,
                    "failing": [o.model_dump(mode="json") for o in broken],
                },
                remediation=(
                    "Deploy the same certificate and full chain to every node or load-balancer "
                    "listener; clients reaching the failing IPs get certificate errors."
                ),
            )
        )
    leaf_sha = result.chain[0].sha256
    differ = [o for o in others if o.leaf_sha256 and o.leaf_sha256 != leaf_sha and o not in broken]
    if differ and result.chain_verified is not False:
        soonest = min(differ, key=lambda o: o.leaf_not_after or result.chain[0].not_after)
        out.append(
            Finding(
                id=CHECK_ID,
                rule="chain.node-different",
                severity=Severity.INFO,
                target=target,
                title=f"{len(differ)} other server IP(s) serve a different certificate",
                detail=(
                    "Common during staged renewals or across CDN regions. Expiry and key-type "
                    "findings above are for the first IP's certificate."
                ),
                evidence={
                    "first_ip": primary_ip,
                    "differing": [o.model_dump(mode="json") for o in differ],
                    "soonest_expiry": soonest.leaf_not_after.isoformat()
                    if soonest.leaf_not_after
                    else None,
                },
                remediation="None, unless renewals are meant to be identical everywhere.",
                passed=True,
            )
        )
    return out


_REISSUE = (
    "Reissue from a CA whose whole chain avoids this key type "
    "(P-384 or RSA-3072+, CNSA 1.0 aligned) and deploy before the deadline."
)

_BROWSER = (("Chrome", "Chrome"), ("Edge", "Edge"), ("Mozilla", "Firefox"), ("Apple", "Safari"))


def _short_org(org: str) -> str:
    return next((short for needle, short in _BROWSER if needle in org), org)


def _distrust_findings(result: ProbeResult, ctx: CheckContext) -> list[Finding]:
    """One finding per distrust date: programs distrusting on the same day share one fix."""
    target = result.target.display
    leaf = result.chain[0] if result.chain else None
    groups: dict[dt.date, tuple[list[Deadline], list[CertInfo]]] = {}
    for c in result.chain:
        if not _is_ca_cert(c):
            continue
        for d in ctx.deadlines.matching_ca_key(c.key_type, c.curve, c.key_size):
            dls, certs = groups.setdefault(d.date, ([], []))
            if d not in dls:
                dls.append(d)
            if c not in certs:
                certs.append(c)

    out: list[Finding] = []
    for date, (dls, certs) in sorted(groups.items(), key=lambda kv: kv[0]):
        primary = min(dls, key=lambda d: (not d.verified, d.id))
        orgs = " and ".join(dict.fromkeys(_short_org(d.org) for d in dls))
        names = ", ".join(sorted({describe_key(c) for c in certs}))
        evidence: dict[str, object] = {
            "certificates": [_cert_evidence(c) for c in certs],
            "issuance_cutoffs": {
                f"{n}d": v.isoformat() for n, v in issuance_cutoffs(primary).items()
            },
            "deadlines": [d.id for d in dls],
            "leaf_not_after": leaf.not_after.date().isoformat() if leaf else None,
        }
        common: dict[str, Any] = {
            "id": CHECK_ID,
            "target": target,
            "evidence": evidence,
            "deadline_id": primary.id,
            "applies_to": DeadlineCategory.CA_KEY_ALGO,
        }
        if not result.target.is_web:
            out.append(
                Finding(
                    **common,
                    rule="chain.distrust-non-web",
                    severity=Severity.LOW,
                    max_severity=Severity.LOW,
                    title=(
                        f"{names} CA in chain: browsers distrust it on {date} "
                        f"(not enforced for {result.target.protocol_label})"
                    ),
                    detail=(
                        f"{orgs} stop trusting chains with this CA key on {date}. That is a browser "
                        f"rule and does not apply to {result.target.protocol_label} clients, but CAs "
                        "have been asked to stop issuing from these CAs now, so expect your next "
                        "renewal to come from a different chain."
                    ),
                    remediation="Make sure your renewal tooling accepts the CA's replacement chain.",
                )
            )
        elif leaf is not None and leaf.not_after.date() < date:
            # The deployed cert expires first and the CA usually handles the chain change,
            # so cap at MEDIUM: otherwise it outweighs real exposure such as missing PQ
            # key exchange (cloudflare.com was graded D for this alone).
            out.append(
                Finding(
                    **common,
                    rule="chain.distrust-renewal",
                    severity=Severity.MEDIUM,
                    max_severity=Severity.MEDIUM,
                    title=f"Renewal must avoid {names} CAs: {orgs} distrust them on {date}",
                    detail=(
                        f"The deployed certificate expires {leaf.not_after.date()}, before the "
                        f"distrust date, so it is not affected itself. Its replacement must come "
                        f"from a chain without a {names} CA key, or it will stop working on {date}."
                    ),
                    remediation=(
                        "Confirm your CA or ACME client issues the next certificate from a "
                        "P-384 or RSA-3072+ chain."
                    ),
                )
            )
        else:
            out.append(
                Finding(
                    **common,
                    rule="chain.distrust-in-life",
                    severity=primary.severity_before,
                    title=f"Certificate will be rejected by {orgs} on {date} ({names} CA in chain)",
                    detail=(
                        f"{len(certs)} CA certificate(s) in the chain use a key that {orgs} stop "
                        f"trusting on {date}. The deployed certificate is valid until "
                        f"{leaf.not_after.date() if leaf else 'after that date'}, so it will stop "
                        "working mid-life."
                    ),
                    remediation=_REISSUE,
                )
            )
    return out
