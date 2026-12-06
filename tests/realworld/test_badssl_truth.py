"""Fixed-truth assertions against badssl.com.

badssl.com exists to keep each subdomain's configuration constant, so unlike
the differential suite these can assert ShorSighted's actual verdicts. They
still only assert facts the subdomain is *named* for (an expired cert stays
expired; tls-v1-0 stays TLS 1.0), not incidental details that could change.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import pytest

from shorsighted.models import KexStatus, ProbeResult, RawInput, Report, ScoredFinding, Severity
from shorsighted.pipeline import Scan, ScanOptions
from shorsighted.targets.normalize import normalize

pytestmark = pytest.mark.realworld

Check = Callable[[ProbeResult, list[ScoredFinding]], None]


def _titles(fs: list[ScoredFinding]) -> str:
    return " | ".join(f"{f.severity.value}:{f.title}" for f in fs if not f.passed)


def _kex(status: KexStatus) -> Check:
    def check(p: ProbeResult, fs: list[ScoredFinding]) -> None:
        assert p.kex and all(k.status == status for k in p.kex), [k.status for k in p.kex]

    return check


def _has(fragment: str, severity: Severity | None = None) -> Check:
    def check(p: ProbeResult, fs: list[ScoredFinding]) -> None:
        hits = [f for f in fs if fragment in f.title and not f.passed]
        assert hits, f"no finding containing {fragment!r}: {_titles(fs)}"
        if severity is not None:
            assert any(f.severity == severity for f in hits), _titles(hits)

    return check


def _lacks(fragment: str) -> Check:
    def check(p: ProbeResult, fs: list[ScoredFinding]) -> None:
        assert not [f for f in fs if fragment in f.title and not f.passed], _titles(fs)

    return check


def _versions(**want: bool) -> Check:
    def check(p: ProbeResult, fs: list[ScoredFinding]) -> None:
        got = {k: getattr(p.tls_versions, k) for k in want}
        if None in got.values():
            pytest.skip(f"version probe got no answer (network): {got}")
        assert got == want, got

    return check


def _chain(verified: bool, anchored: bool | None = None) -> Check:
    def check(p: ProbeResult, fs: list[ScoredFinding]) -> None:
        if not p.chain:
            pytest.skip(f"no chain fetched (network): {p.chain_error}")
        assert p.chain_verified is verified, p.verify_error
        if anchored is not None:
            assert p.chain_anchored is anchored

    return check


def _leaf(key_type: str, curve_or_size: str | int) -> Check:
    def check(p: ProbeResult, fs: list[ScoredFinding]) -> None:
        if not p.chain:
            pytest.skip(f"no chain fetched (network): {p.chain_error}")
        leaf = p.chain[0]
        assert leaf.key_type == key_type
        assert curve_or_size in (leaf.curve, leaf.key_size)

    return check


TRUTH: dict[str, list[Check]] = {
    "tls-v1-0.badssl.com:1010": [
        _kex(KexStatus.NO_TLS13),
        _versions(tls10=True, tls12=False),
        _has("Only deprecated protocols supported", Severity.HIGH),
        _chain(verified=True),  # fetched via the raw TLS 1.0 path
    ],
    "tls-v1-1.badssl.com:1011": [
        _kex(KexStatus.NO_TLS13),
        _versions(tls11=True, tls12=False),
        _has("Only deprecated protocols supported", Severity.HIGH),
    ],
    "tls-v1-2.badssl.com:1012": [
        _kex(KexStatus.NO_TLS13),
        _versions(tls12=True, tls11=False, tls10=False),
        _lacks("Deprecated protocol"),
        _lacks("Only deprecated"),
    ],
    "dh2048.badssl.com": [_kex(KexStatus.NO_TLS13), _versions(tls12=True)],
    "rc4.badssl.com": [_has("Weak cipher negotiated", Severity.HIGH), _has("RC4")],
    "rc4-md5.badssl.com": [_has("Weak cipher negotiated: RC4-MD5", Severity.HIGH)],
    "3des.badssl.com": [_has("Weak cipher negotiated", Severity.MEDIUM), _has("DES-CBC3")],
    "null.badssl.com": [_has("Weak cipher negotiated", Severity.HIGH), _has("NULL")],
    "expired.badssl.com": [
        _has("Certificate expired", Severity.CRITICAL),
        _chain(verified=False),
        _lacks("does not verify"),  # reported once, as "expired"
    ],
    "self-signed.badssl.com": [
        _chain(verified=False, anchored=False),
        _has("does not verify", Severity.HIGH),
        _lacks("must be at most"),  # CA/B Forum rules don't bind private chains
        _lacks("exceeds the"),
    ],
    "untrusted-root.badssl.com": [
        _chain(verified=False, anchored=False),
        _has("does not verify", Severity.HIGH),
        _lacks("must be at most"),
    ],
    "wrong.host.badssl.com": [
        _has("does not cover wrong.host.badssl.com", Severity.HIGH),
        _lacks("does not verify"),  # reported once, as the hostname finding
    ],
    "incomplete-chain.badssl.com": [_chain(verified=False), _has("intermediate missing")],
    "ecc256.badssl.com": [_leaf("ec", "secp256r1")],
    "ecc384.badssl.com": [_leaf("ec", "secp384r1")],
    "rsa2048.badssl.com": [_leaf("rsa", 2048)],
    "rsa4096.badssl.com": [_leaf("rsa", 4096)],
    "sha256.badssl.com": [_chain(verified=True), _lacks("SHA-1")],
    "pq.cloudflareresearch.com": [_kex(KexStatus.PQ_HYBRID)],
}


@pytest.fixture(scope="module")
def scanned() -> tuple[dict[str, ProbeResult], dict[str, list[ScoredFinding]]]:
    targets = [t for v in TRUTH for t in normalize(RawInput(value=v))]

    async def go() -> Report:
        # Every *.badssl.com name is one IP that resets connections under load.
        opts = ScanOptions(
            include_probes=True, ipv4=True, ipv6=False, concurrency=4, per_ip=1, timeout=10
        )
        report, _ = await Scan(opts).run(targets)
        return report

    report = asyncio.run(go())
    probes = {p.target.display: p for p in report.probes}
    findings: dict[str, list[ScoredFinding]] = {}
    for f in report.findings:
        findings.setdefault(f.target, []).append(f)
    keyed_p, keyed_f = {}, {}
    for v in TRUTH:
        (t,) = normalize(RawInput(value=v))
        keyed_p[v] = probes[t.display]
        keyed_f[v] = findings.get(t.display, [])
    return keyed_p, keyed_f


@pytest.mark.parametrize("target", list(TRUTH))
def test_badssl_truth(
    target: str, scanned: tuple[dict[str, ProbeResult], dict[str, list[ScoredFinding]]]
) -> None:
    probes, findings = scanned
    p = probes[target]
    if p.status.value != "ok":
        pytest.skip(f"{target} unreachable: {p.error}")
    for check in TRUTH[target]:
        check(p, findings[target])
