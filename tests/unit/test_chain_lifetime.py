from __future__ import annotations

import datetime as dt
import warnings
from typing import Any

import pytest

from shorsighted.checks.chain import check_chain, describe_key
from shorsighted.checks.lifetime import check_lifetime, hostname_matches, validity_days
from shorsighted.engine.scoring import score_finding
from shorsighted.models import CertInfo, ChainObservation, ProbeResult, Severity, Target
from shorsighted.probe.certinfo import chain_info
from tests.fixtures.builders import CTX
from tests.fixtures.certs import NOW, chain, make_cert


def _probe(certs: list[Any], host: str = "example.com", **kw: Any) -> ProbeResult:
    return ProbeResult(target=Target(host=host), chain=chain_info(certs), **kw)


def _titles(findings: list[Any]) -> list[str]:
    return [f.title for f in findings]


def _ids(findings: list[Any]) -> set[str | None]:
    return {f.deadline_id for f in findings}


CASES: dict[str, dict[str, Any]] = {
    "rsa2048": {
        "certs": lambda: chain("rsa4096", "rsa2048", "rsa2048"),
        "chain_has": ["Quantum-vulnerable authentication (RSA-2048, RSA-4096)"],
        "chain_not": ["RSA key under 2048", "distrust"],
    },
    "rsa1024": {
        "certs": lambda: chain("rsa4096", "rsa2048", "rsa1024"),
        "chain_has": ["RSA key under 2048 bits (leaf: RSA-1024)"],
    },
    "p256_ca_and_leaf": {
        "certs": lambda: chain("p384", "p256", "p256b"),
        "chain_has": ["Renewal must avoid ECDSA secp256r1 CAs: Chrome and Edge distrust them"],
        "chain_deadlines": {"chrome-p256-ca-distrust"},
    },
    "p256_root": {
        "certs": lambda: chain("p256", "p384", "p384b"),
        "chain_has": ["Renewal must avoid ECDSA secp256r1 CAs"],
    },
    "p384_ca_and_leaf": {
        "certs": lambda: chain("p384", "p384b", "p256"),
        "chain_has": ["Quantum-vulnerable authentication"],
        "chain_not": ["distrust"],
    },
    "ed25519_leaf": {
        "certs": lambda: chain("p384", "p384b", "ed25519"),
        "chain_has": ["ED25519"],
    },
    "sha1_leaf": {
        "certs": lambda: chain("rsa4096", "rsa2048", "rsa2048", sha1=True),
        "chain_has": ["SHA-1 signature on leaf certificate"],
    },
}


@pytest.mark.parametrize("name", list(CASES))
def test_chain_cases(name: str) -> None:
    case = CASES[name]
    findings = check_chain(_probe(case["certs"]()), CTX)
    titles = " | ".join(_titles(findings))
    for want in case.get("chain_has", []):
        assert want in titles, titles
    for not_want in case.get("chain_not", []):
        assert not_want not in titles, titles
    if "chain_deadlines" in case:
        assert case["chain_deadlines"] <= _ids(findings)


def test_p256_finding_has_computed_cutoffs() -> None:
    findings = check_chain(_probe(chain("p384", "p256", "p384b")), CTX)
    f = next(f for f in findings if f.deadline_id == "chrome-p256-ca-distrust")
    assert f.evidence["issuance_cutoffs"]["90d"] == "2026-12-15"
    assert f.evidence["certificates"][0]["curve"] == "secp256r1"


LIFE_CASES = [
    pytest.param(
        {"not_before": NOW - dt.timedelta(days=100), "days": 90}, ["expired"], [], id="expired"
    ),
    pytest.param(
        {"not_before": NOW - dt.timedelta(days=80), "days": 90},
        ["expires in 9 days"],
        [],
        id="expiring_soon",
    ),
    pytest.param(
        {"not_before": dt.datetime(2026, 1, 1, tzinfo=dt.UTC), "days": 398},
        ["must be at most 100 days (current: 398)"],
        ["exceeds"],
        id="398_before_sc081",
    ),
    pytest.param({"days": 398}, ["398 days exceeds the 200-day maximum"], [], id="398_after_sc081"),
    pytest.param({"days": 199}, ["must be at most 100 days (current: 199)"], ["exceeds"], id="199"),
    pytest.param({"days": 99}, [], ["exceeds", "must be at most"], id="99"),
    pytest.param({"days": 46}, [], ["exceeds", "must be at most", "expired"], id="46"),
    pytest.param({"sans": ["other.example"]}, ["does not cover example.com"], [], id="mismatch"),
    pytest.param(
        {"sans": ["*.com"], "cn": "example.com"}, [], ["does not cover"], id="wildcard_ok"
    ),
]


@pytest.mark.parametrize(("kw", "has", "not_has"), LIFE_CASES)
def test_lifetime_cases(kw: dict[str, Any], has: list[str], not_has: list[str]) -> None:
    findings = check_lifetime(_probe(chain("rsa4096", "rsa2048", "rsa2048", **kw)), CTX)
    titles = " | ".join(_titles(findings))
    for want in has:
        assert want in titles, titles
    for no in not_has:
        assert no not in titles, titles


def _p256(days: int, host: str = "example.com", **kw: Any) -> list[Any]:
    findings = check_chain(_probe(chain("p384", "p256", "p384b", days=days), host=host, **kw), CTX)
    return [f for f in findings if f.deadline_id == "chrome-p256-ca-distrust"]


def _scored(f: Any) -> Any:
    return score_finding(f, CTX.deadlines, NOW.date())


def test_leaf_outlives_distrust_date_is_one_critical() -> None:
    """Chrome and Edge distrust on the same day: one problem, one finding."""
    (f,) = _p256(days=199)
    assert f.title.startswith("Certificate will be rejected by Chrome and Edge on 2027-03-15")
    assert f.evidence["deadlines"] == ["chrome-p256-ca-distrust", "edge-p256-ca-distrust"]
    assert _scored(f).severity == Severity.CRITICAL
    # SSD-LIFE must not repeat it as "stops working mid-life".
    life = check_lifetime(_probe(chain("p384", "p256", "p384b", days=199)), CTX)
    assert not [x for x in life if "distrust" in (x.title + x.detail)]


def test_leaf_expiring_before_distrust_is_renewal_risk_capped_at_medium() -> None:
    """cloudflare.com, google.com and apple.com were graded D by this caution alone, so it is capped at MEDIUM."""
    (f,) = _p256(days=90)
    assert f.title.startswith("Renewal must avoid")
    assert "not affected itself" in f.detail
    for days_out in (100, 20, 1):
        on = dt.date(2027, 3, 15) - dt.timedelta(days=days_out)
        assert score_finding(f, CTX.deadlines, on).severity == Severity.MEDIUM


def test_browser_distrust_on_mail_target_is_low() -> None:
    p = _probe(chain("p384", "p256", "p384b", days=199))
    p.target = Target(host="smtp.example.com", port=587, protocol="smtp")
    (f,) = [x for x in check_chain(p, CTX) if x.deadline_id]
    assert "not enforced for SMTP" in f.title
    assert _scored(f).severity == Severity.LOW


def test_implicit_tls_mail_port_is_not_web() -> None:
    assert not Target(host="x", port=993).is_web
    assert Target(host="x", port=443).is_web
    assert Target(host="x", port=8443).is_web


def test_private_chain_skips_browser_and_cabf_rules() -> None:
    """Self-signed / private-CA chains: CA/B Forum and root-program rules don't apply."""
    certs = chain("p384", "p256", "p384b", days=731)
    p = _probe(certs, chain_anchored=False)
    assert not [f for f in check_chain(p, CTX) if f.deadline_id]
    life = check_lifetime(p, CTX)
    assert not [f for f in life if "maximum" in f.title or "must be at most" in f.title]
    # The same certificate from a public chain is flagged.
    life = check_lifetime(_probe(certs, chain_anchored=True), CTX)
    assert any("exceeds the 200-day maximum" in f.title for f in life)


def test_not_yet_valid() -> None:
    certs = chain("rsa4096", "rsa2048", "rsa2048", not_before=NOW + dt.timedelta(days=2))
    assert any("not valid until" in f.title for f in check_lifetime(_probe(certs), CTX))


def test_empty_chain_yields_nothing() -> None:
    p = ProbeResult(target=Target(host="x"), chain_error="boom")
    assert check_chain(p, CTX) == []
    assert check_lifetime(p, CTX) == []


def test_untrusted_chain() -> None:
    p = _probe(
        chain("rsa4096", "rsa2048", "rsa2048"), chain_verified=False, verify_error="unknown CA"
    )
    assert any("does not verify" in f.title for f in check_chain(p, CTX))


def test_leaf_only_chain_named_as_missing_intermediate() -> None:
    """ssa.gov (one of two IPs): serves the leaf without its DigiCert intermediate."""
    leaf_only = chain("rsa4096", "rsa2048", "rsa2048")[:1]
    p = _probe(leaf_only, chain_verified=False, verify_error="issuer not in trust store")
    f = next(f for f in check_chain(p, CTX) if f.severity.value == "high")
    assert f.title == "Server sends only the leaf certificate (intermediate missing)"
    assert f.evidence["certificates_served"] == 1


def test_pq_chain_passes() -> None:
    base = chain_info(chain("p384", "p384b", "p384"))
    pq = [
        c.model_copy(
            update={
                "key_type": "ml-dsa",
                "curve": "ML-DSA-65",
                "key_size": None,
                "signature_oid": "2.16.840.1.101.3.4.3.18",
            }
        )
        for c in base
    ]
    p = ProbeResult(target=Target(host="example.com"), chain=pq)
    findings = check_chain(p, CTX)
    assert len(findings) == 1 and findings[0].passed
    assert describe_key(pq[0]) == "ML-DSA-65"


def test_validity_days_inclusive() -> None:
    issued = make_cert("x", "p256", days=47)
    info = chain_info([issued.cert])[0]
    assert validity_days(info) == 47
    assert isinstance(info, CertInfo) and info.self_signed


@pytest.mark.parametrize(
    ("name", "sans", "ok"),
    [
        ("a.example.com", ["*.example.com"], True),
        ("a.b.example.com", ["*.example.com"], False),
        ("example.com", ["*.example.com"], False),
        ("EXAMPLE.com.", ["example.com"], True),
        ("192.0.2.1", ["192.0.2.1"], True),
        ("192.0.2.1", ["example.com"], False),
        ("[2001:db8::1]", ["2001:db8::1"], True),
    ],
)
def test_hostname_matches(name: str, sans: list[str], ok: bool) -> None:
    assert hostname_matches(name, sans) is ok


def _obs(ip: str, **kw: Any) -> ChainObservation:
    return ChainObservation(ip=ip, **kw)


def test_one_node_serving_broken_chain_is_high() -> None:
    """ssa.gov: one load-balancer IP served a valid chain, the other leaf-only."""
    good = chain("rsa4096", "rsa2048", "rsa2048")
    p = _probe(good, chain_verified=True, ips=["192.0.2.1", "192.0.2.2", "192.0.2.3"])
    sha = p.chain[0].sha256
    p.other_chains = [
        _obs(
            "192.0.2.2",
            leaf_sha256=sha,
            served=1,
            verified=False,
            verify_error="issuer not in trust store",
        ),
        _obs("192.0.2.3", leaf_sha256=sha, served=2, verified=True),
    ]
    f = next(f for f in check_chain(p, CTX) if "server IPs" in f.title)
    assert f.severity == Severity.HIGH
    assert f.title == "1 of 3 server IPs serve a chain that does not verify"
    assert "192.0.2.2" in f.detail and "192.0.2.3" not in f.detail


def test_differing_certificates_across_nodes_is_info_only() -> None:
    p = _probe(
        chain("rsa4096", "rsa2048", "rsa2048"), chain_verified=True, ips=["192.0.2.1", "192.0.2.2"]
    )
    p.other_chains = [_obs("192.0.2.2", leaf_sha256="ab" * 32, served=2, verified=True)]
    f = next(f for f in check_chain(p, CTX) if "different certificate" in f.title)
    assert f.passed and f.severity == Severity.INFO


def test_unreachable_other_nodes_and_same_chain_are_silent() -> None:
    p = _probe(
        chain("rsa4096", "rsa2048", "rsa2048"),
        chain_verified=True,
        ips=["192.0.2.1", "192.0.2.2", "192.0.2.3"],
    )
    p.other_chains = [
        _obs("192.0.2.2", error="timeout"),
        _obs("192.0.2.3", leaf_sha256=p.chain[0].sha256, served=2, verified=True),
    ]
    assert not any("IP" in f.title for f in check_chain(p, CTX))


def test_aki_naming_a_serial_zero_root_does_not_warn() -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Starfield-style root")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(k.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=90))
        .add_extension(
            x509.AuthorityKeyIdentifier(b"\x01" * 20, [x509.DirectoryName(name)], 0), False
        )
        .sign(k, hashes.SHA256())
    )
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        info = chain_info([cert])[0]
    assert info.aki == "01" * 20
