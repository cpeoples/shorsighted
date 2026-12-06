"""GCP collector + SSD-CLOUD-CONFIG against a fake GCP REST API, and credential plumbing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from shorsighted.checks.base import CheckContext
from shorsighted.checks.cloud_config import check_cloud
from shorsighted.engine.deadlines import DeadlineSet, load_bundled
from shorsighted.models import Severity
from shorsighted.sources import gcp
from shorsighted.sources.cloud import auth
from shorsighted.sources.errors import SourceError
from shorsighted.targets.normalize import normalize
from tests.fixtures.builders import CTX
from tests.fixtures.certs import NOW
from tests.fixtures.cloud_api import FakeCloud

P = "shop-prod"
C = f"/compute/v1/projects/{P}"
LINK = f"https://compute.googleapis.com/compute/v1/projects/{P}"


def _routes() -> dict[str, Any]:
    net = f"{LINK}/global/networks/default"
    return {
        "/v1/projects": {
            "projects": [
                {"projectId": P, "lifecycleState": "ACTIVE"},
                {"projectId": "being-deleted", "lifecycleState": "DELETE_REQUESTED"},
            ]
        },
        # Cloud DNS: public zone (paged) + private zone
        f"/dns/v1/projects/{P}/managedZones": {
            "managedZones": [
                {"name": "public", "id": "1", "dnsName": "example.com.", "visibility": "public"},
                {"name": "corp", "id": "2", "dnsName": "corp.internal.", "visibility": "private"},
            ]
        },
        f"/dns/v1/projects/{P}/managedZones/public/rrsets": {
            "rrsets": [
                {"name": "example.com.", "type": "A"},
                {"name": "www.example.com.", "type": "CNAME"},
            ],
            "nextPageToken": "p2",
        },
        f"/dns/v1/projects/{P}/managedZones/public/rrsets#p2": {
            "rrsets": [
                {"name": "example.com.", "type": "MX"},
                {"name": "*.example.com.", "type": "A"},
                {"name": "example.com.", "type": "TXT"},
            ]
        },
        # Load balancing: external HTTPS proxy with no SSL policy; internal one with a modern policy
        # aggregated/ lists global and regional policies (scope key "global" for global ones).
        f"{C}/aggregated/sslPolicies": {
            "items": {
                "global": {
                    "sslPolicies": [
                        {
                            "name": "modern",
                            "selfLink": f"{LINK}/global/sslPolicies/modern",
                            "minTlsVersion": "TLS_1_2",
                            "profile": "MODERN",
                        }
                    ]
                }
            }
        },
        f"{C}/aggregated/sslCertificates": {
            "items": {
                "global": {
                    "sslCertificates": [
                        {
                            "name": "managed",
                            "selfLink": f"{LINK}/global/sslCertificates/managed",
                            "type": "MANAGED",
                            "managed": {
                                "status": "ACTIVE",
                                "domains": ["shop.example.com", "api.example.com"],
                            },
                            "expireTime": "2027-02-01T00:00:00Z",
                        },
                        {
                            "name": "uploaded",
                            "selfLink": f"{LINK}/global/sslCertificates/uploaded",
                            "type": "SELF_MANAGED",
                            "subjectAlternativeNames": ["internal.example.com"],
                            "expireTime": "2026-11-30T00:00:00Z",
                        },
                    ]
                },
                "regions/us-central1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}},
            }
        },
        f"{C}/aggregated/targetHttpsProxies": {
            "items": {
                "global": {
                    "targetHttpsProxies": [
                        {
                            "name": "web-proxy",
                            "selfLink": f"{LINK}/global/targetHttpsProxies/web-proxy",
                            "sslCertificates": [f"{LINK}/global/sslCertificates/managed"],
                        }
                    ]
                },
                "regions/us-central1": {
                    "targetHttpsProxies": [
                        {
                            "name": "ilb-proxy",
                            "region": f"{LINK}/regions/us-central1",
                            "selfLink": f"{LINK}/regions/us-central1/targetHttpsProxies/ilb-proxy",
                            "sslPolicy": f"{LINK}/global/sslPolicies/modern",
                            "sslCertificates": [f"{LINK}/global/sslCertificates/uploaded"],
                        }
                    ]
                },
            }
        },
        f"{C}/global/targetSslProxies": {"items": []},
        f"{C}/aggregated/forwardingRules": {
            "items": {
                "global": {
                    "forwardingRules": [
                        {
                            "name": "web-fr",
                            "IPAddress": "34.1.2.3",
                            "portRange": "443-443",
                            "loadBalancingScheme": "EXTERNAL_MANAGED",
                            "target": f"{LINK}/global/targetHttpsProxies/web-proxy",
                        }
                    ]
                },
                "regions/us-central1": {
                    "forwardingRules": [
                        {
                            "name": "ilb-fr",
                            "IPAddress": "10.0.0.5",
                            "portRange": "443-443",
                            "loadBalancingScheme": "INTERNAL_MANAGED",
                            "target": f"{LINK}/regions/us-central1/targetHttpsProxies/ilb-proxy",
                        }
                    ]
                },
            }
        },
        # Certificate Manager: one managed, one self-managed
        f"/v1/projects/{P}/locations/-/certificates": {
            "certificates": [
                {
                    "name": f"projects/{P}/locations/global/certificates/cm-managed",
                    "managed": {"state": "PROVISIONING", "domains": ["new.example.com"]},
                },
                {
                    "name": f"projects/{P}/locations/europe-west1/certificates/cm-self",
                    "sanDnsnames": ["eu.example.com"],
                    "expireTime": "2027-06-01T00:00:00Z",
                },
            ]
        },
        # Firewall: SSH from anywhere to tag "bastion"; one tagged running VM with a public IP
        f"{C}/global/firewalls": {
            "items": [
                {
                    "name": "allow-ssh",
                    "selfLink": f"{LINK}/global/firewalls/allow-ssh",
                    "network": net,
                    "direction": "INGRESS",
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": ["bastion"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
                {
                    "name": "allow-ssh-office",
                    "network": net,
                    "sourceRanges": ["203.0.113.0/24"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
                {
                    "name": "allow-https",
                    "network": net,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
                },
            ]
        },
        f"{C}/aggregated/instances": {
            "items": {
                "zones/us-central1-a": {
                    "instances": [
                        {
                            "name": "bastion-1",
                            "status": "RUNNING",
                            "tags": {"items": ["bastion"]},
                            "networkInterfaces": [
                                {"network": net, "accessConfigs": [{"natIP": "35.9.9.9"}]}
                            ],
                        },
                        {
                            "name": "web-1",
                            "status": "RUNNING",
                            "tags": {"items": ["web"]},
                            "networkInterfaces": [
                                {"network": net, "accessConfigs": [{"natIP": "35.8.8.8"}]}
                            ],
                        },
                    ]
                }
            }
        },
    }


@pytest.fixture
def cloud() -> FakeCloud:
    return FakeCloud(_routes())


def _collect(cloud: FakeCloud, **kw: Any):  # type: ignore[no-untyped-def]
    return gcp.collect(gcp.GcpOptions(client=cloud.client(), **kw))


def test_inventory_inputs(cloud: FakeCloud) -> None:
    inv = _collect(cloud)
    vals = {(i.value, i.port, i.protocol) for i in inv.inputs}
    assert {
        ("example.com", None, None),
        ("www.example.com", None, None),
        ("mx://example.com", None, None),
    } <= vals
    assert ("shop.example.com", None, None) in vals and ("api.example.com", None, None) in vals
    assert ("internal.example.com", None, None) not in vals  # only behind an internal LB
    assert ("35.9.9.9", 22, "ssh") in vals and ("35.8.8.8", 22, "ssh") not in vals
    assert any("wildcard" in w for w in inv.warnings)
    for i in inv.inputs:  # every input must survive normalization
        assert normalize(i), i.value
    assert not any("being-deleted" in u for _, u in cloud.requests)


def test_only_get_requests_to_google_apis(cloud: FakeCloud) -> None:
    _collect(cloud, include_private=True)
    assert cloud.methods == {"GET"}
    assert all(".googleapis.com/" in u and u.startswith("https://") for _, u in cloud.requests)


def test_findings(cloud: FakeCloud) -> None:
    findings = check_cloud(_collect(cloud, include_private=True), CTX)
    fs = {f.title: f for f in findings}
    lb = fs[
        "Load balancer SSL policy (none: GCP default, TLS 1.0 / COMPATIBLE) allows legacy TLS (TLS_1_0)"
    ]
    assert lb.severity == Severity.MEDIUM and lb.target == "web-proxy"
    assert lb.evidence["project"] == P
    assert not [f for f in findings if f.target == "ilb-proxy" and not f.passed]  # modern policy
    assert fs["Certificate expired 2026-11-30"].severity == Severity.HIGH
    self_managed = [
        f for f in findings if f.title == "Self-managed certificate does not auto-renew"
    ]
    assert {f.target for f in self_managed} == {"uploaded", "cm-self"}
    assert "Managed certificate is not active (PROVISIONING)" in fs
    ssh = fs["Firewall rule allow-ssh allows SSH (22) from the internet to 1 public address(es)"]
    assert ssh.evidence["instances"] == ["bastion-1"]
    assert not any("allow-ssh-office" in t or "allow-https" in t for t in fs)
    assert "Private DNS zone (config only, not probed)" in fs


def test_unparseable_expiry_still_checks_managed_state() -> None:
    from shorsighted.sources.inventory import Fact, Inventory

    fact = Fact(
        kind="gcp_ssl_certificate",
        account=P,
        resource="cert",
        name="cert",
        data={
            "type": "MANAGED",
            "managed_status": "PROVISIONING",
            "not_after": "not-a-date",
            "auto_renews": True,
        },
    )
    titles = {f.title for f in check_cloud(Inventory(facts=[fact]), CTX)}
    assert "Managed certificate is not active (PROVISIONING)" in titles
    assert not any(t.startswith("Certificate expire") for t in titles)


def test_self_managed_remediation_uses_deadline_dates() -> None:
    import datetime as dt

    from shorsighted.sources.inventory import Fact, Inventory

    fact = Fact(kind="gcp_ssl_certificate", account=P, resource="c", data={"type": "SELF_MANAGED"})
    inv = Inventory(facts=[fact])

    def remediation(ctx: CheckContext) -> str:
        f = next(
            f
            for f in check_cloud(inv, ctx)
            if f.title == "Self-managed certificate does not auto-renew"
        )
        return f.remediation

    assert "100 days on 2027-03-15 and 47 days by 2029" in remediation(CTX)
    moved = [
        d.model_copy(update={"date": dt.date(2027, 6, 1)}) if d.id == "cabf-lifetime-100d" else d
        for d in load_bundled()
    ]
    assert "100 days on 2027-06-01" in remediation(
        CheckContext(deadlines=DeadlineSet(moved), now=NOW)
    )
    # Deadline missing (e.g. a replaced deadline file): fall back to the known date.
    none = CheckContext(deadlines=DeadlineSet([]), now=NOW)
    assert "100 days on 2027-03-15 and 47 days by 2029" in remediation(none)


def test_api_not_enabled_is_silent(cloud: FakeCloud) -> None:
    cloud.routes[f"/v1/projects/{P}/locations/-/certificates"] = (
        403,
        {
            "error": {
                "code": 403,
                "message": "Certificate Manager API has not been used in project 1 before",
            }
        },
    )
    inv = _collect(cloud)
    assert not any("certificate manager" in w for w in inv.warnings)


def test_denied_is_warning(cloud: FakeCloud) -> None:
    cloud.routes[f"{C}/global/firewalls"] = (
        403,
        {"error": {"code": 403, "message": "Required 'compute.firewalls.list'"}},
    )
    inv = _collect(cloud)
    assert any("firewall ssh: access denied" in w for w in inv.warnings)


def test_ssl_certificates_fetched_once_per_project(cloud: FakeCloud) -> None:
    inv = _collect(cloud)
    urls = [
        u for _, u in cloud.requests if u.split("?", 1)[0].endswith("/aggregated/sslCertificates")
    ]
    assert len(urls) == 1
    # Both consumers still saw the list: LB domains and the certificate facts.
    assert any(f.kind == "gcp_ssl_certificate" for f in inv.facts)
    proxy = next(f for f in inv.facts if f.name == "web-proxy")
    assert proxy.data["domains"] == ["api.example.com", "shop.example.com"]


def test_ssl_certificates_fetched_for_lb_only(cloud: FakeCloud) -> None:
    inv = _collect(cloud, services={"lb"})
    assert not any(f.kind == "gcp_ssl_certificate" for f in inv.facts)
    proxy = next(f for f in inv.facts if f.name == "web-proxy")
    assert proxy.data["domains"] == ["api.example.com", "shop.example.com"]


def test_unknown_service_rejected(cloud: FakeCloud) -> None:
    with pytest.raises(SourceError, match="unknown GCP service"):
        _collect(cloud, services={"lb", "nope"})


@pytest.mark.parametrize(
    ("rule", "open_"),
    [
        (
            {"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["*"]}]},
            True,
        ),
        (
            {"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
            True,
        ),
        (
            {
                "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["1-1024"]}],
            },
            True,
        ),
        (
            {"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp"}]},
            True,
        ),  # all tcp ports
        ({"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]}, True),
        ({"sourceRanges": ["::/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}, True),
        (
            {"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "udp", "ports": ["22"]}]},
            False,
        ),
        (
            {"sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
            False,
        ),
        (
            {"sourceRanges": ["0.0.0.0/0"], "disabled": True, "allowed": [{"IPProtocol": "tcp"}]},
            False,
        ),
        (
            {
                "sourceRanges": ["0.0.0.0/0"],
                "direction": "EGRESS",
                "allowed": [{"IPProtocol": "tcp"}],
            },
            False,
        ),
    ],
)
def test_ssh_rule_matching(rule: dict[str, Any], open_: bool) -> None:
    assert gcp.ssh_open_rule(rule) is open_


def _ssh_inputs(cloud: FakeCloud, *extra: dict[str, Any]) -> set[str]:
    cloud.routes[f"{C}/global/firewalls"]["items"].extend(extra)
    inv = _collect(cloud, services={"firewall"})
    return {i.value for i in inv.inputs if i.protocol == "ssh"}


def _deny(**kw: Any) -> dict[str, Any]:
    return {
        "name": "deny-ssh",
        "network": f"{LINK}/global/networks/default",
        "sourceRanges": ["0.0.0.0/0"],
        "denied": [{"IPProtocol": "tcp", "ports": ["22"]}],
        **kw,
    }


def test_firewall_deny_rule_shadows_allow(cloud: FakeCloud) -> None:
    assert _ssh_inputs(cloud, _deny(priority=900)) == set()
    # Deny wins a priority tie; the allow-ssh fixture rule has the default 1000.
    assert _ssh_inputs(FakeCloud(_routes()), _deny(priority=1000)) == set()


@pytest.mark.parametrize(
    "deny",
    [
        _deny(priority=1100),  # evaluated after the allow
        _deny(priority=900, targetTags=["web"]),  # applies to other instances
        _deny(priority=900, sourceRanges=["::/0"]),  # IPv6 only; the allow is IPv4
        _deny(priority=900, denied=[{"IPProtocol": "tcp", "ports": ["3389"]}]),
        _deny(priority=900, disabled=True),
        _deny(priority=900, network=f"{LINK}/global/networks/other"),
        _deny(priority=900, destinationRanges=["10.0.0.5/32"]),  # may not cover the instance
    ],
)
def test_firewall_deny_rule_that_does_not_apply(cloud: FakeCloud, deny: dict[str, Any]) -> None:
    assert _ssh_inputs(cloud, deny) == {"35.9.9.9"}


def test_firewall_deny_scoped_to_the_instance(cloud: FakeCloud) -> None:
    assert _ssh_inputs(cloud, _deny(priority=900, targetTags=["bastion"])) == set()
    inv = gcp.collect(gcp.GcpOptions(client=cloud.client(), services={"firewall"}))
    (fact,) = [f for f in inv.facts if f.kind == "gcp_firewall_ssh"]
    assert fact.data["public_addresses"] == []  # rule still listed, as not reaching anything


def test_gcp_service_account_jwt_grant(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    sa = tmp_path / "sa.json"
    sa.write_text(
        json.dumps(
            {
                "type": "service_account",
                "client_email": "ro@p.iam.gserviceaccount.com",
                "private_key": pem,
                "private_key_id": "k1",
            }
        )
    )
    sent: list[dict[str, str]] = []

    def post(url: str, form: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
        assert url == auth.GCP_TOKEN_URL
        sent.append(form)
        return {"access_token": "ya29.test", "expires_in": 3600}

    token, desc = auth.gcp_token(env={"GOOGLE_APPLICATION_CREDENTIALS": str(sa)}, post=post)
    assert token() == "ya29.test" and token() == "ya29.test"
    assert len(sent) == 1  # cached
    assert "ro@p.iam" in desc
    import base64

    claims = json.loads(base64.urlsafe_b64decode(sent[0]["assertion"].split(".")[1] + "=="))
    assert claims["scope"] == auth.GCP_SCOPE  # read-only scope


def test_azure_service_principal(monkeypatch: pytest.MonkeyPatch) -> None:
    def post(url: str, form: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
        assert url == "https://login.microsoftonline.com/t1/oauth2/v2.0/token"
        assert form["scope"] == auth.AZURE_SCOPE and form["grant_type"] == "client_credentials"
        return {"access_token": "eyJ.test", "expires_in": 3599}

    env = {"AZURE_TENANT_ID": "t1", "AZURE_CLIENT_ID": "c1", "AZURE_CLIENT_SECRET": "s"}
    token, desc = auth.azure_token(env=env, post=post, which=lambda _c: None)
    assert token() == "eyJ.test" and "c1" in desc


def test_no_credentials_message() -> None:
    with pytest.raises(auth.CredentialError, match="az login"):
        auth.azure_token(env={}, which=lambda _c: None)
    with pytest.raises(auth.CredentialError, match="application-default login"):
        auth.gcp_token(env={"CLOUDSDK_CONFIG": "/nonexistent"}, which=lambda _c: None)


def test_token_post_refuses_http() -> None:
    with pytest.raises(auth.CredentialError, match="non-HTTPS"):
        auth._post_form("http://evil.example/token", {}, {})
