"""Azure collector + SSD-CLOUD-CONFIG against a fake ARM API."""

from __future__ import annotations

from typing import Any

import pytest

from shorsighted.checks.cloud_config import check_cloud
from shorsighted.models import Severity
from shorsighted.sources import azure
from shorsighted.sources.cloud.http import CloudApiError, ReadOnlyClient
from shorsighted.sources.errors import SourceError
from shorsighted.targets.normalize import normalize
from tests.fixtures.builders import CTX
from tests.fixtures.cloud_api import FakeCloud, arm_list

SUB = "00000000-0000-0000-0000-000000000001"
S = f"/subscriptions/{SUB}"
RG = f"{S}/resourceGroups/web"


def _routes() -> dict[str, Any]:
    pip_id = f"{RG}/providers/Microsoft.Network/publicIPAddresses/gw-ip"
    vm_pip = f"{RG}/providers/Microsoft.Network/publicIPAddresses/vm-ip"
    nsg_id = f"{RG}/providers/Microsoft.Network/networkSecurityGroups/vm-nsg"
    zone_id = f"{RG}/providers/Microsoft.Network/dnszones/example.com"
    fd_id = f"{RG}/providers/Microsoft.Cdn/profiles/edge"
    site_id = f"{RG}/providers/Microsoft.Web/sites/shop"
    return {
        "/subscriptions": arm_list(
            {"subscriptionId": SUB, "state": "Enabled"},
            {"subscriptionId": "disabled-sub", "state": "Disabled"},
        ),
        # DNS: apex A, www CNAME, wildcard, MX, TXT (ignored); paged recordsets
        f"{S}/providers/Microsoft.Network/dnszones": arm_list(
            {"id": zone_id, "name": "example.com"}
        ),
        f"{zone_id}/recordsets": arm_list(
            {"name": "@", "type": "Microsoft.Network/dnszones/A"},
            {"name": "www", "type": "Microsoft.Network/dnszones/CNAME"},
            next_link=f"https://management.azure.com{zone_id}/recordsets/page2?api-version=2018-05-01",
        ),
        f"{zone_id}/recordsets/page2": arm_list(
            {"name": "*", "type": "Microsoft.Network/dnszones/A"},
            {"name": "@", "type": "Microsoft.Network/dnszones/MX"},
            {"name": "@", "type": "Microsoft.Network/dnszones/TXT"},
        ),
        f"{S}/providers/Microsoft.Network/privateDnsZones": arm_list(
            {
                "id": f"{RG}/providers/Microsoft.Network/privateDnsZones/corp.internal",
                "name": "corp.internal",
            }
        ),
        # Front Door Standard: endpoint + custom domain on TLS 1.0
        f"{S}/providers/Microsoft.Cdn/profiles": arm_list(
            {
                "id": fd_id,
                "name": "edge",
                "sku": {"name": "Standard_AzureFrontDoor"},
                "location": "Global",
            },
            {
                "id": f"{RG}/providers/Microsoft.Cdn/profiles/old",
                "name": "old",
                "sku": {"name": "Standard_Microsoft"},
            },
        ),
        f"{fd_id}/afdEndpoints": arm_list(
            {"id": f"{fd_id}/afdEndpoints/ep", "properties": {"hostName": "ep-abc.z01.azurefd.net"}}
        ),
        f"{fd_id}/customDomains": arm_list(
            {
                "id": f"{fd_id}/customDomains/cdn",
                "name": "cdn",
                "properties": {
                    "hostName": "cdn.example.com",
                    "tlsSettings": {
                        "minimumTlsVersion": "TLS10",
                        "certificateType": "ManagedCertificate",
                    },
                    "domainValidationState": "Approved",
                },
            }
        ),
        f"{S}/providers/Microsoft.Network/frontDoors": arm_list(),
        # Application Gateway with no sslPolicy (= TLS 1.0 default) and a public IP
        f"{S}/providers/Microsoft.Network/applicationGateways": arm_list(
            {
                "id": f"{RG}/providers/Microsoft.Network/applicationGateways/gw",
                "name": "gw",
                "location": "westeurope",
                "properties": {
                    "sku": {"tier": "WAF_v2"},
                    "httpListeners": [
                        {"properties": {"protocol": "Https", "hostNames": ["app.example.com"]}},
                        {"properties": {"protocol": "Http", "hostName": "plain.example.com"}},
                    ],
                    "frontendIPConfigurations": [
                        {"properties": {"publicIPAddress": {"id": pip_id}}}
                    ],
                },
            }
        ),
        f"{S}/providers/Microsoft.Network/publicIPAddresses": arm_list(
            {"id": pip_id, "properties": {"ipAddress": "20.0.0.1"}},
            {"id": vm_pip, "properties": {"ipAddress": "20.0.0.9"}},
        ),
        # App Service on TLS 1.1 with SCM on 1.0, plus a soon-expiring uploaded cert
        f"{S}/providers/Microsoft.Web/sites": arm_list(
            {
                "id": site_id,
                "name": "shop",
                "location": "eastus",
                "properties": {
                    "state": "Running",
                    "hostNames": ["shop.azurewebsites.net", "shop.example.com"],
                    "httpsOnly": False,
                },
            },
            {
                "id": f"{RG}/providers/Microsoft.Web/sites/stopped",
                "name": "stopped",
                "properties": {"state": "Stopped"},
            },
        ),
        f"{site_id}/config/web": {
            "properties": {"minTlsVersion": "1.1", "scmMinTlsVersion": "1.0"}
        },
        f"{S}/providers/Microsoft.Web/certificates": arm_list(
            {
                "id": f"{RG}/providers/Microsoft.Web/certificates/shop-cert",
                "name": "shop-cert",
                "location": "eastus",
                "properties": {
                    "subjectName": "shop.example.com",
                    "hostNames": ["shop.example.com"],
                    "expirationDate": "2026-12-20T00:00:00Z",
                    "issuer": "Some CA",
                },
            }
        ),
        # NSG allowing SSH from Internet on a NIC with a public IP
        f"{S}/providers/Microsoft.Network/networkSecurityGroups": arm_list(
            {
                "id": nsg_id,
                "name": "vm-nsg",
                "location": "eastus",
                "properties": {
                    "securityRules": [
                        {
                            "name": "ssh-any",
                            "properties": {
                                "direction": "Inbound",
                                "access": "Allow",
                                "protocol": "Tcp",
                                "sourceAddressPrefix": "Internet",
                                "destinationPortRange": "20-25",
                            },
                        },
                        {
                            "name": "ssh-office",
                            "properties": {
                                "direction": "Inbound",
                                "access": "Allow",
                                "protocol": "Tcp",
                                "sourceAddressPrefix": "203.0.113.0/24",
                                "destinationPortRange": "22",
                            },
                        },
                    ]
                },
            }
        ),
        f"{S}/providers/Microsoft.Network/networkInterfaces": arm_list(
            {
                "id": f"{RG}/providers/Microsoft.Network/networkInterfaces/vm-nic",
                "properties": {
                    "networkSecurityGroup": {"id": nsg_id},
                    "ipConfigurations": [{"properties": {"publicIPAddress": {"id": vm_pip}}}],
                },
            }
        ),
    }


@pytest.fixture
def cloud() -> FakeCloud:
    return FakeCloud(_routes())


def _collect(cloud: FakeCloud, **kw: Any):  # type: ignore[no-untyped-def]
    return azure.collect(azure.AzureOptions(client=cloud.client(), **kw))


def test_inventory_inputs(cloud: FakeCloud) -> None:
    inv = _collect(cloud)
    vals = {(i.value, i.port, i.protocol) for i in inv.inputs}
    assert ("example.com", None, None) in vals
    assert ("www.example.com", None, None) in vals
    assert ("mx://example.com", None, None) in vals
    assert ("ep-abc.z01.azurefd.net", None, None) in vals
    assert ("cdn.example.com", None, None) in vals
    assert ("app.example.com", None, None) in vals
    assert ("plain.example.com", None, None) not in vals  # HTTP-only listener
    assert ("shop.example.com", None, None) in vals
    assert ("20.0.0.9", 22, "ssh") in vals
    assert not any(v.startswith("*") for v, _, _ in vals)
    for i in inv.inputs:  # every input must survive normalization
        assert normalize(i), i.value
    assert any("wildcard" in w for w in inv.warnings)
    # The disabled subscription is not scanned; stopped sites are skipped.
    assert not any("disabled-sub" in u for _, u in cloud.requests)
    assert not any("/sites/stopped/" in u for _, u in cloud.requests)


def test_only_get_requests(cloud: FakeCloud) -> None:
    _collect(cloud, include_private=True)
    assert cloud.methods == {"GET"}
    assert all(u.startswith("https://management.azure.com/") for _, u in cloud.requests)


def test_private_dns_uses_its_own_api_version(cloud: FakeCloud) -> None:
    # privateDnsZones has no 2018-05-01 (that is the public dnszones API); ARM would 400.
    _collect(cloud, include_private=True)
    (url,) = [u for _, u in cloud.requests if "/privateDnsZones" in u]
    assert "api-version=2020-06-01" in url


def test_findings(cloud: FakeCloud) -> None:
    fs = {f.title: f for f in check_cloud(_collect(cloud), CTX)}
    assert (
        fs["Front Door custom domain allows legacy TLS (minimum TLS10)"].severity == Severity.MEDIUM
    )
    gw = fs[
        "Application Gateway SSL policy default (AppGwSslPolicy20150501) allows legacy TLS (TLSv1_0)"
    ]
    assert gw.severity == Severity.MEDIUM and gw.evidence["subscription"] == SUB
    assert "App Service site allows TLS 1.1" in fs
    assert "App Service SCM/Kudu endpoint allows TLS 1.0" in fs
    assert "App Service accepts plain HTTP (httpsOnly is off)" in fs
    assert fs["Self-managed certificate does not auto-renew"].deadline_id == "cabf-lifetime-100d"
    assert fs["Certificate expires in 14 days"].severity == Severity.HIGH
    ssh = fs["NSG vm-nsg allows SSH (22) from the internet to 1 public address(es)"]
    assert ssh.evidence["rules"] == ["ssh-any"]  # office-only rule is not internet-facing


def test_modern_config_has_no_findings() -> None:
    routes = _routes()
    gw = routes[f"{S}/providers/Microsoft.Network/applicationGateways"]["value"][0]
    gw["properties"]["sslPolicy"] = {
        "policyType": "Predefined",
        "policyName": "AppGwSslPolicy20220101S",
    }
    cd = routes[f"{RG}/providers/Microsoft.Cdn/profiles/edge/customDomains"]["value"][0]
    cd["properties"]["tlsSettings"]["minimumTlsVersion"] = "TLS12"
    routes[f"{RG}/providers/Microsoft.Web/sites/shop/config/web"] = {
        "properties": {"minTlsVersion": "1.2", "scmMinTlsVersion": "1.2"}
    }
    inv = azure.collect(
        azure.AzureOptions(client=FakeCloud(routes).client(), services={"frontdoor", "appgw"})
    )
    assert [f.title for f in check_cloud(inv, CTX) if not f.passed] == []


def test_denied_service_is_a_warning_not_a_crash(cloud: FakeCloud) -> None:
    cloud.routes[f"{S}/providers/Microsoft.Web/sites"] = (
        403,
        {"error": {"code": "AuthorizationFailed", "message": "no"}},
    )
    inv = _collect(cloud)
    assert any("app service: access denied (needs Reader)" in w for w in inv.warnings)
    assert any(i.value == "cdn.example.com" for i in inv.inputs)  # other services still ran


def test_unregistered_provider_is_silent(cloud: FakeCloud) -> None:
    cloud.routes[f"{S}/providers/Microsoft.Cdn/profiles"] = (
        409,
        {
            "error": {
                "code": "SubscriptionNotRegistered",
                "message": "The subscription is not registered",
            }
        },
    )
    inv = _collect(cloud)
    assert not any("frontdoor" in w for w in inv.warnings)


def test_explicit_subscription_skips_listing(cloud: FakeCloud) -> None:
    _collect(cloud, subscriptions=[SUB], services={"dns"})
    assert not any(u.endswith("/subscriptions?api-version=2022-12-01") for _, u in cloud.requests)


def test_no_subscriptions_visible_is_an_error() -> None:
    cloud = FakeCloud({"/subscriptions": (401, {"error": {"code": "InvalidAuthenticationToken"}})})
    with pytest.raises(SourceError, match="cannot list subscriptions"):
        azure.collect(azure.AzureOptions(client=cloud.client()))


@pytest.mark.parametrize(
    ("policy", "want"),
    [
        (None, "TLSv1_0"),
        ({"policyType": "Predefined", "policyName": "AppGwSslPolicy20170401"}, "TLSv1_1"),
        ({"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101"}, "TLSv1_2"),
        ({"policyType": "CustomV2", "minProtocolVersion": "TLSv1_3"}, "TLSv1_3"),
    ],
)
def test_appgw_policy_minimum(policy: dict[str, Any] | None, want: str) -> None:
    assert azure.appgw_min_tls(policy)[1] == want


def test_client_refuses_non_get_and_http() -> None:
    from shorsighted.sources.cloud.http import urllib_transport

    send = urllib_transport()
    with pytest.raises(ValueError, match="GET-over-HTTPS"):
        send("DELETE", "https://management.azure.com/x", {})
    with pytest.raises(ValueError, match="GET-over-HTTPS"):
        send("GET", "http://management.azure.com/x", {})
    with pytest.raises(ValueError, match="non-HTTPS"):
        ReadOnlyClient(lambda: "t", transport=FakeCloud()).get("http://example.com")


def test_retries_on_throttle(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def flaky(method: str, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        calls["n"] += 1
        return (429, b"{}") if calls["n"] < 3 else (200, b'{"ok": 1}')

    monkeypatch.setattr("shorsighted.sources.cloud.http.time.sleep", lambda _s: None)
    assert ReadOnlyClient(lambda: "t", transport=flaky).get("https://x.example/a") == {"ok": 1}
    assert calls["n"] == 3


def test_api_error_parsing() -> None:
    cloud = FakeCloud({"/x": (403, {"error": {"code": "AuthorizationFailed", "message": "nope"}})})
    with pytest.raises(CloudApiError) as e:
        cloud.client().get("https://management.azure.com/x")
    assert e.value.denied and e.value.code == "AuthorizationFailed"


def test_public_ips_listed_once_per_subscription(cloud: FakeCloud) -> None:
    inv = _collect(cloud, services={"appgw", "nsg"})
    assert any(i.source == "azure:nsg" for i in inv.inputs)
    pip_calls = [u for _m, u in cloud.requests if "/publicIPAddresses?" in u]
    assert len(pip_calls) == 1


def _nsg_rule(name: str, access: str, priority: int, src: str = "Internet", **kw: Any) -> Any:
    props = {
        "direction": "Inbound",
        "access": access,
        "priority": priority,
        "protocol": "Tcp",
        "sourceAddressPrefix": src,
        "destinationPortRange": "22",
        **kw,
    }
    return {"name": name, "properties": props}


@pytest.mark.parametrize(
    ("rules", "want"),
    [
        ([_nsg_rule("allow", "Allow", 200)], ["allow"]),
        # A higher-priority (lower number) Deny from the internet shadows the Allow.
        ([_nsg_rule("allow", "Allow", 200), _nsg_rule("deny", "Deny", 100)], []),
        ([_nsg_rule("allow", "Allow", 200), _nsg_rule("deny", "Deny", 100, src="*")], []),
        # A Deny evaluated after the Allow doesn't matter.
        ([_nsg_rule("allow", "Allow", 100), _nsg_rule("deny", "Deny", 200)], ["allow"]),
        # Deny for another port, another protocol, or only some destinations: still open.
        (
            [
                _nsg_rule("allow", "Allow", 200, destinationPortRange="*"),
                _nsg_rule("deny", "Deny", 100, destinationPortRange="3389"),
            ],
            ["allow"],
        ),
        (
            [_nsg_rule("allow", "Allow", 200), _nsg_rule("deny", "Deny", 100, protocol="Udp")],
            ["allow"],
        ),
        (
            [
                _nsg_rule("allow", "Allow", 200),
                _nsg_rule("deny", "Deny", 100, destinationAddressPrefix="10.0.0.4"),
            ],
            ["allow"],
        ),
        (
            [
                _nsg_rule("allow", "Allow", 200),
                _nsg_rule(
                    "deny", "Deny", 100, destinationApplicationSecurityGroups=[{"id": "asg"}]
                ),
            ],
            ["allow"],
        ),
        # Deny on IPv4 only leaves the IPv6 Allow open.
        (
            [
                _nsg_rule("allow6", "Allow", 200, src="::/0"),
                _nsg_rule("deny4", "Deny", 100, src="0.0.0.0/0"),
            ],
            ["allow6"],
        ),
    ],
)
def test_nsg_deny_rules_and_priority(rules: list[Any], want: list[str]) -> None:
    assert azure.ssh_open_rules(rules) == want


def test_nic_behind_closed_subnet_nsg_is_not_exposed(cloud: FakeCloud) -> None:
    """Inbound traffic needs both the subnet NSG and the NIC NSG to allow it."""
    subnet = f"{S}/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
    nsgs = cloud.routes[f"{S}/providers/Microsoft.Network/networkSecurityGroups"]["value"]
    nsgs.append(
        {
            "id": f"{RG}/providers/Microsoft.Network/networkSecurityGroups/subnet-nsg",
            "name": "subnet-nsg",
            "properties": {"securityRules": [], "subnets": [{"id": subnet}]},
        }
    )
    nic = cloud.routes[f"{S}/providers/Microsoft.Network/networkInterfaces"]["value"][0]
    nic["properties"]["ipConfigurations"][0]["properties"]["subnet"] = {"id": subnet}
    inv = _collect(cloud, services={"nsg"})
    assert not any(i.protocol == "ssh" for i in inv.inputs)
    (fact,) = [f for f in inv.facts if f.kind == "azure_nsg_ssh"]
    assert fact.data["public_addresses"] == []
