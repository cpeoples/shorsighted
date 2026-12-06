"""The MCP scan policy guards every protocol, not only HTTPS."""

from __future__ import annotations

import pytest

from shorsighted.mcp_server import PolicyError, ScanPolicy
from shorsighted.models import RawInput
from shorsighted.targets.normalize import normalize

DNS = {"db.internal.example": ["10.1.2.3"], "chat.example": ["93.184.215.14"]}


def check(value: str, **kw: object) -> None:
    policy = ScanPolicy(resolver=lambda h: DNS.get(h, []), **kw)  # type: ignore[arg-type]
    policy.check(normalize(RawInput(value=value)))


@pytest.mark.parametrize(
    "value",
    [
        "ssh://10.0.0.1",
        "postgres://127.0.0.1",
        "smtp://[::1]:25",
        "imaps://192.168.1.1",
        "ldap://db.internal.example",
        "xmpp://db.internal.example",
        "https://user:pw@10.0.0.1/",
        "[::ffff:169.254.169.254]",
    ],
)
def test_private_addresses_are_refused_for_every_scheme(value: str) -> None:
    with pytest.raises(PolicyError, match="non-public address"):
        check(value)


def test_public_starttls_target_is_allowed() -> None:
    check("xmpp://chat.example")


@pytest.mark.parametrize("value", ["ssh://10.0.0.1", "postgres://db.internal.example"])
def test_cidr_allow_list_admits_private_non_https_targets(value: str) -> None:
    check(value, allow=["10.0.0.0/8", "*.internal.example"])


@pytest.mark.parametrize(
    "value",
    [
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1:22",
        "ssh://0x7f.1",
        "[64:ff9b::a9fe:a9fe]",  # NAT64 of 169.254.169.254
        "[::127.0.0.1]",
        "[2002:a9fe:a9fe::1]",  # 6to4 of 169.254.169.254
    ],
)
def test_alternate_spellings_of_internal_addresses_are_refused(value: str) -> None:
    with pytest.raises(PolicyError, match="non-public address"):
        check(value)


def test_nat64_of_a_public_address_is_allowed() -> None:
    check("[64:ff9b::101:101]")
