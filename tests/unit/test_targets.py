"""Target normalization and de-duplication."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from shorsighted.models import RawInput
from shorsighted.targets.dedupe import dedupe
from shorsighted.targets.normalize import (
    NormalizeError,
    normalize,
    normalize_host,
    parse_ports,
    split_target,
)


def one(value: str, **kw: object):  # type: ignore[no-untyped-def]
    out = normalize(RawInput(value=value, **kw))
    assert len(out) == 1
    return out[0]


@pytest.mark.parametrize(
    ("value", "host", "port"),
    [
        ("Example.COM", "example.com", 443),
        ("example.com.", "example.com", 443),
        ("https://example.com/path?q=1#x", "example.com", 443),
        ("https://user:pw@example.com:8443/x", "example.com", 8443),
        ("http://example.com", "example.com", 443),
        ("example.com:8443", "example.com", 8443),
        ("example.com/some/path", "example.com", 443),
        ("[2001:db8::1]:8443", "2001:db8::1", 8443),
        ("[2001:DB8::1]", "2001:db8::1", 443),
        ("2001:db8::1", "2001:db8::1", 443),
        ("192.0.2.7:443", "192.0.2.7", 443),
        ("bücher.example", "xn--bcher-kva.example", 443),
        ("münchen.de", "xn--mnchen-3ya.de", 443),
        ("_dmarc.example.com", "_dmarc.example.com", 443),
    ],
)
def test_normalize(value: str, host: str, port: int) -> None:
    t = one(value)
    assert (t.host, t.port, t.protocol) == (host, port, "tls")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "*.example.com",
        "exa mple.com",
        "-bad.example.com",
        "a" * 64 + ".com",
        "example.com:0",
        "example.com:70000",
        "example.com:http",
        "[2001:db8::1",
        "xn--zz.example",
    ],
)
def test_normalize_rejects(value: str) -> None:
    with pytest.raises(NormalizeError):
        normalize(RawInput(value=value))


def test_ssh_scheme_and_port() -> None:
    t = one("ssh://Git.Example.com")
    assert (t.host, t.port, t.protocol, t.sni) == ("git.example.com", 22, "ssh", None)
    assert t.display == "ssh://git.example.com:22"
    t = one("git.example.com:22")
    assert t.protocol == "ssh"
    t = one("ssh://host.example:2222")
    assert (t.port, t.protocol) == (2222, "ssh")
    t = one("host.example", protocol="ssh", port=2200)
    assert (t.port, t.protocol) == (2200, "ssh")


def test_multiple_default_ports() -> None:
    out = normalize(RawInput(value="example.com"), parse_ports("443,8443,22"))
    assert [(t.port, t.protocol) for t in out] == [(443, "tls"), (8443, "tls"), (22, "ssh")]
    # An explicit port wins over --ports.
    assert [t.port for t in normalize(RawInput(value="example.com:9443"), [443, 8443])] == [9443]


def test_sni_equal_to_host_is_dropped() -> None:
    assert one("example.com", sni="EXAMPLE.com").sni is None
    assert one("192.0.2.1", sni="example.com").sni == "example.com"


def test_parse_ports() -> None:
    assert parse_ports(None) == [443]
    assert parse_ports("443, 8443,443") == [443, 8443]
    with pytest.raises(NormalizeError):
        parse_ports("443,abc")


def test_dedupe_merges_tags_and_provenance() -> None:
    a = normalize(
        RawInput(value="https://Example.com/", source="file", location="a.txt:1", tags=["prod"])
    )
    b = normalize(
        RawInput(value="example.com:443", source="arg", tags=["team-x", "prod"], owner="sec")
    )
    c = normalize(RawInput(value="example.com", sni="other.example"))
    out = dedupe([*a, *b, *c])
    assert len(out) == 2
    merged = out[0]
    assert merged.tags == ["prod", "team-x"]
    assert merged.owner == "sec"
    assert [p.source for p in merged.provenance] == ["file", "arg"]


def test_dedupe_tls_and_ssh_distinct() -> None:
    out = dedupe(
        [*normalize(RawInput(value="h.example:22")), *normalize(RawInput(value="h.example"))]
    )
    assert sorted(t.protocol for t in out) == ["ssh", "tls"]


def test_dedupe_probe_skipped_only_if_all_sources_agree() -> None:
    a = normalize(RawInput(value="x.example", probe_skipped="internal"))
    b = normalize(RawInput(value="x.example"))
    assert dedupe([*a, *b])[0].probe_skipped is None
    assert dedupe([*a, *a])[0].probe_skipped == "internal"


def test_split_target_bare_ipv6() -> None:
    assert split_target("::1") == ("::1", None, None)


labels = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?", fullmatch=True)
tlds = st.from_regex(r"[a-z]{2,6}", fullmatch=True)  # all-numeric names are IPv4 spellings


@given(st.lists(labels, min_size=1, max_size=4), tlds, st.integers(1, 65535))
def test_normalize_is_idempotent(parts: list[str], tld: str, port: int) -> None:
    host = ".".join([*parts, tld])
    t = one(f"{host.upper()}:{port}")
    again = one(f"{t.host}:{t.port}")
    assert (again.host, again.port) == (t.host, t.port) == (host, port)


def test_normalize_host_ip_forms() -> None:
    assert normalize_host("[::FFFF:192.0.2.1]") == "::ffff:192.0.2.1"
    assert normalize_host("fe80::1%en0") == "fe80::1"


@pytest.mark.parametrize(
    ("host", "ip"),
    [
        ("127.1", "127.0.0.1"),
        ("2130706433", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("0177.0.0.1", "127.0.0.1"),
        ("10.1.257", "10.1.1.1"),
    ],
)
def test_inet_aton_spellings_normalize_to_dotted_quad(host: str, ip: str) -> None:
    assert normalize_host(host) == ip


@pytest.mark.parametrize("host", ["999999999999", "256.1.1.1", "08.1.1.1"])
def test_out_of_range_numeric_hosts_are_rejected(host: str) -> None:
    with pytest.raises(NormalizeError, match="invalid IPv4"):
        normalize_host(host)
