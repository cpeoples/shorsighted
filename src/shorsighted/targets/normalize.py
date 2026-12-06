"""Normalize raw inputs into Targets: lowercase, IDNA 2008, URL stripping, ports."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from urllib.parse import urlsplit

import idna

from shorsighted import protocols as P
from shorsighted.models import Provenance, RawInput, Target
from shorsighted.probe.resolve import is_ip as is_ip  # re-exported for mcp_server

DEFAULT_PORT = 443

_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
# inet_aton spellings: 127.1, 2130706433, 0x7f000001, 0177.0.0.1.
_LEGACY_IPV4_RE = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}$", re.I)


class NormalizeError(ValueError):
    pass


def display_target(value: str) -> str:
    """A target as safe to print: userinfo, path, query and fragment removed.

    Targets are often pasted URLs, and those carry credentials and tokens.
    """
    text = value.strip()
    scheme, sep, rest = text.partition("://") if "://" in text else ("", "", text)
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    trimmed = "/..." if len(authority) < len(rest) else ""
    return f"{scheme}{sep}{authority.rsplit('@', 1)[-1]}{trimmed}"


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address:
    """inet_aton semantics: the last part fills the remaining bytes; 0x is hex, leading 0 octal."""
    try:
        parts = [
            int(p, 0) if p[:2].lower() == "0x" else int(p, 8 if p[:1] == "0" else 10)
            for p in host.split(".")
        ]
    except ValueError as exc:
        raise NormalizeError(f"invalid IPv4 address {host!r}") from exc
    *head, last = parts
    if any(p > 255 for p in head) or last >= 256 ** (4 - len(head)):
        raise NormalizeError(f"invalid IPv4 address {host!r}")
    value = last
    for i, p in enumerate(head):
        value |= p << (24 - 8 * i)
    return ipaddress.IPv4Address(value)


def normalize_host(host: str) -> str:
    host = host.strip().strip("[]").rstrip(".")
    if not host:
        raise NormalizeError("empty host")
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        pass
    else:
        # Python < 3.13 prints IPv4-mapped addresses as hex (::ffff:c000:201).
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return f"::ffff:{ip.ipv4_mapped}"
        return str(ip)
    if _LEGACY_IPV4_RE.match(host):
        # Connect calls read these as IPv4, so treat them as the address they mean.
        return str(_legacy_ipv4(host))
    if "*" in host:
        raise NormalizeError(f"wildcard host {host!r} cannot be probed")
    if any(c.isspace() for c in host):
        raise NormalizeError(f"invalid host {host!r}")
    lowered = host.lower()
    if lowered.isascii():
        ascii_host = lowered
    else:
        try:
            ascii_host = idna.encode(lowered, uts46=True, transitional=False).decode("ascii")
        except idna.IDNAError as exc:
            raise NormalizeError(f"invalid internationalized name {host!r}: {exc}") from exc
    if len(ascii_host) > 253:
        raise NormalizeError("hostname longer than 253 characters")
    labels = ascii_host.split(".")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise NormalizeError(f"invalid hostname label {label!r} in {host!r}")
    if "xn--" in ascii_host:
        try:
            idna.decode(ascii_host)
        except idna.IDNAError as exc:
            raise NormalizeError(f"invalid punycode in {host!r}: {exc}") from exc
    return ascii_host


def _port(value: str, origin: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise NormalizeError(f"invalid port {value!r} in {display_target(origin)!r}") from exc
    if not 1 <= port <= 65535:
        raise NormalizeError(f"port {port} out of range in {display_target(origin)!r}")
    return port


def split_target(value: str) -> tuple[str, int | None, str | None]:
    """Return (host, port or None, scheme or None) from any accepted spelling."""
    text = value.strip()
    if not text:
        raise NormalizeError("empty target")
    scheme: str | None = None
    if "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError as exc:
            raise NormalizeError(f"invalid URL {display_target(text)!r}: {exc}") from exc
        scheme = parts.scheme.lower() or None
        netloc = parts.netloc.rsplit("@", 1)[-1]
        if not netloc:
            raise NormalizeError(f"URL without host: {display_target(text)!r}")
        text = netloc
    else:
        text = re.split(r"[/?#]", text, maxsplit=1)[0]
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise NormalizeError(f"unterminated IPv6 literal in {display_target(value)!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if rest and not rest.startswith(":"):
            raise NormalizeError(f"unexpected text after IPv6 literal in {display_target(value)!r}")
        port = _port(rest[1:], value) if rest[1:] else None
        return host, port, scheme
    if text.count(":") > 1:
        return text, None, scheme  # bare IPv6
    if ":" in text:
        host, _, p = text.partition(":")
        return host, _port(p, value) if p else None, scheme
    return text, None, scheme


def normalize(raw: RawInput, default_ports: Sequence[int] = (DEFAULT_PORT,)) -> list[Target]:
    """Turn one raw input into Targets (one per port).

    Protocol precedence: explicit ``protocol`` > URL scheme > well-known port
    (25/587 smtp, 143 imap, 110 pop3, 21 ftp, 389 ldap, 5432 postgres,
    5222/5269 xmpp, 22 ssh) > tls.
    """
    host_part, port, scheme = split_target(raw.value)
    host = normalize_host(host_part)
    protocol: str | None = None
    if raw.protocol:
        try:
            protocol = P.canonical(raw.protocol)
        except ValueError as exc:
            raise NormalizeError(str(exc)) from exc
    scheme_proto, scheme_port = P.SCHEMES.get(scheme or "", (None, None))
    protocol = protocol or scheme_proto
    if protocol in P.MAIL_DISCOVERY and is_ip(host):
        raise NormalizeError(f"{protocol}:// needs a mail domain, not an IP address ({host})")
    if port is not None:
        ports = [port]
    elif raw.port is not None:
        ports = [raw.port]
    elif scheme_port is not None:
        ports = [scheme_port]
    elif protocol is not None and protocol != "tls":
        ports = [P.DEFAULT_PORT[protocol]]
    else:
        ports = list(default_ports) or [DEFAULT_PORT]
    sni = normalize_host(raw.sni) if raw.sni else None
    if sni == host:
        sni = None
    prov = Provenance(source=raw.source, detail=raw.location or display_target(raw.value))
    out: list[Target] = []
    for p in ports:
        proto = protocol or P.PORT_PROTOCOL.get(p, "tls")
        out.append(
            Target(
                host=host,
                port=p,
                protocol=proto,
                sni=sni if proto not in ("ssh", *P.MAIL_DISCOVERY) else None,
                tags=list(dict.fromkeys(raw.tags)),
                owner=raw.owner,
                provenance=[prov],
                probe_skipped=raw.probe_skipped,
                resources=[raw.resource] if raw.resource else [],
            )
        )
    return out


def parse_ports(spec: str | Sequence[int] | None) -> list[int]:
    if spec is None:
        return [DEFAULT_PORT]
    if isinstance(spec, str):
        items = [s.strip() for s in spec.split(",") if s.strip()]
        ports = [_port(s, spec) for s in items]
    else:
        ports = [_port(str(s), str(spec)) for s in spec]
    return list(dict.fromkeys(ports)) or [DEFAULT_PORT]
