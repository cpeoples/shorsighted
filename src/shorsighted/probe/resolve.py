"""DNS resolution with dnspython (not the OS resolver), for consistent A/AAAA results."""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.resolver


class DnsError(Exception):
    pass


@dataclass
class ResolveOptions:
    resolver_ip: str | None = None
    ipv4: bool = True
    ipv6: bool = True
    timeout: float = 5.0


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def make_resolver(opts: ResolveOptions) -> dns.asyncresolver.Resolver:
    if opts.resolver_ip:
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers = [opts.resolver_ip]
    else:
        try:
            r = dns.asyncresolver.Resolver()  # system config (resolv.conf / registry)
        except dns.resolver.NoResolverConfiguration:  # pragma: no cover - odd hosts
            r = dns.asyncresolver.Resolver(configure=False)
            r.nameservers = ["1.1.1.1", "8.8.8.8"]
    r.lifetime = opts.timeout
    r.timeout = min(opts.timeout, 2.0)
    return r


async def resolve(
    host: str, opts: ResolveOptions, resolver: dns.asyncresolver.Resolver | None = None
) -> list[str]:
    host = host.strip("[]")
    if is_ip(host):
        ip = ipaddress.ip_address(host)
        if (ip.version == 4 and not opts.ipv4) or (ip.version == 6 and not opts.ipv6):
            raise DnsError(f"{host} excluded by --ipv4-only/--ipv6-only")
        return [str(ip)]
    r = resolver or make_resolver(opts)

    async def lookup(rdtype: str) -> tuple[list[str], str | None]:
        try:
            answer = await r.resolve(host, rdtype)
        except dns.resolver.NXDOMAIN as exc:
            raise DnsError(f"NXDOMAIN: {host}") from exc
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers) as exc:
            return [], f"{rdtype}: {type(exc).__name__}"
        except dns.exception.Timeout:
            return [], f"{rdtype}: timeout"
        except dns.exception.DNSException as exc:
            return [], f"{rdtype}: {exc}"
        return [rr.to_text() for rr in answer], None

    rdtypes = [t for t, enabled in (("A", opts.ipv4), ("AAAA", opts.ipv6)) if enabled]
    answers = await asyncio.gather(*(lookup(t) for t in rdtypes), return_exceptions=True)
    ips: list[str] = []
    errors: list[str] = []
    for answer in answers:
        if isinstance(answer, BaseException):
            raise answer
        ips += answer[0]
        if answer[1]:
            errors.append(answer[1])
    if not ips:
        raise DnsError(f"no addresses for {host} ({'; '.join(errors) or 'no records'})")
    return sorted(set(ips), key=lambda s: (":" in s, s))
