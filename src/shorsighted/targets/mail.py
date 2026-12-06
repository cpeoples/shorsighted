"""Expand mail domains (``mail://example.com``, ``mx://example.com``) into endpoints.

* MX records -> SMTP STARTTLS on port 25, in preference order (RFC 5321).
  A domain without MX records falls back to its own A/AAAA ("implicit MX",
  RFC 5321 section 5.1); a null MX (``0 .``, RFC 7505) means the domain
  accepts no mail, so nothing is probed.
* ``mail://`` also follows RFC 6186 SRV records for submission, IMAP and
  POP3. A target of ``.`` means "service deliberately not provided" (Gmail
  publishes this for plaintext IMAP), so that service is skipped.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.exception
import dns.resolver

from shorsighted.models import Provenance, Target
from shorsighted.probe.resolve import ResolveOptions, make_resolver
from shorsighted.protocols import MAIL_DISCOVERY
from shorsighted.targets.dedupe import dedupe

MAX_MX = 10
MAX_CONCURRENT_DOMAINS = 50

# RFC 6186 (and RFC 8314 for submissions) service labels -> protocol.
SRV_SERVICES: tuple[tuple[str, str], ...] = (
    ("_submission._tcp", "smtp"),
    ("_submissions._tcp", "tls"),
    ("_imap._tcp", "imap"),
    ("_imaps._tcp", "tls"),
    ("_pop3._tcp", "pop3"),
    ("_pop3s._tcp", "tls"),
)


@dataclass
class Expansion:
    targets: list[Target] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _host(name: object) -> str:
    return str(name).rstrip(".").lower()


def _child(base: Target, host: str, port: int, protocol: str, detail: str) -> Target:
    return Target(
        host=host,
        port=port,
        protocol=protocol,
        tags=list(dict.fromkeys([*base.tags, f"mail:{base.host}"])),
        owner=base.owner,
        provenance=[*base.provenance, Provenance(source="dns:mail", detail=detail)],
        probe_skipped=base.probe_skipped,
        resources=list(base.resources),
    )


async def _mx(base: Target, r: dns.asyncresolver.Resolver, out: Expansion) -> list[Target]:
    domain = base.host
    try:
        answer = await r.resolve(domain, "MX")
    except dns.resolver.NXDOMAIN:
        out.warnings.append(f"mail: {domain} does not exist (NXDOMAIN)")
        return []
    except dns.resolver.NoAnswer:
        out.notes.append(f"mail: {domain} has no MX records; using implicit MX (its A/AAAA)")
        return [_child(base, domain, base.port, "smtp", f"{domain} implicit MX (RFC 5321 5.1)")]
    except dns.exception.DNSException as exc:
        out.warnings.append(f"mail: MX lookup for {domain} failed: {type(exc).__name__}")
        return []
    records = sorted((rr.preference, _host(rr.exchange)) for rr in answer)
    if any(host in ("", ".") for _, host in records):
        out.warnings.append(f"mail: {domain} publishes a null MX (RFC 7505); it accepts no mail")
        return []
    if len(records) > MAX_MX:
        out.warnings.append(
            f"mail: {domain} has {len(records)} MX records; probing the first {MAX_MX}"
        )
        records = records[:MAX_MX]
    return [
        _child(base, host, base.port, "smtp", f"{domain} MX {pref} {host}")
        for pref, host in records
    ]


async def _srv(
    base: Target, r: dns.asyncresolver.Resolver, label: str, protocol: str, out: Expansion
) -> list[Target]:
    name = f"{label}.{base.host}"
    try:
        answer = await r.resolve(name, "SRV")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException as exc:
        out.warnings.append(f"mail: SRV lookup for {name} failed: {type(exc).__name__}")
        return []
    found: list[Target] = []
    for rr in sorted(answer, key=lambda x: (x.priority, -x.weight)):
        host = _host(rr.target)
        if host in ("", ".") or rr.port == 0:
            out.notes.append(f"mail: {name} says the service is not provided")
            continue
        found.append(_child(base, host, int(rr.port), protocol, f"{name} SRV {rr.port} {host}"))
    return found


async def _discover(base: Target, r: dns.asyncresolver.Resolver, out: Expansion) -> list[Target]:
    jobs = [_mx(base, r, out)]
    if base.protocol == "mail":
        jobs += [_srv(base, r, label, proto, out) for label, proto in SRV_SERVICES]
    found: list[Target] = []
    for batch in await asyncio.gather(*jobs):
        found += batch
    if not found:
        out.warnings.append(f"mail: nothing to probe for {base.host}")
    return found


async def expand_mail(
    targets: Sequence[Target],
    opts: ResolveOptions,
    resolver: dns.asyncresolver.Resolver | None = None,
) -> Expansion:
    """Replace mail/mx placeholders with the endpoints DNS says handle the domain."""
    out = Expansion()
    keep = [t for t in targets if t.protocol not in MAIL_DISCOVERY]
    domains = [t for t in targets if t.protocol in MAIL_DISCOVERY]
    if not domains:
        out.targets = list(targets)
        return out
    r = resolver or make_resolver(opts)
    # Each domain is up to seven queries; bound them so a long list doesn't flood
    # one resolver into timeouts that read as "nothing to probe".
    limit = asyncio.Semaphore(MAX_CONCURRENT_DOMAINS)

    async def discover(t: Target) -> list[Target]:
        async with limit:
            return await _discover(t, r, out)

    expanded: list[Target] = []
    for batch in await asyncio.gather(*(discover(t) for t in domains)):
        expanded += batch
    out.targets = dedupe([*keep, *expanded])
    return out
