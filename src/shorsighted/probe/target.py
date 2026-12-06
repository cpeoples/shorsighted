"""Probe one target: resolve, KEX on every IP, protocol versions, chain fetch.

Failures never raise: they become a ProbeResult with an error status.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import datetime as dt
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from shorsighted.models import (
    ChainObservation,
    KexProbe,
    KexStatus,
    ProbeResult,
    ProbeStatus,
    SshProbe,
    StartTlsInfo,
    Target,
    TlsVersionSupport,
)
from shorsighted.probe.certinfo import chain_info, load_ders
from shorsighted.probe.chain import FetchedChain, fetch_chain
from shorsighted.probe.clienthello import (
    DEFAULT_ALPN,
    TLS10,
    TLS11,
    TLS12,
    VERSION_NAMES,
    WEAK_SUITES,
)
from shorsighted.probe.kexprobe import (
    LEGACY_VERSIONS,
    ProbeOptions,
    fetch_certificates_raw,
    probe_kex,
    probe_sni_required,
    probe_version,
    probe_weak_suites,
)
from shorsighted.probe.resolve import DnsError, ResolveOptions, is_ip, resolve
from shorsighted.probe.scheduler import AddressRefused
from shorsighted.probe.ssh import probe_ssh
from shorsighted.probe.starttls import detect_software
from shorsighted.probe.truststore import TrustStore
from shorsighted.protocols import IMPLICIT_TLS_LABEL, PROBED

IpGate = Callable[[str], contextlib.AbstractAsyncContextManager[None]]
_WEAK_NAMES = {name for name, _ in WEAK_SUITES.values()}


@contextlib.asynccontextmanager
async def _no_gate(_ip: str) -> AsyncIterator[None]:
    yield


@dataclass
class TargetProbeConfig:
    timeout: float = 5.0
    resolve: ResolveOptions = field(default_factory=ResolveOptions)
    check_legacy_versions: bool = True
    check_sni: bool = True
    max_ips: int = 16
    # Extra IPs to fetch the certificate chain from (nodes behind one name differ).
    max_chain_ips: int = 3


async def _raw_chain(
    ip: str, port: int, sni: str | None, tv: TlsVersionSupport, opts: ProbeOptions
) -> list[x509.Certificate]:
    """Fetch the chain over a raw TLS <= 1.2 handshake at the best version the server takes."""
    order = [(TLS12, tv.tls12), (TLS11, tv.tls11), (TLS10, tv.tls10)]
    versions = [v for v, ok in order if ok] or [v for v, ok in order if ok is None]
    for version in versions:
        ders, _err = await fetch_certificates_raw(ip, port, sni, version, opts)
        certs = load_ders(ders)
        if certs:
            return certs
    return []


async def probe_target(
    target: Target,
    cfg: TargetProbeConfig,
    trust: TrustStore,
    now: dt.datetime,
    gate: IpGate = _no_gate,
) -> ProbeResult:
    started = time.perf_counter()
    result = ProbeResult(target=target, trust_store=trust.name)
    try:
        await _probe(result, cfg, trust, now, gate)
    except AddressRefused as exc:
        result.status = ProbeStatus.SKIPPED
        result.error = f"refused by scan policy: {exc}"
    except Exception as exc:  # failure isolation: never stop the batch
        result.status = ProbeStatus.TLS_ERROR
        result.error = f"internal probe error: {type(exc).__name__}: {exc}"
    result.duration_ms = (time.perf_counter() - started) * 1000
    return result


def _reached_tls(k: KexProbe) -> bool:
    """This IP got as far as a TLS answer (a ServerHello, a version, or an alert)."""
    return k.status != KexStatus.ERROR or k.tls_version is not None or k.alert is not None


def _not_offered(result: ProbeResult) -> KexProbe | None:
    """The probe of an IP that refused to offer TLS, when no IP got as far as TLS."""
    if any(_reached_tls(k) for k in result.kex):
        return None
    return next((k for k in result.kex if k.error_kind == "starttls_not_offered"), None)


# Outbound ports commonly filtered by ISPs and cloud providers.
_FILTERED_PORTS = {25: "outbound port 25 (SMTP) is blocked by most ISPs and cloud providers"}


def _blocked_port_hint(target: Target, status: ProbeStatus) -> str:
    reason = _FILTERED_PORTS.get(target.port)
    if reason is None or status != ProbeStatus.TIMEOUT:
        return ""
    return f" (hint: {reason}; scan from a host that can reach it)"


async def _probe_ssh(result: ProbeResult, cfg: TargetProbeConfig, gate: IpGate) -> None:
    port = result.target.port

    async def one(ip: str) -> SshProbe:
        async with gate(ip):
            return await probe_ssh(ip, port, cfg.timeout)

    result.ssh = list(await asyncio.gather(*(one(ip) for ip in result.ips)))
    if any(s.kex_algorithms or s.banner for s in result.ssh):
        return
    timed_out = all(s.error_kind == "timeout" for s in result.ssh)
    result.status = ProbeStatus.TIMEOUT if timed_out else ProbeStatus.TLS_ERROR
    result.error = result.ssh[0].error if result.ssh else "no reachable IPs"


async def _probe(
    result: ProbeResult, cfg: TargetProbeConfig, trust: TrustStore, now: dt.datetime, gate: IpGate
) -> None:
    target = result.target
    if target.probe_skipped:
        result.status = ProbeStatus.SKIPPED
        result.error = f"probe_skipped: {target.probe_skipped}"
        return
    try:
        ips = await resolve(target.host, cfg.resolve)
    except DnsError as exc:
        result.status = ProbeStatus.DNS_ERROR
        result.error = str(exc)
        return
    result.ips = ips[: cfg.max_ips]
    if target.protocol == "ssh":
        await _probe_ssh(result, cfg, gate)
        return
    if target.protocol not in PROBED:
        result.status = ProbeStatus.TLS_ERROR
        result.error = f"{target.protocol}:// targets must be expanded before probing"
        return
    starttls = target.starttls
    sni = None if is_ip(target.server_name) else target.server_name
    # SNI and the STARTTLS domain (EHLO / XMPP to=) are separate parameters that
    # happen to take the same value: the target's name, never an IP.
    domain = sni
    # HTTP ALPN only makes sense for web endpoints; mail/LDAP servers may abort on it.
    web = not starttls and target.port not in IMPLICIT_TLS_LABEL
    opts = ProbeOptions(
        timeout=cfg.timeout,
        starttls=starttls,
        starttls_domain=domain,
        alpn=DEFAULT_ALPN if web else (),
    )
    if starttls:
        result.starttls = StartTlsInfo(protocol=starttls)

    async def kex_for(ip: str) -> KexProbe:
        async with gate(ip):
            return await probe_kex(ip, target.port, sni, opts)

    async def chain_from(ip: str) -> FetchedChain:
        # opts.alpn is read at call time: the KEX probes may have dropped ALPN.
        return await fetch_chain(
            ip, target.port, sni, cfg.timeout, starttls, domain, alpn=bool(opts.alpn)
        )

    result.kex = list(await asyncio.gather(*(kex_for(ip) for ip in result.ips)))

    plaintext = _not_offered(result) if result.starttls is not None else None
    if result.starttls is not None and plaintext is not None:
        # A definite answer: the service works but never offers TLS.
        result.starttls.offered = False
        result.starttls.error = plaintext.error
        result.starttls.greeting = plaintext.starttls_greeting
        result.starttls.software = detect_software(plaintext.starttls_greeting)
        result.starttls.capabilities = plaintext.starttls_capabilities
        result.kex = []
        return

    reachable = [k.ip for k in result.kex if _reached_tls(k)]
    if not reachable:
        first_error = result.kex[0].error if result.kex else None
        timed_out = all(k.error_kind == "timeout" for k in result.kex)
        result.status = ProbeStatus.TIMEOUT if timed_out else ProbeStatus.TLS_ERROR
        result.error = (first_error or "no reachable IPs") + _blocked_port_hint(
            target, result.status
        )
        if result.starttls is not None:
            result.starttls.error = first_error
        return
    if result.starttls is not None:
        result.starttls.offered = True

    statuses = {k.status for k in result.kex}
    tls13_ok = statuses & {KexStatus.PQ_HYBRID, KexStatus.CLASSICAL_ONLY, KexStatus.LEGACY_DRAFT_PQ}
    tv = TlsVersionSupport(
        tls13=True if tls13_ok else (False if KexStatus.NO_TLS13 in statuses else None)
    )
    ip0 = reachable[0]
    async with gate(ip0):
        if cfg.check_legacy_versions:
            for name, version in LEGACY_VERSIONS.items():
                setattr(
                    tv,
                    name,
                    await probe_version(ip0, target.port, sni, version, opts, tv.ciphers),
                )
            for name, version in LEGACY_VERSIONS.items():
                label = VERSION_NAMES[version]
                if getattr(tv, name) is True and tv.ciphers.get(label) not in _WEAK_NAMES:
                    weak = await probe_weak_suites(ip0, target.port, sni, version, opts)
                    if weak:
                        tv.weak_accepted[label] = weak
        # SNI handling is an HTTPS-hosting concern; skip the extra STARTTLS dialogue.
        if cfg.check_sni and sni is not None and not starttls:
            result.sni_required = await probe_sni_required(ip0, target.port, opts)
        fetched = await chain_from(ip0)
        if fetched.error_kind == "reset" and not fetched.certificates:
            # Busy hosts (badssl.com) reset the odd connection under load; one retry.
            fetched = await chain_from(ip0)
        if fetched.error and not fetched.certificates:
            # Python's ssl refuses servers that only speak TLS 1.0/1.1, only offer
            # RC4/3DES/NULL, or lack secure renegotiation. Those are the servers
            # whose certificates matter most, and TLS <= 1.2 sends them in clear.
            raw = await _raw_chain(ip0, target.port, sni, tv, opts)
            if raw:
                fetched = dataclasses.replace(fetched, certificates=raw, error=None)
                result.chain_source = "raw_tls12"
    result.tls_versions = tv
    if result.starttls is not None and fetched.session is not None:
        result.starttls.greeting = fetched.session.greeting or None
        result.starttls.software = detect_software(fetched.session.greeting)
        result.starttls.capabilities = fetched.session.capabilities

    if fetched.error and not fetched.certificates:
        result.chain_error = fetched.error
        return
    certs = fetched.certificates
    if result.chain_source is None:
        result.chain_source = "tls"
    ok, err, root = trust.verify(certs, target.server_name, now)
    result.chain = chain_info(certs, root)
    result.chain_verified = ok
    result.chain_anchored = ok or root is not None
    result.verify_error = trust.explain(certs, err, root)
    if err and ("subject" in err.lower() and "match" in err.lower()):
        result.hostname_match = False
    if result.chain_source == "tls":
        result.other_chains = await _other_chains(
            reachable[1 : 1 + cfg.max_chain_ips], chain_from, target, trust, now, gate
        )


async def _other_chains(
    ips: list[str],
    chain_from: Callable[[str], Awaitable[FetchedChain]],
    target: Target,
    trust: TrustStore,
    now: dt.datetime,
    gate: IpGate,
) -> list[ChainObservation]:
    """One extra handshake per additional IP: does every node serve the same, valid chain?"""

    async def one(ip: str) -> ChainObservation:
        async with gate(ip):
            f = await chain_from(ip)
        if not f.certificates:
            return ChainObservation(ip=ip, error=f.error or "no certificates")
        ok, err, root = trust.verify(f.certificates, target.server_name, now)
        leaf = f.certificates[0]
        return ChainObservation(
            ip=ip,
            leaf_sha256=leaf.fingerprint(hashes.SHA256()).hex(),
            leaf_not_after=leaf.not_valid_after_utc,
            served=len(f.certificates),
            verified=ok,
            verify_error=trust.explain(f.certificates, err, root) if not ok else None,
        )

    return list(await asyncio.gather(*(one(ip) for ip in ips)))
