"""Raw-socket TLS probes: PQ group negotiation, protocol versions, SNI handling.

This module deliberately does not import :mod:`ssl`. See
``tests/unit/test_kexprobe.py::test_kex_modules_do_not_import_ssl``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import os
from dataclasses import dataclass

from shorsighted.models import KexProbe, KexStatus, NetErrorKind
from shorsighted.probe import groups as G
from shorsighted.probe.clienthello import (
    DEFAULT_ALPN,
    LEGACY_SUITES,
    TLS10,
    TLS11,
    TLS12,
    TLS13,
    VERSION_NAMES,
    WEAK_SUITES,
    HelloSpec,
    RandomFn,
    build_client_hello,
)
from shorsighted.probe.net import (
    MIN_STEP_TIMEOUT,
    STARTTLS_KINDS,
    NetError,
    close_writer,
    connect,
)
from shorsighted.probe.parser import (
    ResponseKind,
    ServerResponse,
    incomplete_reason,
    parse_server_flight,
)
from shorsighted.probe.starttls import StartTlsError, negotiate

READ_CHUNK = 16384
MAX_READ = 64 * 1024

# HRR-friendly attempt: offer every PQ group but only a 32-byte x25519 share.
ATTEMPT1_GROUPS = (
    G.X25519_MLKEM768.code,
    G.SECP256R1_MLKEM768.code,
    G.SECP384R1_MLKEM1024.code,
    G.X25519_KYBER768_DRAFT00.code,
    G.X25519.code,
    G.SECP256R1.code,
    G.SECP384R1.code,
)
# PQ first-flight attempt: standard PQ groups only, with a full X25519MLKEM768 share.
ATTEMPT2_GROUPS = (G.X25519_MLKEM768.code, G.SECP256R1_MLKEM768.code, G.SECP384R1_MLKEM1024.code)
LEGACY_GROUPS = (G.X25519.code, G.SECP256R1.code, G.SECP384R1.code)
LEGACY_VERSIONS = {"tls10": TLS10, "tls11": TLS11, "tls12": TLS12}

NO_PQ_ALERTS = {"handshake_failure", "insufficient_security", "illegal_parameter"}
NO_RETRY_KINDS = ("refused", "unreachable", "timeout")
HELLO_KINDS = (ResponseKind.SERVER_HELLO, ResponseKind.HELLO_RETRY)


def suite_name(code: int) -> str:
    if code in WEAK_SUITES:
        return WEAK_SUITES[code][0]
    return f"0x{code:04X}"


@dataclass
class ProbeOptions:
    timeout: float = 5.0
    rand: RandomFn = os.urandom
    starttls: str | None = None  # smtp | imap | pop3 | ftp | ldap | postgres | xmpp | ...
    starttls_domain: str | None = None  # XMPP stream "to" (the service domain)
    # HTTP ALPN for web endpoints; () for mail/LDAP/etc. (see probe/target.py).
    alpn: tuple[str, ...] = DEFAULT_ALPN


def _hrr_friendly_spec(server_name: str | None) -> HelloSpec:
    return HelloSpec(
        server_name=server_name, groups=ATTEMPT1_GROUPS, key_share_groups=(G.X25519.code,)
    )


def _pq_first_flight_spec(server_name: str | None) -> HelloSpec:
    return HelloSpec(
        server_name=server_name,
        groups=ATTEMPT2_GROUPS,
        key_share_groups=(G.X25519_MLKEM768.code,),
        versions=(TLS13,),
    )


def _legacy_spec(server_name: str | None, version: int) -> HelloSpec:
    """A pre-TLS 1.3 hello at exactly ``version``, with weak suites below TLS 1.2."""
    return HelloSpec(
        server_name=server_name,
        groups=LEGACY_GROUPS,
        key_share_groups=(),
        versions=(version,),
        legacy_version=version,
        cipher_suites=LEGACY_SUITES if version < TLS12 else None,
        grease=False,
    )


async def _upgrade(
    protocol: str,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    domain: str | None,
    remaining: float,
) -> None:
    try:
        await negotiate(protocol, reader, writer, domain, remaining)
    except StartTlsError as exc:
        raise NetError(
            STARTTLS_KINDS[exc.kind], f"STARTTLS ({protocol}): {exc}", exc.session
        ) from exc
    except TimeoutError as exc:
        raise NetError(
            "timeout", f"no {protocol.upper()} greeting/STARTTLS reply within {remaining:g}s"
        ) from exc
    except (ConnectionResetError, BrokenPipeError) as exc:
        raise NetError("reset", f"connection reset during STARTTLS ({protocol})") from exc


async def exchange(
    ip: str,
    port: int,
    payload: bytes,
    timeout: float,
    want_certificates: bool = False,
    starttls: str | None = None,
    starttls_domain: str | None = None,
) -> ServerResponse:
    """Send one ClientHello, read until the parser has an answer, then close.

    With ``starttls`` the plaintext protocol is upgraded first, on the same
    connection and within the same deadline.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    reader, writer = await connect(ip, port, timeout)
    flight = b""
    try:
        if starttls:
            await _upgrade(
                starttls,
                reader,
                writer,
                starttls_domain,
                max(deadline - loop.time(), MIN_STEP_TIMEOUT),
            )
        writer.write(payload)
        await asyncio.wait_for(writer.drain(), max(deadline - loop.time(), MIN_STEP_TIMEOUT))
        while len(flight) < MAX_READ:
            chunk = await asyncio.wait_for(reader.read(READ_CHUNK), deadline - loop.time())
            if not chunk:
                response = parse_server_flight(flight, want_certificates)
                if response.kind != ResponseKind.INCOMPLETE:
                    return response
                if not flight:
                    raise NetError("closed", incomplete_reason(flight))
                return ServerResponse(ResponseKind.MALFORMED, error=incomplete_reason(flight))
            flight += chunk
            response = parse_server_flight(flight, want_certificates)
            if response.is_final:
                return response
        return parse_server_flight(flight, want_certificates)
    # TimeoutError is an OSError subclass, so it must be caught first.
    except TimeoutError as exc:
        raise NetError("timeout", f"no complete response within {timeout:g}s") from exc
    except ConnectionResetError as exc:
        raise NetError("reset", "connection reset by peer") from exc
    except OSError as exc:
        raise NetError("reset", f"socket error: {exc.strerror or exc}") from exc
    finally:
        await close_writer(writer)


def _attempt_record(
    label: str, response: ServerResponse | None, err: NetError | None
) -> dict[str, object]:
    if err is not None:
        return {
            "attempt": label,
            "result": "network_error",
            "error_kind": err.kind,
            "error": str(err),
        }
    assert response is not None
    return {
        "attempt": label,
        "result": response.kind.value,
        "version": VERSION_NAMES.get(response.version or 0, response.version),
        "group": G.name_of(response.selected_group),
        "alert": response.alert,
        "error": response.error,
    }


async def _try(
    ip: str, port: int, spec: HelloSpec, opts: ProbeOptions
) -> tuple[ServerResponse | None, NetError | None]:
    spec = dataclasses.replace(spec, alpn=opts.alpn)
    response, err = await _try_once(ip, port, spec, opts)
    # RFC 7301 s3.2: a server may abort when none of our ALPN protocols is its
    # own (Dovecot 2.4 does, for h2/http1.1), so retry once without ALPN and
    # keep it off for the rest of this target's probes.
    if response is not None and response.alert == "no_application_protocol" and spec.alpn:
        opts.alpn = ()
        response, err = await _try_once(ip, port, dataclasses.replace(spec, alpn=()), opts)
    return response, err


async def _try_once(
    ip: str, port: int, spec: HelloSpec, opts: ProbeOptions, want_certificates: bool = False
) -> tuple[ServerResponse | None, NetError | None]:
    try:
        response = await exchange(
            ip,
            port,
            build_client_hello(spec, opts.rand),
            opts.timeout,
            want_certificates=want_certificates,
            starttls=opts.starttls,
            starttls_domain=opts.starttls_domain,
        )
        return response, None
    except NetError as err:
        return None, err


def _group_kind(response: ServerResponse | None) -> G.GroupKind | None:
    if response is None or response.selected_group is None:
        return None
    group = G.BY_CODE.get(response.selected_group)
    return group.kind if group else None


def _tls13_hello(response: ServerResponse | None) -> bool:
    return bool(response and response.kind in HELLO_KINDS and response.version == TLS13)


def _is_alert(response: ServerResponse | None, alerts: set[str] | None = None) -> bool:
    return bool(
        response
        and response.kind == ResponseKind.ALERT
        and (alerts is None or response.alert in alerts)
    )


def classify(
    first: ServerResponse | None,
    first_err: NetError | None,
    second: ServerResponse | None,
    second_err: NetError | None,
    ip: str = "",
    control: ServerResponse | None = None,
    control_err: NetError | None = None,
) -> KexProbe:
    """Turn the outcome of the attempts into a verdict.

    Network failures and unexpected responses produce ``error``: a firewall
    reset is never reported as "classical only". The exception is a
    size-control hello (classical, padded to the PQ hello's length) that
    succeeds, which shows the PQ-only hello was refused for its groups.
    """
    attempts = [_attempt_record("hrr_friendly", first, first_err)]
    if second is not None or second_err is not None:
        attempts.append(_attempt_record("pq_first_flight", second, second_err))
    if control is not None or control_err is not None:
        attempts.append(_attempt_record("size_control", control, control_err))

    def out(
        status: KexStatus,
        response: ServerResponse | None = None,
        error: str | None = None,
        error_kind: NetErrorKind | None = None,
    ) -> KexProbe:
        return KexProbe(
            ip=ip,
            status=status,
            selected_group=response.selected_group if response else None,
            group_name=G.name_of(response.selected_group) if response else None,
            tls_version=VERSION_NAMES.get(response.version or 0) if response else None,
            hello_retry=bool(response and response.kind == ResponseKind.HELLO_RETRY),
            alert=response.alert if response else None,
            attempts=attempts,
            error=error,
            error_kind=error_kind,
        )

    # A definite PQ answer from either attempt wins.
    for response in (first, second):
        if _tls13_hello(response) and _group_kind(response) == G.GroupKind.PQ_HYBRID:
            return out(KexStatus.PQ_HYBRID, response)

    if first_err is not None and second is None and second_err is None:
        return out(
            KexStatus.ERROR, error=f"{first_err.kind}: {first_err}", error_kind=first_err.kind
        )

    if first and first.kind == ResponseKind.SERVER_HELLO and first.version != TLS13:
        return out(KexStatus.NO_TLS13, first)
    if _is_alert(first, {"protocol_version"}):
        return out(KexStatus.NO_TLS13, first)

    first_tls13 = _tls13_hello(first)
    first_classical = first_tls13 and _group_kind(first) == G.GroupKind.CLASSICAL
    second_rejects = _is_alert(second, NO_PQ_ALERTS)

    if (
        first_tls13
        and _group_kind(first) == G.GroupKind.LEGACY_DRAFT_PQ
        and (second_rejects or second_err)
    ):
        return out(KexStatus.LEGACY_DRAFT_PQ, first)

    if first_classical and second_rejects:
        return out(KexStatus.CLASSICAL_ONLY, first)
    if first_tls13 and _is_alert(second, {"protocol_version"}):
        return out(KexStatus.CLASSICAL_ONLY, first)
    # Some edges (braintreegateway.com, AWS Global Accelerator) answer a PQ-only
    # hello with TLS 1.2 instead of an HRR or alert: no shared TLS 1.3 group.
    if (
        first_classical
        and second
        and second.kind == ResponseKind.SERVER_HELLO
        and second.version != TLS13
    ):
        return out(
            KexStatus.CLASSICAL_ONLY,
            first,
            error=(
                "server answered the X25519MLKEM768-only hello by falling back to "
                f"{VERSION_NAMES.get(second.version or 0, 'an older TLS version')} (no shared TLS 1.3 group)"
            ),
        )

    # The PQ hello was dropped or got a non-standard alert. The same-size
    # classical control hello separates "server dislikes PQ groups" from
    # "middlebox drops big hellos".
    second_odd_alert = _is_alert(second) and not second_rejects
    if first_tls13 and (second_err is not None or (first_classical and second_odd_alert)):
        assert first is not None
        how = (
            f"{second_err.kind}: {second_err}"
            if second_err
            else f"alert {second.alert if second else '?'}"
        )
        if first_classical and _tls13_hello(control):
            return out(
                KexStatus.CLASSICAL_ONLY,
                first,
                error=(
                    f"server refused the PQ-only hello non-standardly ({how}) but accepted a "
                    "classical hello of the same size, so the refusal is about the groups"
                ),
            )
        tail = (
            "; a classical hello padded to the same size also failed, so something on the "
            "path drops large ClientHellos"
            if first_classical and (control is not None or control_err is not None)
            else "; a middlebox or server may be dropping large ClientHellos"
        )
        return out(
            KexStatus.ERROR,
            first,
            error_kind=second_err.kind if second_err else None,
            error=(
                f"classical TLS 1.3 handshake succeeded ({G.name_of(first.selected_group)}) "
                f"but the X25519MLKEM768 ClientHello failed ({how})" + tail
            ),
        )

    if _is_alert(first) and second_rejects:
        assert first is not None
        return out(KexStatus.ERROR, first, error=f"handshake rejected ({first.alert}); no verdict")

    detail = (
        (first.error or first.alert or first.kind.value)
        if first
        else (str(first_err) if first_err else "no response")
    )
    return out(
        KexStatus.ERROR,
        first,
        error=f"unexpected response: {detail}",
        error_kind=first_err.kind if first is None and first_err else None,
    )


def _needs_pq_attempt(first: ServerResponse | None, first_err: NetError | None) -> bool:
    """False when the HRR-friendly hello already settled the verdict or the host is unusable."""
    if first_err is not None:
        return first_err.kind not in NO_RETRY_KINDS and not first_err.kind.startswith("starttls_")
    if first is None:
        return True
    if first.kind in HELLO_KINDS:
        return first.version == TLS13 and _group_kind(first) != G.GroupKind.PQ_HYBRID
    if _is_alert(first, {"protocol_version"}):
        return False
    return first.kind != ResponseKind.NOT_TLS


def _needs_size_control(
    first: ServerResponse | None, second: ServerResponse | None, second_err: NetError | None
) -> bool:
    """Classical TLS 1.3 worked, then the PQ-only hello failed without a clean alert."""
    if not _tls13_hello(first) or _group_kind(first) != G.GroupKind.CLASSICAL:
        return False
    if second_err is not None:
        # The host just answered, so a timeout here is the PQ hello hanging
        # (CloudFront on cdn-lfs.hf.co never answers one), not a dead host.
        return second_err.kind not in ("refused", "unreachable")
    return _is_alert(second) and not _is_alert(second, NO_PQ_ALERTS | {"protocol_version"})


def _size_control_spec(
    server_name: str | None, group: int, pq_spec: HelloSpec, opts: ProbeOptions
) -> HelloSpec:
    """A classical hello for the group the server chose, padded to the PQ hello's size."""
    spec = HelloSpec(
        server_name=server_name,
        groups=(group,),
        key_share_groups=(group,),
        versions=(TLS13,),
        alpn=opts.alpn,
    )
    probe_rand = os.urandom  # sizes don't depend on the random bytes
    pq_len = len(build_client_hello(dataclasses.replace(pq_spec, alpn=opts.alpn), probe_rand))
    base_len = len(build_client_hello(spec, probe_rand))
    return dataclasses.replace(spec, padding=max(0, pq_len - base_len))


async def probe_kex(ip: str, port: int, server_name: str | None, opts: ProbeOptions) -> KexProbe:
    # A private copy keeps this IP's hellos consistent (the size control must match
    # the PQ hello's ALPN) while other IPs of the same target probe concurrently.
    shared, opts = opts, dataclasses.replace(opts)
    first, first_err = await _try(ip, port, _hrr_friendly_spec(server_name), opts)

    second: ServerResponse | None = None
    second_err: NetError | None = None
    pq_spec = _pq_first_flight_spec(server_name)
    if _needs_pq_attempt(first, first_err):
        second, second_err = await _try(ip, port, pq_spec, opts)

    control: ServerResponse | None = None
    control_err: NetError | None = None
    if _needs_size_control(first, second, second_err):
        assert first is not None and first.selected_group is not None
        control, control_err = await _try(
            ip, port, _size_control_spec(server_name, first.selected_group, pq_spec, opts), opts
        )
    result = classify(first, first_err, second, second_err, ip, control, control_err)
    if not opts.alpn:
        shared.alpn = ()  # the target's later probes and chain fetch skip ALPN too
    if first_err is not None and first_err.session is not None:
        result.starttls_greeting = first_err.session.greeting or None
        result.starttls_capabilities = first_err.session.capabilities
    return result


async def probe_version(
    ip: str,
    port: int,
    server_name: str | None,
    version: int,
    opts: ProbeOptions,
    ciphers: dict[str, str] | None = None,
) -> bool | None:
    """Does the server accept a pre-TLS 1.3 ClientHello at exactly ``version``?

    If ``ciphers`` is given, the suite the server chose is recorded under the
    version name (for SSD-TLS's weak-cipher check).
    """
    spec = _legacy_spec(server_name, version)
    response, err = await _try(ip, port, spec, opts)
    if err is not None and err.kind in ("reset", "closed", "timeout"):
        # A busy host dropping a connection says nothing about the version (a
        # server that rejects it answers with an alert), so retry once.
        response, err = await _try(ip, port, spec, opts)
    if err is not None or response is None:
        return None
    if response.kind == ResponseKind.SERVER_HELLO:
        if (
            ciphers is not None
            and response.version == version
            and response.cipher_suite is not None
        ):
            ciphers[VERSION_NAMES[version]] = suite_name(response.cipher_suite)
        return response.version == version
    if response.kind == ResponseKind.ALERT:
        return False
    return None


async def probe_weak_suites(
    ip: str, port: int, server_name: str | None, version: int, opts: ProbeOptions
) -> str | None:
    """Offer *only* RC4/3DES/NULL suites at ``version``; return the one accepted.

    The version probes list weak suites last, so a server that still allows them
    behind AES-GCM never shows them. Offering nothing else answers "still enabled".
    """
    spec = dataclasses.replace(_legacy_spec(server_name, version), cipher_suites=tuple(WEAK_SUITES))
    response, err = await _try(ip, port, spec, opts)
    if err is not None and err.kind in ("reset", "closed", "timeout"):
        response, err = await _try(ip, port, spec, opts)
    if (
        err is None
        and response is not None
        and response.kind == ResponseKind.SERVER_HELLO
        and response.version == version
        and response.cipher_suite in WEAK_SUITES
    ):
        return WEAK_SUITES[response.cipher_suite][0]
    return None


async def probe_sni_required(ip: str, port: int, opts: ProbeOptions) -> bool | None:
    response, err = await _try(ip, port, _hrr_friendly_spec(None), opts)
    if err is not None:
        return True if err.kind in ("reset", "closed") else None
    if response is None:
        return None
    if response.kind in HELLO_KINDS:
        return False
    if response.kind == ResponseKind.ALERT:
        return True
    return None


async def fetch_certificates_raw(
    ip: str, port: int, server_name: str | None, version: int, opts: ProbeOptions
) -> tuple[list[bytes], str | None]:
    """Read the server's certificate chain from a TLS <= 1.2 handshake, raw.

    TLS 1.2 and earlier send the Certificate message in plaintext, so this
    works on the servers Python's ssl refuses (TLS 1.0/1.1 only, RC4/3DES/NULL
    suites, no secure renegotiation). Returns (DER certificates, error).
    """
    response, err = await _try_once(
        ip,
        port,
        dataclasses.replace(_legacy_spec(server_name, version), alpn=opts.alpn),
        opts,
        want_certificates=True,
    )
    if err is not None:
        return [], f"{err.kind}: {err}"
    assert response is not None
    if response.kind != ResponseKind.SERVER_HELLO:
        return [], response.error or response.alert or response.kind.value
    if not response.certificates:
        return [], "server sent no Certificate message (anonymous or PSK suite?)"
    return response.certificates, None
