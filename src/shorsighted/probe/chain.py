"""Certificate chain retrieval.

The chain is fetched with a normal ``ssl`` handshake with verification turned
off, so every platform's OpenSSL returns exactly what the server sent.
Verification is done separately with ``cryptography`` against the selected
trust store, so verdicts don't depend on the local OpenSSL or OS roots.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from cryptography import x509

from shorsighted.models import NetErrorKind
from shorsighted.probe.certinfo import load_ders
from shorsighted.probe.clienthello import DEFAULT_ALPN
from shorsighted.probe.net import MIN_STEP_TIMEOUT, STARTTLS_KINDS, NetError, close_writer, connect
from shorsighted.probe.starttls import Session, StartTlsError, negotiate


@dataclass
class FetchedChain:
    certificates: list[x509.Certificate] = field(default_factory=list)
    tls_version: str | None = None
    error: str | None = None
    error_kind: NetErrorKind | None = None
    session: Session | None = None  # STARTTLS greeting/capabilities, when used


@lru_cache(maxsize=2)
def _client_context(alpn: bool = True) -> ssl.SSLContext:
    """Shared per ALPN setting; the context is never mutated after creation."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we verify ourselves with cryptography
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if alpn:
        with contextlib.suppress(NotImplementedError):  # pragma: no cover
            ctx.set_alpn_protocols(list(DEFAULT_ALPN))
    return ctx


def _der_chain(sslobj: Any) -> list[bytes]:
    getter = getattr(sslobj, "get_unverified_chain", None)  # public on 3.13+
    if getter is None:
        inner = getattr(sslobj, "_sslobj", None)
        getter = getattr(inner, "get_unverified_chain", None)
    if getter is not None:
        ders = [
            item if isinstance(item, bytes) else item.public_bytes(ssl._ssl.ENCODING_DER)  # type: ignore[attr-defined]
            for item in getter() or []
        ]
        if ders:
            return ders
    leaf = sslobj.getpeercert(binary_form=True)
    return [leaf] if leaf else []


def _os_error_kind(exc: OSError) -> NetErrorKind:
    if isinstance(exc, ConnectionResetError | BrokenPipeError):
        return "reset"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    return "unreachable"


async def fetch_chain(
    ip: str,
    port: int,
    server_name: str | None,
    timeout: float,
    starttls: str | None = None,
    starttls_domain: str | None = None,
    alpn: bool | None = None,
) -> FetchedChain:
    ctx = _client_context(alpn=(starttls is None) if alpn is None else alpn)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    # Set once STARTTLS succeeds, so a failing TLS handshake still reports the greeting.
    session: Session | None = None
    try:
        if starttls:
            reader, writer = await connect(ip, port, timeout)
            try:
                session = await negotiate(
                    starttls,
                    reader,
                    writer,
                    starttls_domain,
                    max(deadline - loop.time(), MIN_STEP_TIMEOUT),
                )
                await writer.start_tls(
                    ctx,
                    server_hostname=server_name or None,
                    ssl_handshake_timeout=max(deadline - loop.time(), MIN_STEP_TIMEOUT),
                )
            except BaseException:
                writer.close()
                raise
        else:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    ip,
                    port,
                    ssl=ctx,
                    server_hostname=server_name or "",
                    ssl_handshake_timeout=timeout,
                ),
                timeout,
            )
    except NetError as exc:  # TCP connect before STARTTLS
        return FetchedChain(error=str(exc), error_kind=exc.kind)
    except StartTlsError as exc:
        return FetchedChain(
            error=f"STARTTLS ({starttls}): {exc}",
            error_kind=STARTTLS_KINDS[exc.kind],
            session=exc.session,
        )
    except TimeoutError:
        return FetchedChain(
            error=f"TLS handshake timed out after {timeout:g}s",
            error_kind="timeout",
            session=session,
        )
    except ssl.SSLError as exc:
        return FetchedChain(error=f"TLS error: {exc.reason or exc}", session=session)
    except OSError as exc:
        return FetchedChain(
            error=f"connect failed: {exc.strerror or exc}",
            error_kind=_os_error_kind(exc),
            session=session,
        )
    try:
        sslobj = writer.get_extra_info("ssl_object")
        if sslobj is None:
            return FetchedChain(session=session)
        return FetchedChain(load_ders(_der_chain(sslobj)), sslobj.version(), session=session)
    finally:
        await close_writer(writer)
