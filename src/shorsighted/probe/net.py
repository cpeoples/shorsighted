"""TCP connect and close shared by the raw TLS and SSH probes (no :mod:`ssl`)."""

from __future__ import annotations

import asyncio
import contextlib

from shorsighted.models import NetErrorKind
from shorsighted.probe.starttls import Session, StartTlsKind

CLOSE_TIMEOUT = 1.0
# Floor for a step's share of a connection deadline that has (nearly) run out.
MIN_STEP_TIMEOUT = 0.01
STARTTLS_KINDS: dict[StartTlsKind, NetErrorKind] = {
    "not_offered": "starttls_not_offered",
    "rejected": "starttls_rejected",
    "protocol": "starttls_protocol",
    "closed": "starttls_closed",
}


class NetError(Exception):
    def __init__(self, kind: NetErrorKind, message: str, session: Session | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.session = session


async def connect(
    ip: str, port: int, timeout: float
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    try:
        return await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except TimeoutError as exc:
        raise NetError("timeout", f"connect timed out after {timeout:g}s") from exc
    except ConnectionRefusedError as exc:
        raise NetError("refused", "connection refused") from exc
    except OSError as exc:
        raise NetError("unreachable", f"connect failed: {exc.strerror or exc}") from exc


async def close_writer(writer: asyncio.StreamWriter) -> None:
    """Close and briefly wait; ``ssl.SSLError`` is an ``OSError`` so TLS writers are covered."""
    writer.close()
    with contextlib.suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), CLOSE_TIMEOUT)
