"""The engine owns time. Everything else asks this module for "now".

Tests either freeze time with freezegun or call :func:`set_clock`.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable

Clock = Callable[[], dt.datetime]


def _system_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


_clock: Clock = _system_now


def now() -> dt.datetime:
    value = _clock()
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.UTC)
    return value


def today() -> dt.date:
    return now().date()


def set_clock(clock: Clock | None) -> None:
    """Inject a clock (``None`` restores the system clock)."""
    global _clock
    _clock = clock or _system_now
