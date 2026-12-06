"""``-`` input: read targets from standard input."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TextIO

from shorsighted.sources.files import Parsed, detect_format, parse_text


def from_stdin(stream: TextIO | None = None, fmt: str | None = None) -> Parsed:
    stream = stream or sys.stdin
    text = stream.read()
    return parse_text(text, detect_format("stdin.txt", fmt), "<stdin>", Path.cwd(), source="stdin")
