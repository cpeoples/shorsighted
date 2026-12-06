"""ShorSighted CLI entry point: ``shorsighted`` / ``shor``."""

from __future__ import annotations

import sys
import traceback

from shorsighted import cli_cmds  # registers commands on the apps
from shorsighted.cli_common import EXIT_CRASH
from shorsighted.cli_options import app
from shorsighted.cli_run import err

__all__ = ["app", "cli_cmds", "main"]


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:
        err("interrupted")
        sys.exit(130)
    except Exception:
        # A bug, not a finding: exit 3 so CI can tell it apart from exit 1.
        traceback.print_exc()
        err("internal error; please report it with the traceback above")
        sys.exit(EXIT_CRASH)


if __name__ == "__main__":  # pragma: no cover
    main()
