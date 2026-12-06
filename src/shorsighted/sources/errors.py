"""Errors a source raises for problems the user can fix (exit code 2, no traceback)."""


class SourceError(Exception):
    """Unreadable input, bad source configuration, or a cloud account we cannot list."""
