"""ShorSighted: find endpoints that break, or are exposed, as the Web PKI goes post-quantum."""

__all__ = ["__version__"]

try:  # written by hatch-vcs at build/install time from the git tag
    from shorsighted._version import __version__
except ImportError:  # pragma: no cover - source tree without an install
    __version__ = "0.0.0"
