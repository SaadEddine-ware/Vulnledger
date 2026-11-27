"""VulnLedger CLI package."""

import sys


def configure_stdio_utf8() -> None:
    """Force UTF-8 on stdout/stderr so Unicode output works on Windows.

    Without this, Python's cp1252 default breaks Rich rendering into pipes
    when a dynamic message (e.g. a package name) contains non-ASCII text.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
