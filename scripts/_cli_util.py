"""Small helpers shared by the scripts/ tools.

Nothing here is imported by the scanner package on purpose: the shipped library must stay
free of the release tooling, while the tooling itself should not duplicate boilerplate.
"""

from __future__ import annotations

import sys


def force_utf8_streams() -> None:
    """Make stdout/stderr UTF-8 with replacement, instead of the OS locale codec.

    Reports, rule text (English + Chinese) and detection fixtures contain non-ASCII and even
    deliberately invisible characters. Python's default stream encoding is the locale
    (`cp1252` on Windows), so `print()` raises `UnicodeEncodeError` inside a check that was
    otherwise passing - which is exactly how the first Windows CI run failed. Every script
    that can echo scanned content calls this at startup.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):  # pragma: no cover - exotic stdio
            pass
