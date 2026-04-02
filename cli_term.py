"""
TTY-aware ANSI styling for the CLI.

Respects https://no-color.org/ (NO_COLOR), CLICOLOR_FORCE=1, and ``--no-color``.
"""

from __future__ import annotations

import os
import sys
from typing import TextIO

_override_disable: bool = False


def configure_output(*, no_color: bool) -> None:
    global _override_disable
    _override_disable = bool(no_color)


def color_enabled(stream: TextIO) -> bool:
    if _override_disable:
        return False
    if os.environ.get("NO_COLOR", "").strip():
        return False
    force = os.environ.get("CLICOLOR_FORCE", "").strip().lower()
    if force in ("1", "true", "yes"):
        return True
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


class Term:
    """Styled line printer bound to stdout or stderr."""

    def __init__(self, stream: TextIO) -> None:
        self.stream = stream

    def _on(self) -> bool:
        return color_enabled(self.stream)

    def paint(self, text: str, *codes: int) -> str:
        if not self._on() or not codes:
            return text
        return f"\033[{';'.join(map(str, codes))}m{text}\033[0m"

    def line(self, msg: str = "", *, flush: bool = False, end: str = "\n") -> None:
        print(msg, file=self.stream, end=end, flush=flush)

    def step(self, msg: str) -> None:
        """Progress / background action."""
        pfx = self.paint("→", 1, 36)
        self.line(f"{pfx}  {msg}", flush=True)

    def warn(self, msg: str) -> None:
        pfx = self.paint("!", 1, 33)
        self.line(f"{pfx}  {msg}")

    def fatal(self, msg: str) -> None:
        pfx = self.paint("×", 1, 31)
        self.line(f"{pfx}  {msg}")

    def ok(self, msg: str) -> None:
        pfx = self.paint("✓", 1, 32)
        self.line(f"{pfx}  {msg}")

    def info(self, msg: str) -> None:
        pfx = self.paint("i", 1, 34)
        self.line(f"{pfx}  {msg}")

    def section(self, title: str) -> None:
        self.line()
        self.line(self.paint(f"── {title} ──", 1, 35))

    def muted(self, msg: str, *, indent: int = 2) -> None:
        pad = " " * indent
        self.line(f"{pad}{self.paint(msg, 2)}")

    def kv(self, label: str, value: str, *, label_width: int | None = None) -> None:
        """Label: value (URLs in cyan)."""
        if label_width is not None:
            raw_l = f"{label}:".ljust(label_width)
        else:
            raw_l = f"{label}:"
        lbl = self.paint(raw_l, 1, 34)
        if value.startswith("http"):
            val = self.paint(value, 36)
        else:
            val = value
        self.line(f"  {lbl}  {val}")

    def product_link(self, product: str, url: str) -> None:
        left = self.paint(f"    {product}", 2)
        self.line(f"{left}  {self.paint(url, 36)}")

    def subhead(self, msg: str) -> None:
        self.line(f"  {self.paint(msg, 1)}")

    def count_line(self, label: str, value: str | int) -> None:
        self.line(f"    {self.paint(str(label), 2)}  {self.paint(str(value), 1)}")


out = Term(sys.stdout)
err = Term(sys.stderr)
