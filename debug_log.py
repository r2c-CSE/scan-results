"""
Exhaustive trace for diagnosing empty findings (stderr + optional file).

Enable with ``--debug`` and/or ``--debug-log PATH`` on the CLI.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from typing import Any, TextIO

_file: TextIO | None = None
_enabled: bool = False


def configure(*, enabled: bool, log_path: str | None) -> None:
    global _enabled, _file
    shutdown()
    _enabled = bool(enabled or log_path)
    if log_path:
        _file = open(log_path, "w", encoding="utf-8")


def shutdown() -> None:
    global _file, _enabled
    if _file is not None:
        _file.close()
        _file = None
    _enabled = False


def enabled() -> bool:
    return _enabled


def line(msg: str) -> None:
    if not _enabled:
        return
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = f"[debug {ts}] {msg}\n"
    sys.stderr.write(out)
    sys.stderr.flush()
    if _file is not None:
        _file.write(out)
        _file.flush()


def json_blob(label: str, obj: Any, *, max_chars: int = 12_000) -> None:
    if not _enabled:
        return
    try:
        s = json.dumps(obj, indent=2, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        s = repr(obj)
    if len(s) > max_chars:
        s = s[:max_chars] + "\n… [truncated]"
    line(f"{label}:\n{s}")


def keys_and_types(obj: Any, *, depth: int = 0, max_depth: int = 3) -> str:
    if depth > max_depth or not isinstance(obj, dict):
        return type(obj).__name__
    parts: list[str] = []
    for k, v in list(obj.items())[:40]:
        t = type(v).__name__
        if isinstance(v, dict):
            t = f"dict({len(v)} keys)"
        elif isinstance(v, list):
            t = f"list[{len(v)}]"
        parts.append(f"{k!r}:{t}")
    if len(obj) > 40:
        parts.append("…")
    return "{" + ", ".join(parts) + "}"
