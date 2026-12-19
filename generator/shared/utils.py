"""Deterministic utilities: seeded RNG, path/permission validators, timestamp schedulers."""

from __future__ import annotations

import hashlib
import json
import posixpath
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,30}$")
_OCTAL_RE = re.compile(r"^0?[0-7]{3,4}$")

RESERVED_SYSTEM_USERS = frozenset({
    "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
    "nobody", "_apt", "systemd-network", "systemd-resolve", "messagebus",
    "sshd", "postgres", "redis", "syslog", "uuidd", "tcpdump", "tss",
})


def make_rng(seed: int | None = None) -> random.Random:
    """Return a deterministic :class:`random.Random` instance when seeded."""
    return random.Random(seed)


def sanitize_username(
    raw: str,
    fallback: str = "opsuser",
    reserved: frozenset[str] = RESERVED_SYSTEM_USERS,
) -> str:
    cleaned = re.sub(r"[^a-z0-9_-]", "", raw.lower().strip())
    cleaned = re.sub(r"^[^a-z_]+", "", cleaned)[:24]
    if not cleaned or cleaned in reserved:
        return fallback
    return cleaned


def validate_abs_path(path: str) -> str:
    """Normalize and validate an absolute POSIX path without `..` traversal."""
    if not path or not path.startswith("/"):
        raise ValueError(f"Path must be absolute: {path!r}")
    parts = [p for p in path.split("/") if p]
    if ".." in parts:
        raise ValueError(f"Path traversal forbidden: {path!r}")
    norm = posixpath.normpath(path)
    if norm == "/":
        raise ValueError("Root path '/' is not a valid artifact path")
    return norm


def normalize_octal_mode(mode_str: str, default: str = "0644") -> str:
    m = str(mode_str).strip()
    if not _OCTAL_RE.match(m):
        return default
    return m if m.startswith("0") and len(m) == 4 else f"0{m[-3:]}"


def schedule_backdated_mtime(
    anchor: datetime,
    days_ago: float,
    path_key: str,
    rng: random.Random | None = None,
) -> int:
    """Compute a non-uniform backdated UNIX epoch timestamp guaranteed in the past."""
    days = max(0.25, float(days_ago))
    if rng is not None:
        jitter_sec = rng.randint(137, 43199)
    else:
        h = int(hashlib.sha256(path_key.encode("utf-8")).hexdigest()[:8], 16)
        jitter_sec = (h % 43199) + 137
    dt = anchor.astimezone(timezone.utc) - timedelta(days=days, seconds=jitter_sec)
    return int(dt.timestamp())


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False, sort_keys=False)
        fh.write("\n")


def read_json(path: Path, default: Any = None) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return default

