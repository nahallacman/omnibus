# SPDX-License-Identifier: Apache-2.0
"""Store factory and atomic JSON/text helpers for Omnibus v2."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import site
import stat
import sys
import sysconfig
from typing import Any

from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.store.postgres_store import PostgresStore
from omnibus_engine.store.protocol import OmnibusStateStore
from omnibus_engine.store.sqlite_store import SQLiteStore

OMNIBUS_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = OMNIBUS_ROOT / "data"
STORE_DSN_ENV = "OMNIBUS_STORE_DSN"


def resolve_plugin_dir() -> Path:
    """Resolve the Antigravity/plugin asset directory across env, checkout, cwd, and installed wheel."""
    candidates: list[Path] = []
    env_dir = os.environ.get("OMNIBUS_PLUGIN_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    candidates.append(OMNIBUS_ROOT / "plugin")
    candidates.append(Path.cwd() / "plugin")
    candidates.append(Path(sys.prefix) / "share" / "omnibus-engine" / "plugin")
    data_root = sysconfig.get_path("data")
    if data_root:
        candidates.append(Path(data_root) / "share" / "omnibus-engine" / "plugin")
    user_base = getattr(site, "USER_BASE", None)
    if user_base:
        candidates.append(Path(user_base) / "share" / "omnibus-engine" / "plugin")
    for cand in candidates:
        if (cand / "plugin.json").is_file():
            return cand
    return OMNIBUS_ROOT / "plugin"


def atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> Path:
    """Atomically write UTF-8 text using strict LF line endings and symlink-safe private permissions."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        existing_st = os.lstat(target)
    except FileNotFoundError:
        existing_st = None
    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode):
            raise PermissionError(f"Refusing to overwrite symlink or non-regular file '{target}'.")

    tmp = target.with_name(f"{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    adapter = get_platform_adapter()
    payload = text.replace("\r\n", "\n").encode("utf-8")
    try:
        fd = os.open(tmp, flags, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        adapter.chmod_if_supported(tmp, mode)
        adapter.replace_file_atomic(tmp, target)
    except Exception:
        try:
            os.lstat(tmp)
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def append_private_line(path: Path, line: str) -> Path:
    """Append a single LF-terminated UTF-8 line to a 0600 regular file without following symlinks."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        existing_st = os.lstat(target)
    except FileNotFoundError:
        existing_st = None
    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode):
            raise PermissionError(f"Refusing to append to symlink or non-regular file '{target}'.")

    normalized = line.replace("\r\n", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "ab") as fh:
        fh.write(normalized.encode("utf-8"))
    get_platform_adapter().chmod_if_supported(target, 0o600)
    return target


def read_json_safe(path: Path, default: Any = None) -> Any:
    """Read a UTF-8 JSON file, returning ``default`` if absent or invalid."""
    target = Path(path)
    if not target.is_file():
        return default
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return default


def write_json_atomic(path: Path, payload: Any, *, indent: int = 2) -> Path:
    """Atomically serialize JSON with deterministic key ordering and LF endings."""
    serialized = json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=False) + "\n"
    return atomic_write_text(Path(path), serialized)


def is_postgres_dsn(value: str | Path | None) -> bool:
    """Return True iff ``value`` is a PostgreSQL connection DSN."""
    if not isinstance(value, str):
        return False
    lowered = value.strip().lower()
    return lowered.startswith("postgres://") or lowered.startswith("postgresql://")


def create_store(dsn_or_dir: str | Path | None = None) -> OmnibusStateStore:
    """Create a ``PostgresStore`` for postgres DSNs or a ``SQLiteStore`` otherwise."""
    resolved = dsn_or_dir
    if resolved is None:
        # Resolve store location across explicit DSN, Kubernetes CNPG URL, data dir, or writable OMNIBUS_HOME.
        env_dsn = os.environ.get(STORE_DSN_ENV, "").strip() or os.environ.get("OMNIBUS_DATABASE_URL", "").strip()
        if env_dsn:
            resolved = env_dsn
        else:
            env_dir = os.environ.get("OMNIBUS_DATA_DIR", "").strip()
            env_home = os.environ.get("OMNIBUS_HOME", "").strip()
            if env_dir:
                resolved = Path(env_dir)
            elif env_home:
                resolved = Path(env_home) / "data"
            else:
                resolved = DATA_DIR
    if is_postgres_dsn(resolved):
        return PostgresStore(str(resolved))
    return SQLiteStore(Path(str(resolved)))
