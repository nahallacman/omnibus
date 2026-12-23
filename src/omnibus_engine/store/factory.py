# SPDX-License-Identifier: Apache-2.0
"""Store factory and atomic JSON/text helpers for Omnibus v2."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from omnibus_engine.store.postgres_store import PostgresStore
from omnibus_engine.store.protocol import OmnibusStateStore
from omnibus_engine.store.sqlite_store import SQLiteStore

OMNIBUS_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = OMNIBUS_ROOT / "data"
STORE_DSN_ENV = "OMNIBUS_STORE_DSN"


def atomic_write_text(path: Path, text: str) -> Path:
    """Atomically write UTF-8 text using strict LF line endings."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("\r\n", "\n"))
    tmp.replace(target)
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
                # Align default store path with runtime and metrics storage under ~/.omnibus/data across all hosts.
                from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir

                resolved = resolve_runtime_data_dir()
    if is_postgres_dsn(resolved):
        return PostgresStore(str(resolved))
    return SQLiteStore(Path(str(resolved)))
