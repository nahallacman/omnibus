# SPDX-License-Identifier: Apache-2.0
"""Multi-replica state persistence backends for Omnibus v2."""

from __future__ import annotations

from omnibus_engine.store.factory import (
    OMNIBUS_ROOT,
    DATA_DIR,
    STORE_DSN_ENV,
    atomic_write_text,
    create_store,
    is_postgres_dsn,
    read_json_safe,
    write_json_atomic,
)
from omnibus_engine.store.markdown_export import (
    export_all_markdown,
    export_mrs_markdown,
    export_runs_markdown,
    export_tasks_markdown,
)
from omnibus_engine.store.postgres_store import POSTGRES_DDL_STATEMENTS, PostgresStore
from omnibus_engine.store.protocol import OmnibusStateStore
from omnibus_engine.store.sqlite_store import SQLiteStore

__all__ = [
    "OMNIBUS_ROOT",
    "OmnibusStateStore",
    "DATA_DIR",
    "POSTGRES_DDL_STATEMENTS",
    "PostgresStore",
    "SQLiteStore",
    "STORE_DSN_ENV",
    "atomic_write_text",
    "create_store",
    "export_all_markdown",
    "export_mrs_markdown",
    "export_runs_markdown",
    "export_tasks_markdown",
    "is_postgres_dsn",
    "read_json_safe",
    "write_json_atomic",
]
