# SPDX-License-Identifier: Apache-2.0
"""WAL-mode pure-stdlib SQLite implementation of OmnibusStateStore.

Replaces legacy flat JSON files, POSIX flock files, and pod-local RAM caches
with ACID transactions safe across concurrent local processes and threads.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Iterator
import uuid

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'open',
    project_id TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'medium',
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mrs (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL DEFAULT 'open',
    project_id TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'completed',
    recorded_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kg_nodes (
    id TEXT PRIMARY KEY,
    tier TEXT NOT NULL DEFAULT 'personal',
    kind TEXT NOT NULL DEFAULT 'service',
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kg_edges (
    edge_key TEXT PRIMARY KEY,
    tier TEXT NOT NULL DEFAULT 'personal',
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL DEFAULT 'relates_to',
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dynamic_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL DEFAULT 'event',
    created_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sequences (
    scope TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS telemetry_snapshots (
    cache_key TEXT PRIMARY KEY,
    expires_at REAL NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_locks (
    lock_key TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket_key TEXT NOT NULL,
    hit_epoch REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_key_epoch
    ON rate_limits (bucket_key, hit_epoch);

CREATE TABLE IF NOT EXISTS kv_store (
    key TEXT PRIMARY KEY,
    updated_at TEXT NOT NULL,
    value_json TEXT NOT NULL
);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dump_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False)


class SQLiteStore:
    """Pure-stdlib WAL-mode SQLite store conforming to ``OmnibusStateStore``."""

    backend_name: str = "sqlite"

    def __init__(self, db_or_dir: Path | str, *, busy_timeout_ms: int = 5000) -> None:
        raw_path = Path(db_or_dir)
        # Treat paths with a database suffix as direct SQLite files; otherwise use <dir>/omnibus.db.
        if raw_path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
            self.db_path = raw_path
            self.data_dir = raw_path.parent
        else:
            self.data_dir = raw_path
            self.db_path = raw_path / "omnibus.db"
        self.docs_dir = self.data_dir / "docs"
        self._busy_timeout_ms = max(500, int(busy_timeout_ms))
        self._local = threading.local()
        self._conn_lock = threading.Lock()
        self._all_conns: list[sqlite3.Connection] = []
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    def __enter__(self) -> SQLiteStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _connect(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        # Each thread gets its own thread-local connection, while check_same_thread=False allows clean close() at shutdown.
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self._busy_timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        # sqlite3.connect(timeout=...) natively sets PRAGMA busy_timeout without raw SQL formatting.
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        self._local.conn = conn
        with self._conn_lock:
            self._all_conns.append(conn)
        return conn

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    def _initialize_schema(self) -> None:
        conn = self._connect()
        conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        with self._conn_lock:
            conns = list(self._all_conns)
            self._all_conns.clear()
        for conn in conns:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()

    # -- Tasks -------------------------------------------------------------
    def list_tasks(
        self,
        *,
        status: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        # Static parameterized SQL avoids dynamic WHERE composition while supporting optional filters.
        rows = self._connect().execute(
            "SELECT payload_json FROM tasks "
            "WHERE (? IS NULL OR status = ?) AND (? IS NULL OR project_id = ?) "
            "ORDER BY id ASC",
            (status, status, project_id, project_id),
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        row = self._connect().execute("SELECT payload_json FROM tasks WHERE id = ?", (task_id,)).fetchone()
        return json.loads(row["payload_json"]) if row is not None else None

    def save_task(self, task: dict[str, Any]) -> dict[str, Any]:
        record = dict(task)
        task_id = str(record.get("id") or f"task-{uuid.uuid4().hex[:8]}")
        now = _utc_now()
        record["id"] = task_id
        record.setdefault("status", "open")
        record.setdefault("priority", "medium")
        record.setdefault("created_at", now)
        record["updated_at"] = now
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO tasks (id, status, project_id, priority, updated_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    project_id = excluded.project_id,
                    priority = excluded.priority,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (
                    task_id,
                    str(record.get("status", "open")),
                    str(record.get("project_id", "")),
                    str(record.get("priority", "medium")),
                    now,
                    _dump_json(record),
                ),
            )
        return record

    def delete_task(self, task_id: str) -> bool:
        with self._write_tx() as conn:
            cur = conn.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
            return cur.rowcount > 0

    # -- Merge Requests ----------------------------------------------------
    def list_mrs(
        self,
        *,
        state: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        # Static parameterized SQL avoids dynamic WHERE composition while supporting optional filters.
        rows = self._connect().execute(
            "SELECT payload_json FROM mrs "
            "WHERE (? IS NULL OR state = ?) AND (? IS NULL OR project_id = ?) "
            "ORDER BY id ASC",
            (state, state, project_id, project_id),
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def get_mr(self, mr_id: str) -> dict[str, Any] | None:
        row = self._connect().execute("SELECT payload_json FROM mrs WHERE id = ?", (mr_id,)).fetchone()
        return json.loads(row["payload_json"]) if row is not None else None

    def save_mr(self, mr: dict[str, Any]) -> dict[str, Any]:
        record = dict(mr)
        mr_id = str(record.get("id") or f"mr-{uuid.uuid4().hex[:8]}")
        now = _utc_now()
        record["id"] = mr_id
        record.setdefault("state", "open")
        record["updated_at"] = now
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO mrs (id, state, project_id, updated_at, payload_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    state = excluded.state,
                    project_id = excluded.project_id,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (
                    mr_id,
                    str(record.get("state", "open")),
                    str(record.get("project_id", "")),
                    now,
                    _dump_json(record),
                ),
            )
        return record

    # -- Projects ----------------------------------------------------------
    def list_projects(self) -> list[dict[str, Any]]:
        rows = self._connect().execute("SELECT payload_json FROM projects ORDER BY id ASC").fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        row = self._connect().execute("SELECT payload_json FROM projects WHERE id = ?", (project_id,)).fetchone()
        return json.loads(row["payload_json"]) if row is not None else None

    def upsert_project(self, project: dict[str, Any]) -> dict[str, Any]:
        record = dict(project)
        pid = str(record.get("id") or record.get("name") or f"project-{uuid.uuid4().hex[:6]}")
        now = _utc_now()
        record["id"] = pid
        record.setdefault("name", pid)
        record["updated_at"] = now
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO projects (id, name, updated_at, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (pid, str(record["name"]), now, _dump_json(record)),
            )
        return record

    def save_projects(self, projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
        now = _utc_now()
        saved: list[dict[str, Any]] = []
        with self._write_tx() as conn:
            conn.execute("DELETE FROM projects")
            for item in projects:
                record = dict(item)
                pid = str(record.get("id") or record.get("name") or f"project-{uuid.uuid4().hex[:6]}")
                record["id"] = pid
                record.setdefault("name", pid)
                record["updated_at"] = now
                conn.execute(
                    "INSERT INTO projects (id, name, updated_at, payload_json) VALUES (?, ?, ?, ?)",
                    (pid, str(record["name"]), now, _dump_json(record)),
                )
                saved.append(record)
        return saved

    # -- Execution Runs ----------------------------------------------------
    def list_runs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        rows = self._connect().execute(
            "SELECT payload_json FROM runs ORDER BY seq DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def record_run(self, run: dict[str, Any]) -> dict[str, Any]:
        record = dict(run)
        run_id = str(record.get("id") or f"run-{uuid.uuid4().hex[:8]}")
        now = _utc_now()
        record["id"] = run_id
        record.setdefault("status", "completed")
        record.setdefault("recorded_at", now)
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO runs (id, status, recorded_at, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    recorded_at = excluded.recorded_at,
                    payload_json = excluded.payload_json
                """,
                (run_id, str(record["status"]), str(record["recorded_at"]), _dump_json(record)),
            )
        return record

    # -- Skills Metadata ---------------------------------------------------
    def get_skills_manifest(self) -> dict[str, Any]:
        manifest = self.get_kv("skills_manifest", None)
        return manifest if isinstance(manifest, dict) else {"schema_version": "2.0.0", "skills": []}

    def get_skills(self) -> list[dict[str, Any]]:
        manifest = self.get_skills_manifest()
        skills = manifest.get("skills", [])
        return list(skills) if isinstance(skills, list) else []

    def save_skills_manifest(self, manifest: dict[str, Any]) -> dict[str, Any]:
        doc = dict(manifest)
        doc.setdefault("schema_version", "2.0.0")
        doc["updated_at"] = _utc_now()
        self.set_kv("skills_manifest", doc)
        return doc

    # -- Knowledge Graph Overlay -------------------------------------------
    def get_kg_nodes(
        self,
        *,
        tier: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        # Static parameterized SQL avoids dynamic WHERE composition while supporting optional filters.
        rows = self._connect().execute(
            "SELECT payload_json FROM kg_nodes "
            "WHERE (? IS NULL OR tier = ?) AND (? IS NULL OR kind = ?) "
            "ORDER BY id ASC",
            (tier, tier, kind, kind),
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def get_kg_node(self, node_id: str) -> dict[str, Any] | None:
        row = self._connect().execute("SELECT payload_json FROM kg_nodes WHERE id = ?", (node_id,)).fetchone()
        return json.loads(row["payload_json"]) if row is not None else None

    def upsert_kg_node(self, node: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
        record = dict(node)
        node_id = str(record.get("id") or "").strip()
        if not node_id:
            raise ValueError("KG node requires a non-empty 'id'.")
        # Explicit tier argument is authoritative so payload fields cannot spoof target tier.
        effective_tier = str(tier or record.get("tier") or "personal").strip().lower() or "personal"
        record["tier"] = effective_tier
        now = _utc_now()
        record["updated_at"] = now
        kind = str(record.get("kind") or record.get("type") or "service")
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO kg_nodes (id, tier, kind, updated_at, payload_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    tier = excluded.tier,
                    kind = excluded.kind,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (node_id, effective_tier, kind, now, _dump_json(record)),
            )
            self._bump_sequence_in_tx(conn, "kg")
        return record

    def delete_kg_node(self, node_id: str) -> bool:
        with self._write_tx() as conn:
            cur = conn.execute("DELETE FROM kg_nodes WHERE id = ?", (node_id,))
            conn.execute("DELETE FROM kg_edges WHERE source_id = ? OR target_id = ?", (node_id, node_id))
            if cur.rowcount > 0:
                self._bump_sequence_in_tx(conn, "kg")
                return True
        return False

    def list_kg_edges(self, *, tier: str | None = None) -> list[dict[str, Any]]:
        if tier is not None:
            rows = self._connect().execute(
                "SELECT payload_json FROM kg_edges WHERE tier = ? ORDER BY edge_key ASC",
                (tier,),
            ).fetchall()
        else:
            rows = self._connect().execute("SELECT payload_json FROM kg_edges ORDER BY edge_key ASC").fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def add_kg_edge(self, edge: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
        record = dict(edge)
        source_id = str(record.get("source") or record.get("from") or "").strip()
        target_id = str(record.get("target") or record.get("to") or "").strip()
        relation = str(record.get("relation") or record.get("type") or "relates_to").strip()
        if not source_id or not target_id:
            raise ValueError("KG edge requires non-empty 'source' and 'target'.")
        # Explicit tier argument is authoritative so payload fields cannot spoof target tier.
        effective_tier = str(tier or record.get("tier") or "personal").strip().lower() or "personal"
        record["source"] = source_id
        record["target"] = target_id
        record["relation"] = relation
        record["tier"] = effective_tier
        now = _utc_now()
        record["updated_at"] = now
        edge_key = f"{effective_tier}:{source_id}->{target_id}:{relation}"
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO kg_edges (edge_key, tier, source_id, target_id, relation, updated_at, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(edge_key) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (edge_key, effective_tier, source_id, target_id, relation, now, _dump_json(record)),
            )
            self._bump_sequence_in_tx(conn, "kg")
        return record

    # -- Dynamic Events & Sequence -----------------------------------------
    def _bump_sequence_in_tx(self, conn: sqlite3.Connection, scope: str) -> int:
        conn.execute(
            """
            INSERT INTO sequences (scope, value) VALUES (?, 1)
            ON CONFLICT(scope) DO UPDATE SET value = value + 1
            """,
            (scope,),
        )
        row = conn.execute("SELECT value FROM sequences WHERE scope = ?", (scope,)).fetchone()
        return int(row["value"]) if row is not None else 1

    def bump_sequence(self, *, scope: str = "global") -> int:
        with self._write_tx() as conn:
            return self._bump_sequence_in_tx(conn, scope)

    def current_sequence(self) -> int:
        row = self._connect().execute("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM dynamic_events").fetchone()
        ev_seq = int(row["max_seq"]) if row is not None else 0
        seq_row = self._connect().execute("SELECT COALESCE(SUM(value), 0) AS total FROM sequences").fetchone()
        scoped = int(seq_row["total"]) if seq_row is not None else 0
        return max(ev_seq, scoped)

    def append_dynamic_event(self, event: dict[str, Any]) -> dict[str, Any]:
        record = dict(event)
        now = _utc_now()
        event_type = str(record.get("event_type") or record.get("type") or "event")
        record.setdefault("event_type", event_type)
        record.setdefault("timestamp", now)
        with self._write_tx() as conn:
            cur = conn.execute(
                "INSERT INTO dynamic_events (event_type, created_at, payload_json) VALUES (?, ?, ?)",
                (event_type, now, _dump_json(record)),
            )
            seq = int(cur.lastrowid or 0)
            record["sequence"] = seq
            conn.execute(
                "UPDATE dynamic_events SET payload_json = ? WHERE seq = ?",
                (_dump_json(record), seq),
            )
        return record

    def list_dynamic_events(
        self,
        *,
        since_sequence: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 2000))
        rows = self._connect().execute(
            "SELECT seq, payload_json FROM dynamic_events WHERE seq > ? ORDER BY seq ASC LIMIT ?",
            (int(since_sequence), safe_limit),
        ).fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            item = json.loads(row["payload_json"])
            item["sequence"] = int(row["seq"])
            events.append(item)
        return events

    # -- Telemetry Snapshots & Single-Flight Locks -------------------------
    def get_cached_snapshot(
        self,
        cache_key: str,
        *,
        now_epoch: float | None = None,
    ) -> dict[str, Any] | None:
        now = time.time() if now_epoch is None else float(now_epoch)
        row = self._connect().execute(
            "SELECT expires_at, payload_json FROM telemetry_snapshots WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if row is None or float(row["expires_at"]) <= now:
            return None
        return json.loads(row["payload_json"])

    def set_cached_snapshot(
        self,
        cache_key: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: float = 300.0,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        now = time.time() if now_epoch is None else float(now_epoch)
        expires_at = now + max(1.0, float(ttl_seconds))
        updated_at = _utc_now()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO telemetry_snapshots (cache_key, expires_at, updated_at, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (cache_key, expires_at, updated_at, _dump_json(payload)),
            )
        return dict(payload)

    def try_acquire_refresh_lock(
        self,
        lock_key: str,
        *,
        owner_id: str,
        ttl_seconds: float = 60.0,
        now_epoch: float | None = None,
    ) -> bool:
        now = time.time() if now_epoch is None else float(now_epoch)
        expires_at = now + max(1.0, float(ttl_seconds))
        with self._write_tx() as conn:
            conn.execute("DELETE FROM refresh_locks WHERE expires_at <= ?", (now,))
            existing = conn.execute(
                "SELECT owner_id, expires_at FROM refresh_locks WHERE lock_key = ?",
                (lock_key,),
            ).fetchone()
            # Allow re-entrant renewal by the same owner, or acquire if no live lock exists.
            if existing is not None and str(existing["owner_id"]) != owner_id:
                return False
            conn.execute(
                """
                INSERT INTO refresh_locks (lock_key, owner_id, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(lock_key) DO UPDATE SET
                    owner_id = excluded.owner_id,
                    expires_at = excluded.expires_at
                """,
                (lock_key, owner_id, expires_at),
            )
            return True

    def release_refresh_lock(self, lock_key: str, *, owner_id: str) -> bool:
        with self._write_tx() as conn:
            cur = conn.execute(
                "DELETE FROM refresh_locks WHERE lock_key = ? AND owner_id = ?",
                (lock_key, owner_id),
            )
            return cur.rowcount > 0

    # -- Sliding-Window Rate Limiting --------------------------------------
    def check_rate_limit(
        self,
        key: str,
        limit: int,
        window_sec: float,
        *,
        now_epoch: float | None = None,
    ) -> tuple[bool, int, float]:
        now = time.time() if now_epoch is None else float(now_epoch)
        safe_limit = max(1, int(limit))
        safe_window = max(0.1, float(window_sec))
        cutoff = now - safe_window
        with self._write_tx() as conn:
            conn.execute(
                "DELETE FROM rate_limits WHERE bucket_key = ? AND hit_epoch < ?",
                (key, cutoff),
            )
            row = conn.execute(
                "SELECT COUNT(*) AS cnt, MIN(hit_epoch) AS oldest FROM rate_limits WHERE bucket_key = ?",
                (key,),
            ).fetchone()
            count = int(row["cnt"]) if row is not None else 0
            if count >= safe_limit:
                oldest = float(row["oldest"]) if row and row["oldest"] is not None else now
                retry_after = max(0.0, (oldest + safe_window) - now)
                return False, 0, retry_after
            conn.execute(
                "INSERT INTO rate_limits (bucket_key, hit_epoch) VALUES (?, ?)",
                (key, now),
            )
            remaining = max(0, safe_limit - (count + 1))
            return True, remaining, 0.0

    # -- Generic KV --------------------------------------------------------
    def get_kv(self, key: str, default: Any = None) -> Any:
        row = self._connect().execute("SELECT value_json FROM kv_store WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value_json"]) if row is not None else default

    def set_kv(self, key: str, value: Any) -> Any:
        now = _utc_now()
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO kv_store (key, updated_at, value_json)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    value_json = excluded.value_json
                """,
                (key, now, _dump_json(value)),
            )
        return value
