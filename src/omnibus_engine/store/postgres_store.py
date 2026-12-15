# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL multi-replica implementation of OmnibusStateStore (psycopg v3).

Unlocks Kubernetes horizontal scaling (``replicas >= 2``) using row-level
``SELECT ... FOR UPDATE``, idempotent ``ON CONFLICT DO UPDATE``, PostgreSQL
advisory locks (``pg_try_advisory_lock(hashtext(%s))``) for single-flight
telemetry refresh, and shared dynamic event / rate-limit tables.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import time
from typing import Any, Callable, Iterator
import uuid

POSTGRES_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tasks (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'open',
        project_id TEXT NOT NULL DEFAULT '',
        priority TEXT NOT NULL DEFAULT 'medium',
        updated_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mrs (
        id TEXT PRIMARY KEY,
        state TEXT NOT NULL DEFAULT 'open',
        project_id TEXT NOT NULL DEFAULT '',
        updated_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL DEFAULT '',
        updated_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS runs (
        seq BIGSERIAL PRIMARY KEY,
        id TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL DEFAULT 'completed',
        recorded_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS kg_nodes (
        id TEXT PRIMARY KEY,
        tier TEXT NOT NULL DEFAULT 'personal',
        kind TEXT NOT NULL DEFAULT 'service',
        updated_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS kg_edges (
        edge_key TEXT PRIMARY KEY,
        tier TEXT NOT NULL DEFAULT 'personal',
        source_id TEXT NOT NULL,
        target_id TEXT NOT NULL,
        relation TEXT NOT NULL DEFAULT 'relates_to',
        updated_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS dynamic_events (
        seq BIGSERIAL PRIMARY KEY,
        event_type TEXT NOT NULL DEFAULT 'event',
        created_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sequences (
        scope TEXT PRIMARY KEY,
        value BIGINT NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS telemetry_snapshots (
        cache_key TEXT PRIMARY KEY,
        expires_at DOUBLE PRECISION NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS refresh_locks (
        lock_key TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rate_limits (
        id BIGSERIAL PRIMARY KEY,
        bucket_key TEXT NOT NULL,
        hit_epoch DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_rate_limits_key_epoch
        ON rate_limits (bucket_key, hit_epoch)
    """,
    """
    CREATE TABLE IF NOT EXISTS kv_store (
        key TEXT PRIMARY KEY,
        updated_at TIMESTAMPTZ NOT NULL,
        value_json JSONB NOT NULL
    )
    """,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dump_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False)


def _decode_json(raw: Any) -> Any:
    return json.loads(raw) if isinstance(raw, str) else raw


class PostgresStore:
    """psycopg v3 PostgreSQL store conforming to ``OmnibusStateStore``."""

    backend_name: str = "postgres"

    def __init__(
        self,
        dsn: str,
        *,
        connection_factory: Callable[[str], Any] | None = None,
        auto_migrate: bool = True,
    ) -> None:
        self.dsn = str(dsn).strip()
        if not self.dsn:
            raise ValueError("PostgresStore requires a non-empty PostgreSQL DSN.")
        self._conn_factory = connection_factory or self._default_connect
        self._conn: Any | None = None
        if auto_migrate:
            self.ensure_schema()

    @staticmethod
    def _default_connect(dsn: str) -> Any:
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "psycopg v3 is required for PostgresStore. Install omnibus-engine[postgres]."
            ) from exc
        return psycopg.connect(dsn)

    def _get_conn(self) -> Any:
        if self._conn is None:
            self._conn = self._conn_factory(self.dsn)
        return self._conn

    @contextmanager
    def _tx(self) -> Iterator[Any]:
        conn = self._get_conn()
        cur = conn.cursor()
        try:
            yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()

    def ensure_schema(self) -> None:
        with self._tx() as cur:
            for stmt in POSTGRES_DDL_STATEMENTS:
                cur.execute(stmt)

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    # -- Tasks -------------------------------------------------------------
    def list_tasks(
        self,
        *,
        status: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        # Static parameterized SQL with typed NULL checks prevents dynamic WHERE composition.
        with self._tx() as cur:
            cur.execute(
                "SELECT payload_json FROM tasks "
                "WHERE (%s::text IS NULL OR status = %s) AND (%s::text IS NULL OR project_id = %s) "
                "ORDER BY id ASC",
                (status, status, project_id, project_id),
            )
            return [_decode_json(row[0]) for row in cur.fetchall()]

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with self._tx() as cur:
            cur.execute("SELECT payload_json FROM tasks WHERE id = %s", (task_id,))
            row = cur.fetchone()
            return _decode_json(row[0]) if row is not None else None

    def save_task(self, task: dict[str, Any]) -> dict[str, Any]:
        record = dict(task)
        task_id = str(record.get("id") or f"task-{uuid.uuid4().hex[:8]}")
        now = _utc_now()
        record["id"] = task_id
        record.setdefault("status", "open")
        record.setdefault("priority", "medium")
        record["updated_at"] = now
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO tasks (id, status, project_id, priority, updated_at, payload_json)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    status = EXCLUDED.status,
                    project_id = EXCLUDED.project_id,
                    priority = EXCLUDED.priority,
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
                """,
                (
                    task_id,
                    str(record["status"]),
                    str(record.get("project_id", "")),
                    str(record["priority"]),
                    now,
                    _dump_json(record),
                ),
            )
        return record

    def delete_task(self, task_id: str) -> bool:
        with self._tx() as cur:
            cur.execute("DELETE FROM tasks WHERE id = %s", (task_id,))
            return int(getattr(cur, "rowcount", 0)) > 0

    # -- Merge Requests ----------------------------------------------------
    def list_mrs(
        self,
        *,
        state: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]:
        # Static parameterized SQL with typed NULL checks prevents dynamic WHERE composition.
        with self._tx() as cur:
            cur.execute(
                "SELECT payload_json FROM mrs "
                "WHERE (%s::text IS NULL OR state = %s) AND (%s::text IS NULL OR project_id = %s) "
                "ORDER BY id ASC",
                (state, state, project_id, project_id),
            )
            return [_decode_json(row[0]) for row in cur.fetchall()]

    def get_mr(self, mr_id: str) -> dict[str, Any] | None:
        with self._tx() as cur:
            cur.execute("SELECT payload_json FROM mrs WHERE id = %s", (mr_id,))
            row = cur.fetchone()
            return _decode_json(row[0]) if row is not None else None

    def save_mr(self, mr: dict[str, Any]) -> dict[str, Any]:
        record = dict(mr)
        mr_id = str(record.get("id") or f"mr-{uuid.uuid4().hex[:8]}")
        now = _utc_now()
        record["id"] = mr_id
        record.setdefault("state", "open")
        record["updated_at"] = now
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO mrs (id, state, project_id, updated_at, payload_json)
                VALUES (%s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    state = EXCLUDED.state,
                    project_id = EXCLUDED.project_id,
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
                """,
                (mr_id, str(record["state"]), str(record.get("project_id", "")), now, _dump_json(record)),
            )
        return record

    # -- Projects ----------------------------------------------------------
    def list_projects(self) -> list[dict[str, Any]]:
        with self._tx() as cur:
            cur.execute("SELECT payload_json FROM projects ORDER BY id ASC")
            return [_decode_json(row[0]) for row in cur.fetchall()]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        with self._tx() as cur:
            cur.execute("SELECT payload_json FROM projects WHERE id = %s", (project_id,))
            row = cur.fetchone()
            return _decode_json(row[0]) if row is not None else None

    def upsert_project(self, project: dict[str, Any]) -> dict[str, Any]:
        record = dict(project)
        pid = str(record.get("id") or record.get("name") or f"project-{uuid.uuid4().hex[:6]}")
        now = _utc_now()
        record["id"] = pid
        record.setdefault("name", pid)
        record["updated_at"] = now
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO projects (id, name, updated_at, payload_json)
                VALUES (%s, %s, %s, %s::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    name = EXCLUDED.name,
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
                """,
                (pid, str(record["name"]), now, _dump_json(record)),
            )
        return record

    def save_projects(self, projects: list[dict[str, Any]]) -> list[dict[str, Any]]:
        now = _utc_now()
        saved: list[dict[str, Any]] = []
        with self._tx() as cur:
            cur.execute("DELETE FROM projects")
            for item in projects:
                record = dict(item)
                pid = str(record.get("id") or record.get("name") or f"project-{uuid.uuid4().hex[:6]}")
                record["id"] = pid
                record.setdefault("name", pid)
                record["updated_at"] = now
                cur.execute(
                    "INSERT INTO projects (id, name, updated_at, payload_json) VALUES (%s, %s, %s, %s::jsonb)",
                    (pid, str(record["name"]), now, _dump_json(record)),
                )
                saved.append(record)
        return saved

    # -- Execution Runs ----------------------------------------------------
    def list_runs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 1000))
        with self._tx() as cur:
            cur.execute("SELECT payload_json FROM runs ORDER BY seq DESC LIMIT %s", (safe_limit,))
            return [_decode_json(row[0]) for row in cur.fetchall()]

    def record_run(self, run: dict[str, Any]) -> dict[str, Any]:
        record = dict(run)
        run_id = str(record.get("id") or f"run-{uuid.uuid4().hex[:8]}")
        now = _utc_now()
        record["id"] = run_id
        record.setdefault("status", "completed")
        record.setdefault("recorded_at", now)
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO runs (id, status, recorded_at, payload_json)
                VALUES (%s, %s, %s, %s::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    status = EXCLUDED.status,
                    recorded_at = EXCLUDED.recorded_at,
                    payload_json = EXCLUDED.payload_json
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
        # Static parameterized SQL with typed NULL checks prevents dynamic WHERE composition.
        with self._tx() as cur:
            cur.execute(
                "SELECT payload_json FROM kg_nodes "
                "WHERE (%s::text IS NULL OR tier = %s) AND (%s::text IS NULL OR kind = %s) "
                "ORDER BY id ASC",
                (tier, tier, kind, kind),
            )
            return [_decode_json(row[0]) for row in cur.fetchall()]

    def get_kg_node(self, node_id: str) -> dict[str, Any] | None:
        with self._tx() as cur:
            cur.execute("SELECT payload_json FROM kg_nodes WHERE id = %s", (node_id,))
            row = cur.fetchone()
            return _decode_json(row[0]) if row is not None else None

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
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO kg_nodes (id, tier, kind, updated_at, payload_json)
                VALUES (%s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    tier = EXCLUDED.tier,
                    kind = EXCLUDED.kind,
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
                """,
                (node_id, effective_tier, kind, now, _dump_json(record)),
            )
        return record

    def delete_kg_node(self, node_id: str) -> bool:
        with self._tx() as cur:
            cur.execute("DELETE FROM kg_nodes WHERE id = %s", (node_id,))
            deleted = int(getattr(cur, "rowcount", 0)) > 0
            cur.execute("DELETE FROM kg_edges WHERE source_id = %s OR target_id = %s", (node_id, node_id))
            return deleted

    def list_kg_edges(self, *, tier: str | None = None) -> list[dict[str, Any]]:
        with self._tx() as cur:
            if tier is not None:
                cur.execute("SELECT payload_json FROM kg_edges WHERE tier = %s ORDER BY edge_key ASC", (tier,))
            else:
                cur.execute("SELECT payload_json FROM kg_edges ORDER BY edge_key ASC")
            return [_decode_json(row[0]) for row in cur.fetchall()]

    def add_kg_edge(self, edge: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
        record = dict(edge)
        source_id = str(record.get("source") or record.get("from") or "").strip()
        target_id = str(record.get("target") or record.get("to") or "").strip()
        relation = str(record.get("relation") or record.get("type") or "relates_to").strip()
        if not source_id or not target_id:
            raise ValueError("KG edge requires non-empty 'source' and 'target'.")
        # Explicit tier argument is authoritative so payload fields cannot spoof target tier.
        effective_tier = str(tier or record.get("tier") or "personal").strip().lower() or "personal"
        record.update({"source": source_id, "target": target_id, "relation": relation, "tier": effective_tier})
        now = _utc_now()
        record["updated_at"] = now
        edge_key = f"{effective_tier}:{source_id}->{target_id}:{relation}"
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO kg_edges (edge_key, tier, source_id, target_id, relation, updated_at, payload_json)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (edge_key) DO UPDATE SET
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
                """,
                (edge_key, effective_tier, source_id, target_id, relation, now, _dump_json(record)),
            )
        return record

    # -- Dynamic Events & Sequence -----------------------------------------
    def bump_sequence(self, *, scope: str = "global") -> int:
        with self._tx() as cur:
            cur.execute("INSERT INTO sequences (scope, value) VALUES (%s, 0) ON CONFLICT (scope) DO NOTHING", (scope,))
            cur.execute("SELECT value FROM sequences WHERE scope = %s FOR UPDATE", (scope,))
            row = cur.fetchone()
            next_val = (int(row[0]) if row is not None else 0) + 1
            cur.execute("UPDATE sequences SET value = %s WHERE scope = %s", (next_val, scope))
            return next_val

    def current_sequence(self) -> int:
        with self._tx() as cur:
            cur.execute("SELECT COALESCE(MAX(seq), 0) FROM dynamic_events")
            row = cur.fetchone()
            return int(row[0]) if row is not None else 0

    def append_dynamic_event(self, event: dict[str, Any]) -> dict[str, Any]:
        record = dict(event)
        now = _utc_now()
        event_type = str(record.get("event_type") or record.get("type") or "event")
        record.setdefault("event_type", event_type)
        record.setdefault("timestamp", now)
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO dynamic_events (event_type, created_at, payload_json)
                VALUES (%s, %s, %s::jsonb)
                RETURNING seq
                """,
                (event_type, now, _dump_json(record)),
            )
            row = cur.fetchone()
            record["sequence"] = int(row[0]) if row is not None else 1
        return record

    def list_dynamic_events(
        self,
        *,
        since_sequence: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 2000))
        with self._tx() as cur:
            cur.execute(
                "SELECT seq, payload_json FROM dynamic_events WHERE seq > %s ORDER BY seq ASC LIMIT %s",
                (int(since_sequence), safe_limit),
            )
            events: list[dict[str, Any]] = []
            for seq, payload in cur.fetchall():
                item = dict(_decode_json(payload))
                item["sequence"] = int(seq)
                events.append(item)
            return events

    # -- Telemetry Snapshots & Single-Flight Advisory Locks ----------------
    def get_cached_snapshot(
        self,
        cache_key: str,
        *,
        now_epoch: float | None = None,
    ) -> dict[str, Any] | None:
        now = time.time() if now_epoch is None else float(now_epoch)
        with self._tx() as cur:
            cur.execute(
                "SELECT expires_at, payload_json FROM telemetry_snapshots WHERE cache_key = %s",
                (cache_key,),
            )
            row = cur.fetchone()
            if row is None or float(row[0]) <= now:
                return None
            return _decode_json(row[1])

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
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO telemetry_snapshots (cache_key, expires_at, updated_at, payload_json)
                VALUES (%s, %s, %s, %s::jsonb)
                ON CONFLICT (cache_key) DO UPDATE SET
                    expires_at = EXCLUDED.expires_at,
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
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
        with self._tx() as cur:
            cur.execute("SELECT pg_try_advisory_lock(hashtext(%s))", (lock_key,))
            row = cur.fetchone()
            acquired = bool(row[0]) if row is not None else False
            if not acquired:
                return False
            cur.execute(
                """
                INSERT INTO refresh_locks (lock_key, owner_id, expires_at)
                VALUES (%s, %s, %s)
                ON CONFLICT (lock_key) DO UPDATE SET
                    owner_id = EXCLUDED.owner_id,
                    expires_at = EXCLUDED.expires_at
                """,
                (lock_key, owner_id, expires_at),
            )
            return True

    def release_refresh_lock(self, lock_key: str, *, owner_id: str) -> bool:
        with self._tx() as cur:
            cur.execute("DELETE FROM refresh_locks WHERE lock_key = %s AND owner_id = %s", (lock_key, owner_id))
            cur.execute("SELECT pg_advisory_unlock(hashtext(%s))", (lock_key,))
            row = cur.fetchone()
            return bool(row[0]) if row is not None else False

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
        with self._tx() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"rl:{key}",))
            cur.execute("DELETE FROM rate_limits WHERE bucket_key = %s AND hit_epoch < %s", (key, cutoff))
            cur.execute(
                "SELECT COUNT(*), MIN(hit_epoch) FROM rate_limits WHERE bucket_key = %s",
                (key,),
            )
            row = cur.fetchone()
            count = int(row[0]) if row is not None else 0
            if count >= safe_limit:
                oldest = float(row[1]) if row and row[1] is not None else now
                return False, 0, max(0.0, (oldest + safe_window) - now)
            cur.execute("INSERT INTO rate_limits (bucket_key, hit_epoch) VALUES (%s, %s)", (key, now))
            return True, max(0, safe_limit - (count + 1)), 0.0

    # -- Generic KV --------------------------------------------------------
    def get_kv(self, key: str, default: Any = None) -> Any:
        with self._tx() as cur:
            cur.execute("SELECT value_json FROM kv_store WHERE key = %s", (key,))
            row = cur.fetchone()
            return _decode_json(row[0]) if row is not None else default

    def set_kv(self, key: str, value: Any) -> Any:
        now = _utc_now()
        with self._tx() as cur:
            cur.execute(
                """
                INSERT INTO kv_store (key, updated_at, value_json)
                VALUES (%s, %s, %s::jsonb)
                ON CONFLICT (key) DO UPDATE SET
                    updated_at = EXCLUDED.updated_at,
                    value_json = EXCLUDED.value_json
                """,
                (key, now, _dump_json(value)),
            )
        return value
