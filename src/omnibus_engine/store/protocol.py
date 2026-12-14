# SPDX-License-Identifier: Apache-2.0
"""Protocol contract for multi-replica Brain state persistence.

All mutable state in Omnibus v2 (tasks, MRs, projects, execution runs, skills
metadata, knowledge graph overlays, dynamic UI events, cached telemetry
snapshots, single-flight refresh locks, and sliding-window rate limits) flows
through ``OmnibusStateStore`` so Kubernetes deployments can scale horizontally
with ``replicas >= 2`` against shared PostgreSQL or run locally on WAL-mode
SQLite with zero flat-file locking.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class OmnibusStateStore(Protocol):
    """Atomic, multi-process and multi-replica state backend contract."""

    backend_name: str

    # -- Tasks -------------------------------------------------------------
    def list_tasks(
        self,
        *,
        status: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_task(self, task_id: str) -> dict[str, Any] | None: ...

    def save_task(self, task: dict[str, Any]) -> dict[str, Any]: ...

    def delete_task(self, task_id: str) -> bool: ...

    # -- Merge Requests ----------------------------------------------------
    def list_mrs(
        self,
        *,
        state: str | None = None,
        project_id: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_mr(self, mr_id: str) -> dict[str, Any] | None: ...

    def save_mr(self, mr: dict[str, Any]) -> dict[str, Any]: ...

    # -- Projects ----------------------------------------------------------
    def list_projects(self) -> list[dict[str, Any]]: ...

    def get_project(self, project_id: str) -> dict[str, Any] | None: ...

    def save_projects(self, projects: list[dict[str, Any]]) -> list[dict[str, Any]]: ...

    def upsert_project(self, project: dict[str, Any]) -> dict[str, Any]: ...

    # -- Execution Runs ----------------------------------------------------
    def list_runs(self, *, limit: int = 100) -> list[dict[str, Any]]: ...

    def record_run(self, run: dict[str, Any]) -> dict[str, Any]: ...

    # -- Skills Metadata ---------------------------------------------------
    def get_skills(self) -> list[dict[str, Any]]: ...

    def get_skills_manifest(self) -> dict[str, Any]: ...

    def save_skills_manifest(self, manifest: dict[str, Any]) -> dict[str, Any]: ...

    # -- Knowledge Graph Overlay (Store-Backed) ----------------------------
    def get_kg_nodes(
        self,
        *,
        tier: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def get_kg_node(self, node_id: str) -> dict[str, Any] | None: ...

    def upsert_kg_node(
        self,
        node: dict[str, Any],
        *,
        tier: str = "personal",
    ) -> dict[str, Any]: ...

    def delete_kg_node(self, node_id: str) -> bool: ...

    def list_kg_edges(self, *, tier: str | None = None) -> list[dict[str, Any]]: ...

    def add_kg_edge(
        self,
        edge: dict[str, Any],
        *,
        tier: str = "personal",
    ) -> dict[str, Any]: ...

    # -- Dynamic Events (Shared Across Replicas) ---------------------------
    def append_dynamic_event(self, event: dict[str, Any]) -> dict[str, Any]: ...

    def list_dynamic_events(
        self,
        *,
        since_sequence: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]: ...

    def current_sequence(self) -> int: ...

    def bump_sequence(self, *, scope: str = "global") -> int: ...

    # -- Telemetry Snapshots & Single-Flight Refresh Lock ------------------
    def get_cached_snapshot(
        self,
        cache_key: str,
        *,
        now_epoch: float | None = None,
    ) -> dict[str, Any] | None: ...

    def set_cached_snapshot(
        self,
        cache_key: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: float = 300.0,
        now_epoch: float | None = None,
    ) -> dict[str, Any]: ...

    def try_acquire_refresh_lock(
        self,
        lock_key: str,
        *,
        owner_id: str,
        ttl_seconds: float = 60.0,
        now_epoch: float | None = None,
    ) -> bool: ...

    def release_refresh_lock(self, lock_key: str, *, owner_id: str) -> bool: ...

    # -- Sliding-Window Rate Limiting (Shared Across Replicas) -------------
    def check_rate_limit(
        self,
        key: str,
        limit: int,
        window_sec: float,
        *,
        now_epoch: float | None = None,
    ) -> tuple[bool, int, float]: ...

    # -- Generic KV & Lifecycle --------------------------------------------
    def get_kv(self, key: str, default: Any = None) -> Any: ...

    def set_kv(self, key: str, value: Any) -> Any: ...

    def close(self) -> None: ...
