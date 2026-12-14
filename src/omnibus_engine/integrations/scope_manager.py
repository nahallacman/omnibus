# SPDX-License-Identifier: Apache-2.0
"""Store-backed visual workspace scope manager shared across Omnibus API replicas."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from omnibus_engine.store.protocol import OmnibusStateStore

_SCOPES_KV_KEY = "workspace_scopes"

DEFAULT_SCOPES: tuple[dict[str, Any], ...] = (
    {
        "id": "default",
        "name": "All Curated Knowledge",
        "description": "Unified view across company, group, and personal Knowledge Graph tiers.",
        "tiers": ["company", "group", "personal"],
        "sources": ["omnibus-kg", "ai-foundations"],
    },
    {
        "id": "platform",
        "name": "Platform & Cluster Services",
        "description": "Focused view on services, APIs, datastores, and cluster topologies.",
        "tiers": ["company", "group"],
        "sources": ["omnibus-kg"],
    },
)


class ScopeManager:
    """Persists and resolves workspace view scopes in ``OmnibusStateStore``."""

    def __init__(self, store: OmnibusStateStore) -> None:
        self._store = store

    def _load_map(self) -> dict[str, dict[str, Any]]:
        raw = self._store.get_kv(_SCOPES_KV_KEY, None)
        if isinstance(raw, dict) and raw:
            return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}
        return {item["id"]: dict(item) for item in DEFAULT_SCOPES}

    def list_scopes(self) -> list[dict[str, Any]]:
        scopes = self._load_map()
        return [scopes[k] for k in sorted(scopes.keys())]

    def get_scope(self, scope_id: str) -> dict[str, Any] | None:
        return self._load_map().get(scope_id)

    def upsert_scope(self, scope: dict[str, Any]) -> dict[str, Any]:
        sid = str(scope.get("id") or "").strip()
        if not sid:
            raise ValueError("Scope requires a non-empty 'id'.")
        scopes = self._load_map()
        record = dict(scopes.get(sid, {}))
        record.update(scope)
        record["id"] = sid
        record.setdefault("name", sid)
        record["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        scopes[sid] = record
        self._store.set_kv(_SCOPES_KV_KEY, scopes)
        return record

    def delete_scope(self, scope_id: str) -> bool:
        if scope_id == "default":
            raise ValueError("Cannot delete the built-in 'default' scope.")
        scopes = self._load_map()
        if scope_id not in scopes:
            return False
        del scopes[scope_id]
        self._store.set_kv(_SCOPES_KV_KEY, scopes)
        return True
