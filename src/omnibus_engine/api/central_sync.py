# SPDX-License-Identifier: Apache-2.0
"""Omnibus multi-replica sync service, MLS lease slice delivery, and client cache."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.request import Request, urlopen

from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.security.mls_lattice import (
    AccessLease,
    ClassificationPolicyRegistry,
    HostRating,
    SecurityLabel,
    apply_visibility_filter,
    issue_access_lease,
)
from omnibus_engine.store.factory import read_json_safe, write_json_atomic
from omnibus_engine.store.protocol import OmnibusStateStore


@dataclass(frozen=True)
class CentralPolicy:
    """Governance policy for Omnibus sync endpoints."""

    org_name: str = "omnibus"
    default_lease_ttl_seconds: int = 3600
    allow_personal_writes: bool = True
    require_mr_for_shared_tiers: bool = True
    allowed_tiers: tuple[str, ...] = ("company", "group", "personal")


class CentralOmnibusService:
    """Store-backed Omnibus lease, MLS slice, and KG mutation service."""

    def __init__(
        self,
        store: OmnibusStateStore,
        *,
        signing_key: bytes,
        policy: CentralPolicy | None = None,
        registry: ClassificationPolicyRegistry | None = None,
    ) -> None:
        self._store = store
        self._signing_key = bytes(signing_key)
        self.policy = policy or CentralPolicy()
        self._registry = registry or ClassificationPolicyRegistry()

    def get_config(self) -> dict[str, Any]:
        return {
            "schema_version": "2.0.0",
            "org_name": self.policy.org_name,
            "backend": self._store.backend_name,
            "default_lease_ttl_seconds": self.policy.default_lease_ttl_seconds,
            "allowed_tiers": list(self.policy.allowed_tiers),
            "require_mr_for_shared_tiers": self.policy.require_mr_for_shared_tiers,
        }

    def issue_lease(
        self,
        *,
        subject: str,
        user_clearance: SecurityLabel,
        host_rating: HostRating,
        ttl_seconds: int | None = None,
    ) -> AccessLease:
        return issue_access_lease(
            subject=subject,
            user_clearance=user_clearance,
            host_rating=host_rating,
            signing_key=self._signing_key,
            ttl_seconds=ttl_seconds or self.policy.default_lease_ttl_seconds,
        )

    def get_slice(self, clearance: SecurityLabel, *, tier: str | None = None) -> dict[str, Any]:
        all_nodes = self._store.get_kg_nodes(tier=tier)
        all_edges = self._store.list_kg_edges(tier=tier)
        visible_nodes = apply_visibility_filter(all_nodes, clearance, registry=self._registry)
        visible_ids = {str(n["id"]) for n in visible_nodes}
        visible_edges = [
            e for e in all_edges
            if str(e.get("source")) in visible_ids and str(e.get("target")) in visible_ids
        ]
        return {
            "schema_version": "2.0.0",
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "clearance": clearance.to_dict(),
            "graph_revision": compute_graph_revision(visible_nodes, visible_edges),
            "nodes": visible_nodes,
            "edges": visible_edges,
        }

    def upsert_node(self, node: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
        saved = self._store.upsert_kg_node(node, tier=tier)
        self._store.append_dynamic_event({"event_type": "kg_node_upserted", "node_id": saved["id"], "tier": tier})
        return saved

    def add_edge(self, edge: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
        saved = self._store.add_kg_edge(edge, tier=tier)
        self._store.append_dynamic_event({
            "event_type": "kg_edge_added",
            "source": saved["source"],
            "target": saved["target"],
            "tier": tier,
        })
        return saved

    def delete_node(self, node_id: str) -> bool:
        deleted = self._store.delete_kg_node(node_id)
        if deleted:
            self._store.append_dynamic_event({"event_type": "kg_node_deleted", "node_id": node_id})
        return deleted


def split_slice_by_storage(
    slice_payload: dict[str, Any],
    *,
    registry: ClassificationPolicyRegistry | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Partition KG nodes by MLS storage mode (plain, aead_envelope, remote_only_enclave)."""
    reg = registry or ClassificationPolicyRegistry()
    buckets: dict[str, list[dict[str, Any]]] = {
        "plain": [],
        "aead_envelope": [],
        "remote_only_enclave": [],
    }
    for node in slice_payload.get("nodes", []):
        label = reg.resolve_label(node.get("security_label") or node.get("classification"))
        mode = reg.storage_mode_for(label)
        buckets.setdefault(mode, []).append(node)
    return buckets


def sync_local_cache(cache_path: Path, slice_payload: dict[str, Any]) -> dict[str, Any]:
    """Persist only plain-eligible nodes to local disk cache; never persist enclave objects."""
    buckets = split_slice_by_storage(slice_payload)
    safe_cache = {
        "schema_version": "2.0.0",
        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": slice_payload.get("graph_revision", ""),
        "nodes": buckets["plain"],
        "edges": slice_payload.get("edges", []),
        "excluded_aead_count": len(buckets["aead_envelope"]),
        "excluded_enclave_count": len(buckets["remote_only_enclave"]),
    }
    write_json_atomic(Path(cache_path), safe_cache)
    return safe_cache


def load_local_cache(cache_path: Path) -> dict[str, Any]:
    raw = read_json_safe(Path(cache_path), None)
    return raw if isinstance(raw, dict) else {"nodes": [], "edges": [], "graph_revision": ""}


def purge_local_cache(cache_path: Path) -> bool:
    p = Path(cache_path)
    if p.is_file():
        p.unlink()
        return True
    return False


def central_mode_settings(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Read Omnibus client configuration from environment variables."""
    src = os.environ if env is None else env
    url = str(src.get("OMNIBUS_CENTRAL_URL") or "").strip().rstrip("/")
    token = str(src.get("OMNIBUS_CENTRAL_TOKEN") or "").strip()
    return {"enabled": bool(url), "central_url": url, "has_token": bool(token)}


def is_central_mode(env: Mapping[str, str] | None = None) -> bool:
    return bool(central_mode_settings(env)["enabled"])


def filter_local_tier_paths(tier_paths: dict[str, Path], *, env: Mapping[str, str] | None = None) -> dict[str, Path]:
    """In central mode, keep only the personal local tier unless overridden."""
    if not is_central_mode(env):
        return dict(tier_paths)
    return {k: v for k, v in tier_paths.items() if k == "personal"}


class CentralOmnibusClient:
    """SSRF-guarded HTTP client talking to Omnibus v2 endpoints."""

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str = "",
        http_fetcher: Callable[[str, str, dict[str, str], bytes | None], tuple[int, bytes]] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = bearer_token.strip()
        self._fetcher = http_fetcher
        self._guard = GitAndEgressGuard()

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        self._guard.validate_outbound_url(url)
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        raw_body: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw_body = json.dumps(body, sort_keys=True).encode("utf-8")
        if self._fetcher is not None:
            status, resp_bytes = self._fetcher(method, url, headers, raw_body)
            return {"status": status, "data": json.loads(resp_bytes.decode("utf-8")) if resp_bytes else {}}
        req = Request(url, data=raw_body, headers=headers, method=method)
        with urlopen(req, timeout=10) as resp:  # noqa: S310
            return {"status": int(getattr(resp, "status", 200)), "data": json.loads(resp.read().decode("utf-8"))}

    def get_config(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/config")

    def get_slice(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/slice")

    def upsert_node(self, node: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
        return self._request("POST", "/api/v1/nodes", {"node": node, "tier": tier})


def load_central_view(client: CentralOmnibusClient) -> dict[str, Any]:
    return client.get_slice()


def central_kg_write(client: CentralOmnibusClient, node: dict[str, Any], *, tier: str = "personal") -> dict[str, Any]:
    return client.upsert_node(node, tier=tier)
