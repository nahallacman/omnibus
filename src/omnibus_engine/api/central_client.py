# SPDX-License-Identifier: Apache-2.0
"""No-redirect Central Omnibus sync client, AEAD local cache sealing, and store-backed client helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import ssl
from typing import Any, Callable, Mapping
import urllib.error
from urllib.request import Request, urlopen

from omnibus_engine.api.central_sync import (
    CACHE_ENVELOPE_FILE,
    CACHE_MANIFEST_FILE,
    CACHE_SCHEMA_VERSION,
    CentralSyncError,
    LEASE_HEADER,
    MAX_SLICE_BYTES,
    SLICE_SCHEMA_VERSION,
    _label_from_dict,
    build_no_redirect_opener,
    encode_lease_header,
    require_secure_url,
)
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.security.aead_envelopes import (
    open_envelope_with_dek,
    seal_envelope_with_dek,
    zeroize_bytearray,
)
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


class CentralSyncClient:
    """No-redirect HTTPS/loopback client talking to CentralSyncService."""

    def __init__(
        self,
        base_url: str,
        id_token: str,
        *,
        timeout: float = 15.0,
        ssl_context: ssl.SSLContext | None = None,
        allow_insecure_http: bool = False,
    ) -> None:
        self.base_url = require_secure_url(base_url, allow_insecure_http).rstrip("/")
        if not str(id_token or "").strip():
            raise ValueError("An OIDC ID token is required")
        self._token = id_token.strip()
        self.timeout = float(timeout)
        self.ssl_context = ssl_context

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        headers.update(extra_headers or {})
        req = Request(self.base_url + path, data=data, headers=headers, method=method)
        opener = build_no_redirect_opener(self.ssl_context)
        try:
            with opener.open(req, timeout=self.timeout) as resp:  # noqa: S310
                raw = resp.read(MAX_SLICE_BYTES + 1)
            if len(raw) > MAX_SLICE_BYTES:
                raise CentralSyncError(f"central server response exceeds {MAX_SLICE_BYTES} bytes")
            return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise CentralSyncError(f"central server returned HTTP {exc.code}", status=exc.code) from exc

    def request_lease(
        self,
        machine_id: str,
        agent_id: str = "omnibus-client",
        host_label: SecurityLabel | None = None,
        agent_label: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"machine_id": machine_id, "agent_id": agent_id}
        if host_label is not None:
            body["host_label"] = host_label.to_dict()
        if agent_label is not None:
            body["agent_label"] = agent_label.to_dict()
        return self._request("POST", "/api/v1/lease", body=body)

    def fetch_slice(self, lease_dict: Mapping[str, Any]) -> dict[str, Any]:
        return self._request("GET", "/api/v1/slice", extra_headers={LEASE_HEADER: encode_lease_header(lease_dict)})

    def upsert_node(self, lease_dict: Mapping[str, Any], body: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", "/api/v1/nodes", body=body, extra_headers={LEASE_HEADER: encode_lease_header(lease_dict)}
        )

    def add_edge(self, lease_dict: Mapping[str, Any], body: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", "/api/v1/edges", body=body, extra_headers={LEASE_HEADER: encode_lease_header(lease_dict)}
        )

    def remove_node(self, lease_dict: Mapping[str, Any], body: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", "/api/v1/nodes/delete", body=body, extra_headers={LEASE_HEADER: encode_lease_header(lease_dict)}
        )


def split_central_slice(slice_doc: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split a central slice dict (dict or list nodes) into ``(cacheable, stream_only)`` sub-graphs."""
    cacheable: dict[str, Any] = {}
    stream_only: dict[str, Any] = {}
    raw_nodes = slice_doc.get("nodes") or {}
    reg = ClassificationPolicyRegistry()
    if isinstance(raw_nodes, Mapping):
        items = raw_nodes.items()
    elif isinstance(raw_nodes, list):
        items = [(str(n["id"]), n) for n in raw_nodes if isinstance(n, dict) and n.get("id")]
    else:
        items = []
    for node_id, attrs in items:
        if not isinstance(attrs, Mapping):
            continue
        entry = dict(attrs)
        storage = str(entry.get("storage") or "").strip()
        if not storage:
            label = reg.resolve_label(entry.get("security_label") or entry.get("classification"))
            storage = "stream_only" if reg.storage_mode_for(label) == "remote_only_enclave" else "cacheable"
            entry["storage"] = storage
        (cacheable if storage == "cacheable" else stream_only)[str(node_id)] = entry
    cache_edges, stream_edges = [], []
    for edge in slice_doc.get("edges") or []:
        both_cached = edge.get("source") in cacheable and edge.get("target") in cacheable
        (cache_edges if both_cached else stream_edges).append(edge)
    return {"nodes": cacheable, "edges": cache_edges}, {"nodes": stream_only, "edges": stream_edges}


def purge_aead_local_cache(cache_dir: Path) -> list[str]:
    removed: list[str] = []
    for name in (CACHE_ENVELOPE_FILE, CACHE_MANIFEST_FILE):
        target = Path(cache_dir) / name
        if target.is_file():
            target.unlink()
            removed.append(name)
    return removed


def sync_aead_local_cache(
    client: CentralSyncClient,
    cache_dir: Path,
    cache_key: bytes,
    machine_id: str,
    agent_id: str = "omnibus-client",
) -> dict[str, Any]:
    """Pull caller's filtered slice, AEAD-seal rank < stream_only_min_rank to disk, purge on 401/403."""
    cdir = Path(cache_dir)
    try:
        lease = client.request_lease(machine_id=machine_id, agent_id=agent_id)
        slice_doc = client.fetch_slice(lease)
    except CentralSyncError as exc:
        if exc.status in (401, 403):
            purge_aead_local_cache(cdir)
        raise
    if slice_doc.get("schema_version") not in {SLICE_SCHEMA_VERSION, "2.0.0"}:
        raise CentralSyncError(f"unexpected slice schema '{slice_doc.get('schema_version')}'")

    cacheable, stream_only = split_central_slice(slice_doc)
    clearance = _label_from_dict(slice_doc.get("clearance"))
    payload = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "server": client.base_url,
        "generated_at": slice_doc.get("generated_at"),
        "clearance": clearance.to_dict(),
        "nodes": cacheable["nodes"],
        "edges": cacheable["edges"],
    }
    envelope = seal_envelope_with_dek(
        object_id="central-slice",
        plaintext=json.dumps(payload, sort_keys=True).encode("utf-8"),
        label=clearance,
        master_key=cache_key,
    )
    adapter = get_platform_adapter()
    cdir.mkdir(parents=True, exist_ok=True)
    adapter.chmod_if_supported(cdir, 0o700)
    env_path = cdir / CACHE_ENVELOPE_FILE
    write_json_atomic(env_path, envelope)
    adapter.chmod_if_supported(env_path, 0o600)

    manifest = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "server": client.base_url,
        "subject": slice_doc.get("subject"),
        "machine_id": machine_id,
        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lease_exp_epoch": slice_doc.get("lease_exp_epoch"),
        "clearance": clearance.to_dict(),
        "cached_node_count": len(cacheable["nodes"]),
        "cached_edge_count": len(cacheable["edges"]),
        "stream_only_node_count": len(stream_only["nodes"]),
        "envelope_scheme": envelope.get("scheme"),
    }
    man_path = cdir / CACHE_MANIFEST_FILE
    write_json_atomic(man_path, manifest)
    adapter.chmod_if_supported(man_path, 0o600)
    return {"manifest": manifest, "stream_only": stream_only}


def load_aead_local_cache(cache_dir: Path, cache_key: bytes) -> dict[str, Any]:
    path = Path(cache_dir) / CACHE_ENVELOPE_FILE
    if not path.is_file():
        return {"schema_version": CACHE_SCHEMA_VERSION, "nodes": {}, "edges": []}
    envelope = read_json_safe(path, None)
    if not isinstance(envelope, dict):
        return {"schema_version": CACHE_SCHEMA_VERSION, "nodes": {}, "edges": []}
    buf = open_envelope_with_dek(envelope, cache_key, expected_object_id="central-slice")
    try:
        return json.loads(bytes(buf).decode("utf-8"))
    finally:
        zeroize_bytearray(buf)


def search_central_graph(graph: Mapping[str, Any], query: str, limit: int = 20) -> list[dict[str, Any]]:
    tokens = [t for t in str(query or "").lower().split() if t]
    hits: list[tuple[int, str, dict[str, Any]]] = []
    for node_id, attrs in (graph.get("nodes") or {}).items():
        if not isinstance(attrs, dict):
            continue
        haystack = " ".join([node_id, str(attrs.get("label") or ""), str(attrs.get("summary") or "")]).lower()
        score = sum(haystack.count(t) for t in tokens)
        if score:
            hits.append((score, node_id, attrs))
    hits.sort(key=lambda item: (-item[0], item[1]))
    return [
        {
            "id": nid,
            "label": attrs.get("label"),
            "summary": attrs.get("summary"),
            "classification": attrs.get("classification"),
            "storage": attrs.get("storage"),
        }
        for _, nid, attrs in hits[:limit]
    ]


def split_slice_by_storage(
    slice_payload: dict[str, Any],
    *,
    registry: ClassificationPolicyRegistry | None = None,
) -> dict[str, list[dict[str, Any]]]:
    reg = registry or ClassificationPolicyRegistry()
    buckets: dict[str, list[dict[str, Any]]] = {"plain": [], "aead_envelope": [], "remote_only_enclave": []}
    for node in slice_payload.get("nodes", []):
        label = reg.resolve_label(node.get("security_label") or node.get("classification"))
        buckets.setdefault(reg.storage_mode_for(label), []).append(node)
    return buckets


def sync_local_cache(cache_path: Path, slice_payload: dict[str, Any]) -> dict[str, Any]:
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
    src = os.environ if env is None else env
    url = str(src.get("OMNIBUS_CENTRAL_URL") or "").strip().rstrip("/")
    if url.lower() == "local":
        url = ""
    token = str(src.get("OMNIBUS_CENTRAL_TOKEN") or src.get("OMNIBUS_OIDC_TOKEN") or "").strip()
    return {"enabled": bool(url), "central_url": url, "has_token": bool(token)}


def is_central_mode(env: Mapping[str, str] | None = None) -> bool:
    return bool(central_mode_settings(env)["enabled"])


def filter_local_tier_paths(tier_paths: dict[str, Path], *, env: Mapping[str, str] | None = None) -> dict[str, Path]:
    if not is_central_mode(env):
        return dict(tier_paths)
    return {k: v for k, v in tier_paths.items() if k == "personal"}


class CentralOmnibusClient:
    """SSRF-guarded HTTP client talking to Omnibus v2 FastAPI endpoints."""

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
        raw_body = json.dumps(body, sort_keys=True).encode("utf-8") if body is not None else None
        if raw_body is not None:
            headers["Content-Type"] = "application/json"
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


@dataclass(frozen=True)
class CentralPolicy:
    """Governance policy for store-backed Omnibus API sync endpoints."""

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
        cfg: dict[str, Any] = {
            "schema_version": "2.0.0",
            "org_name": self.policy.org_name,
            "backend": self._store.backend_name,
            "default_lease_ttl_seconds": self.policy.default_lease_ttl_seconds,
            "allowed_tiers": list(self.policy.allowed_tiers),
            "require_mr_for_shared_tiers": self.policy.require_mr_for_shared_tiers,
        }
        issuer = str(os.environ.get("OMNIBUS_OIDC_ISSUER") or "").strip()
        if issuer:
            from omnibus_engine.api.auth import resolve_configured_auth_modes

            audience = str(os.environ.get("OMNIBUS_OIDC_AUDIENCE") or "").strip()
            client_id = str(os.environ.get("OMNIBUS_OIDC_CLIENT_ID") or audience).strip()
            cfg["issuer"] = issuer
            cfg["client_id"] = client_id
            cfg["audience"] = audience
            cfg["scope"] = str(os.environ.get("OMNIBUS_OIDC_SCOPE") or "openid profile offline_access groups").strip()
            cfg["auth_modes"] = resolve_configured_auth_modes()
        return cfg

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
            e for e in all_edges if str(e.get("source")) in visible_ids and str(e.get("target")) in visible_ids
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
