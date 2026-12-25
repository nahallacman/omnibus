# SPDX-License-Identifier: Apache-2.0
"""Framework-agnostic, multi-replica Omnibus API service backed by OmnibusStateStore.

Eliminates pod-local RAM state: dynamic events, KG mutations, cached telemetry
snapshots, single-flight refresh locks, workspace scopes, and sliding-window
rate limits all live inside ``OmnibusStateStore`` so Kubernetes deployments scale
cleanly across ``replicas >= 2``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
import secrets
import threading
from typing import Any, Mapping

from omnibus_engine import get_runtime_version
from omnibus_engine.api.auth import is_truthy_env
from omnibus_engine.api.central_sync import CentralOmnibusService, CentralPolicy
from omnibus_engine.api.prometheus_metrics import render_prometheus_metrics
from omnibus_engine.harvesters.ask_engine import answer_graph_question
from omnibus_engine.harvesters.live_loader import collect_live_cluster_graph, has_live_harvester_config
from omnibus_engine.harvesters.registry import HarvestContext, HarvesterRegistry, load_harvester_pipeline
from omnibus_engine.integrations.scope_manager import ScopeManager
from omnibus_engine.integrations.telemetry import MetricPluginRegistry
from omnibus_engine.kg.backstage_export import dump_backstage_yaml, export_backstage_entities
from omnibus_engine.kg.curator import VALID_TIERS, load_tier_graph
from omnibus_engine.kg.external_graphs import ExternalGraphRegistry
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.kg.opscryer_view import (
    build_spatial_graph_catalog,
    export_spatial_graph,
    filter_spatial_catalog_by_clearance,
)
from omnibus_engine.mcp.metrics import summarize_metrics
from omnibus_engine.security.mls_lattice import HostRating, SecurityLabel, apply_visibility_filter
from omnibus_engine.store.protocol import OmnibusStateStore


class OmnibusAPIService:
    """Hexagonal application service serving all Brain Live API & Central Sync routes."""

    def __init__(
        self,
        store: OmnibusStateStore,
        *,
        replica_id: str | None = None,
        signing_key: bytes | None = None,
        harvesters: HarvesterRegistry | None = None,
        external_graphs: ExternalGraphRegistry | None = None,
        metric_registry: MetricPluginRegistry | None = None,
        central_policy: CentralPolicy | None = None,
        include_local_tiers: bool | None = None,
    ) -> None:
        self.store = store
        self.replica_id = replica_id or f"replica-{secrets.token_hex(4)}"
        self._signing_key = signing_key or secrets.token_bytes(32)
        self.harvesters = harvesters or load_harvester_pipeline()
        self.external_graphs = external_graphs or ExternalGraphRegistry()
        self.metrics = metric_registry or MetricPluginRegistry()
        self.include_local_tiers = (
            bool(include_local_tiers)
            if include_local_tiers is not None
            else is_truthy_env(os.environ.get("OMNIBUS_INCLUDE_LOCAL_TIERS"))
        )
        self._poller_stop = threading.Event()
        self._poller_thread: threading.Thread | None = None
        self.scopes = ScopeManager(store)
        self.central = CentralOmnibusService(
            store,
            signing_key=self._signing_key,
            policy=central_policy,
        )

    def start_live_poller(self, interval_seconds: float | None = None) -> bool:
        """Start an optional daemon thread periodically refreshing live cluster snapshots."""
        raw_interval = (
            float(interval_seconds)
            if interval_seconds is not None
            else float(os.environ.get("OMNIBUS_LIVE_POLL_SECONDS") or 0)
        )
        if raw_interval <= 0 or (self._poller_thread is not None and self._poller_thread.is_alive()):
            return False
        self._poller_stop.clear()

        def _loop() -> None:
            while not self._poller_stop.wait(max(5.0, raw_interval)):
                try:
                    self._load_live_cluster_graph(force_refresh=True)
                except Exception:
                    continue

        self._poller_thread = threading.Thread(target=_loop, name="omnibus-live-poller", daemon=True)
        self._poller_thread.start()
        return True

    def stop_live_poller(self) -> None:
        self._poller_stop.set()
        if self._poller_thread is not None and self._poller_thread.is_alive():
            self._poller_thread.join(timeout=2.0)

    # -- Health & Status ---------------------------------------------------
    def healthz(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": "ok",
            "service": "omnibus-engine",
            "version": get_runtime_version(),
            "replica_id": self.replica_id,
            "backend": self.store.backend_name,
        }
        git_sha = str(os.environ.get("OMNIBUS_GIT_SHA") or os.environ.get("GIT_SHA") or "").strip()
        if git_sha:
            payload["git_sha"] = git_sha
        return payload

    def readyz(self) -> dict[str, Any]:
        seq = self.store.current_sequence()
        return {
            "status": "ready",
            "replica_id": self.replica_id,
            "backend": self.store.backend_name,
            "sequence": seq,
        }

    def status(self) -> dict[str, Any]:
        nodes = self.store.get_kg_nodes()
        edges = self.store.list_kg_edges()
        return {
            "status": "ok",
            "version": get_runtime_version(),
            "replica_id": self.replica_id,
            "backend": self.store.backend_name,
            "counts": {
                "tasks": len(self.store.list_tasks()),
                "mrs": len(self.store.list_mrs()),
                "projects": len(self.store.list_projects()),
                "kg_nodes": len(nodes),
                "kg_edges": len(edges),
                "scopes": len(self.scopes.list_scopes()),
            },
            "graph_revision": compute_graph_revision(nodes, edges),
            "sequence": self.store.current_sequence(),
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def prometheus_metrics_text(self) -> str:
        """Render Prometheus text exposition metrics without blocking network calls."""
        status_payload = self.status()
        tier_counts: dict[str, int] = {tier: 0 for tier in VALID_TIERS}
        for node in self.store.get_kg_nodes():
            if isinstance(node, Mapping):
                tier = str(node.get("tier") or "personal").strip().lower() or "personal"
                tier_counts[tier] = tier_counts.get(tier, 0) + 1
        cached_live = self.store.get_cached_snapshot("live_cluster:graph")
        live_summary = (
            cached_live.get("telemetry_summary")
            if isinstance(cached_live, Mapping) and isinstance(cached_live.get("telemetry_summary"), Mapping)
            else {}
        )
        metrics_summary: dict[str, Any] = {}
        try:
            metrics_summary = summarize_metrics()
        except Exception:
            metrics_summary = {}
        return render_prometheus_metrics(
            status_payload,
            tier_counts,
            live_summary=live_summary,
            metrics_summary=metrics_summary,
        )

    # -- Store-Backed Sliding-Window Rate Limiting -------------------------
    def check_delegated_rate_limit(
        self,
        bucket_key: str,
        *,
        limit: int = 60,
        window_sec: float = 60.0,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        allowed, remaining, retry_after = self.store.check_rate_limit(
            bucket_key,
            limit,
            window_sec,
            now_epoch=now_epoch,
        )
        return {
            "allowed": allowed,
            "remaining": remaining,
            "retry_after_seconds": round(retry_after, 3),
            "bucket_key": bucket_key,
        }

    # -- Scopes, Graph Sources & Harvesters --------------------------------
    def list_scopes(self) -> dict[str, Any]:
        scopes = self.scopes.list_scopes()
        return {"count": len(scopes), "scopes": scopes}

    def upsert_scope(self, scope: dict[str, Any]) -> dict[str, Any]:
        saved = self.scopes.upsert_scope(scope)
        self.store.append_dynamic_event({"event_type": "scope_upserted", "scope_id": saved["id"]})
        return saved

    def _load_live_cluster_graph(
        self,
        *,
        force_refresh: bool = False,
        delegated_tokens: Mapping[str, str] | None = None,
    ) -> dict[str, Any] | None:
        if not has_live_harvester_config():
            return None
        cache_key = "live_cluster:graph"
        # Bypass shared cache when caller passes per-user delegated tokens or requests live=1.
        if not force_refresh and not delegated_tokens:
            cached = self.store.get_cached_snapshot(cache_key)
            if isinstance(cached, dict) and isinstance(cached.get("nodes"), list):
                return cached
        harvested = collect_live_cluster_graph(delegated_tokens=delegated_tokens)
        if isinstance(harvested, dict) and harvested.get("nodes"):
            if not delegated_tokens:
                self.store.set_cached_snapshot(cache_key, harvested, ttl_seconds=60.0)
            return harvested
        return None

    def list_graph_sources(self) -> dict[str, Any]:
        sources = [
            {
                "source_id": "omnibus-kg",
                "title": "Omnibus Knowledge Graph",
                "kind": "store",
                "backend": self.store.backend_name,
            },
        ]
        if has_live_harvester_config():
            sources.append(
                {
                    "source_id": "live-cluster",
                    "title": "Live Cluster & Curated Knowledge Graph",
                    "kind": "harvester",
                    "backend": "live_loader",
                }
            )
        sources.extend(self.external_graphs.list_sources())
        return {"count": len(sources), "sources": sources}

    def refresh_graph_sources(self, *, force: bool = False) -> dict[str, Any]:
        refreshed: list[dict[str, Any]] = []
        live_doc = self._load_live_cluster_graph(force_refresh=True)
        if isinstance(live_doc, dict):
            refreshed.append({"source_id": "live-cluster", "nodes": len(live_doc.get("nodes", []))})
        for src in self.external_graphs.list_sources():
            sid = src["source_id"]
            doc = self.external_graphs.load_source(sid, force_refresh=force)
            self.store.set_cached_snapshot(f"external_graph:{sid}", doc, ttl_seconds=600.0)
            refreshed.append({"source_id": sid, "nodes": len(doc.get("nodes", []))})
        event = self.store.append_dynamic_event({
            "event_type": "graph_sources_refreshed",
            "replica_id": self.replica_id,
            "refreshed": refreshed,
        })
        return {"status": "refreshed", "refreshed": refreshed, "sequence": event["sequence"]}

    def list_harvesters(self) -> dict[str, Any]:
        plugins = self.harvesters.list_plugins()
        return {"count": len(plugins), "harvesters": plugins}

    def run_harvesters(self, ctx: HarvestContext | None = None) -> dict[str, Any]:
        return self.harvesters.run_all(ctx or HarvestContext())

    # -- Graph Views, Zero-AI Ask & Backstage Export -----------------------
    def _store_graph_payload(self, *, clearance: SecurityLabel | None = None) -> dict[str, Any]:
        nodes = self.store.get_kg_nodes()
        edges = self.store.list_kg_edges()
        if clearance is not None:
            nodes = apply_visibility_filter(nodes, clearance)
            visible_ids = {str(n["id"]) for n in nodes if isinstance(n, dict) and n.get("id")}
            # Retain only store edges whose endpoints are both visible to the caller's clearance.
            edges = [
                e for e in edges
                if str(e.get("source") or e.get("from") or "") in visible_ids
                and str(e.get("target") or e.get("to") or "") in visible_ids
            ]
        return {
            "schema_version": "2.0.0",
            "title": "Omnibus Knowledge Graph",
            "nodes": nodes,
            "edges": edges,
        }

    def _compute_rts_currencies(
        self,
        nodes: list[dict[str, Any]],
        live_doc: dict[str, Any] | None,
    ) -> dict[str, Any]:
        healthy = sum(1 for n in nodes if str(n.get("status") or "").lower() in {"healthy", "nominal"})
        degraded = sum(1 for n in nodes if str(n.get("status") or "").lower() in {"degraded", "failed"})
        offline = sum(1 for n in nodes if str(n.get("status") or "").lower() in {"offline", "unreachable"})
        t_sum = (live_doc.get("telemetry_summary") or {}) if isinstance(live_doc, dict) else {}
        return {
            "total_nodes": len(nodes),
            "healthy_nodes": healthy,
            "degraded_or_failed_nodes": degraded,
            "offline_nodes": offline,
            "gpu_hosts_measured": int(t_sum.get("gpu_hosts_measured", 0)),
            "firing_alerts": int(t_sum.get("firing_alerts_count", 0)),
            "open_mrs": int(t_sum.get("open_mrs_count", 0)) or len(self.store.list_mrs(state="open")),
            "open_tasks": len(self.store.list_tasks(status="open")),
        }

    def opscryer_graph(
        self,
        *,
        clearance: SecurityLabel | None = None,
        scope_id: str | None = None,
        live: bool = False,
        delegated_tokens: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        live_doc = self._load_live_cluster_graph(force_refresh=live, delegated_tokens=delegated_tokens)
        if live_doc is not None or scope_id:
            spatial = self.graph_catalog(
                clearance=clearance,
                scope_id=scope_id,
                live=live,
                delegated_tokens=delegated_tokens,
            )
        else:
            spatial = export_spatial_graph(
                self._store_graph_payload(clearance=clearance),
                source_id="omnibus-kg",
            )
            if clearance is not None:
                spatial = filter_spatial_catalog_by_clearance(spatial, clearance)
        snapshot = self.store.get_cached_snapshot("telemetry:latest")
        if snapshot is not None:
            if clearance is not None:
                visible_ids = {
                    str(n["id"])
                    for n in spatial.get("nodes", [])
                    if isinstance(n, dict) and n.get("id")
                }
                snapshot_copy = dict(snapshot)
                # Strip per-node telemetry maps down to visible node IDs to prevent classified node leakage.
                for map_key in ("node_metrics", "nodes", "metrics_by_node"):
                    raw_map = snapshot_copy.get(map_key)
                    if isinstance(raw_map, dict):
                        snapshot_copy[map_key] = {
                            k: v for k, v in raw_map.items() if str(k) in visible_ids
                        }
                spatial["telemetry"] = snapshot_copy
            else:
                spatial["telemetry"] = snapshot
        spatial["rts_currencies"] = self._compute_rts_currencies(
            list(spatial.get("nodes") or []),
            live_doc,
        )
        if scope_id:
            spatial["active_scope"] = scope_id
        spatial["sequence"] = self.store.current_sequence()
        return spatial

    def export_opscryer_graph(self, *, clearance: SecurityLabel | None = None) -> dict[str, Any]:
        """Export the store KG as a validated OpsCryer SpatialGraphContract v1 payload."""
        return self.opscryer_graph(clearance=clearance)

    def graph_catalog(
        self,
        *,
        clearance: SecurityLabel | None = None,
        scope_id: str | None = None,
        live: bool = False,
        delegated_tokens: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        allowed_sources: set[str] | None = None
        if scope_id:
            scope_rec = next((s for s in self.scopes.list_scopes() if str(s.get("id")) == scope_id), None)
            if isinstance(scope_rec, dict) and isinstance(scope_rec.get("sources"), list):
                allowed_sources = {str(s) for s in scope_rec["sources"] if str(s).strip()}

        # Pass unfiltered sources so build_spatial_graph_catalog computes cross-source MLS high-water labels first.
        sources: dict[str, dict[str, Any]] = {}
        if allowed_sources is None or "omnibus-kg" in allowed_sources:
            sources["omnibus-kg"] = self._store_graph_payload()
        live_doc = self._load_live_cluster_graph(force_refresh=live, delegated_tokens=delegated_tokens)
        truth_mode = is_truthy_env(os.environ.get("OMNIBUS_TRUTH_MODE"))
        if live_doc is not None and (allowed_sources is None or "live-cluster" in allowed_sources):
            sources["live-cluster"] = live_doc
        if self.include_local_tiers:
            for tier in VALID_TIERS:
                sid = f"tier-{tier}"
                if allowed_sources is not None and sid not in allowed_sources:
                    continue
                tdoc = load_tier_graph(tier)
                if tdoc.get("nodes"):
                    sources[sid] = {
                        "title": f"Omnibus {tier.title()} Tier",
                        "nodes": tdoc.get("nodes", []),
                        "edges": tdoc.get("edges", []),
                    }
        for src in self.external_graphs.list_sources():
            sid = src["source_id"]
            if allowed_sources is not None and sid not in allowed_sources:
                continue
            # Omit built-in synthetic demo concepts in truth mode once real live/curated/tier nodes are loaded.
            if truth_mode and (live_doc is not None or self.include_local_tiers) and sid == "ai-foundations":
                continue
            cached = self.store.get_cached_snapshot(f"external_graph:{sid}")
            sources[sid] = cached if cached is not None else self.external_graphs.load_source(sid)
        if not sources:
            sources["omnibus-kg"] = self._store_graph_payload()
        return build_spatial_graph_catalog(sources, clearance=clearance)

    def ask(
        self,
        question: str,
        *,
        limit: int = 8,
        clearance: SecurityLabel | None = None,
        live: bool = False,
        delegated_tokens: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        payload = self._store_graph_payload(clearance=clearance)
        live_doc = self._load_live_cluster_graph(force_refresh=live, delegated_tokens=delegated_tokens)
        if isinstance(live_doc, dict) and live_doc.get("nodes"):
            live_nodes = live_doc["nodes"]
            if clearance is not None:
                live_nodes = apply_visibility_filter(live_nodes, clearance)
            by_id = {str(n["id"]): n for n in payload["nodes"] if isinstance(n, dict) and n.get("id")}
            for ln in live_nodes:
                if isinstance(ln, dict) and ln.get("id"):
                    by_id.setdefault(str(ln["id"]), ln)
            live_edges = list(live_doc.get("edges") or [])
            if clearance is not None:
                visible_ids = set(by_id.keys())
                # Retain only live edges whose endpoints are both visible to the caller's clearance.
                live_edges = [
                    e for e in live_edges
                    if isinstance(e, dict)
                    and str(e.get("source") or e.get("from") or "") in visible_ids
                    and str(e.get("target") or e.get("to") or "") in visible_ids
                ]
            payload = {
                **payload,
                "nodes": list(by_id.values()),
                "edges": list(payload["edges"]) + live_edges,
            }
        return answer_graph_question(question, payload, limit=limit)

    def backstage_entities(
        self,
        *,
        fmt: str = "json",
        namespace: str = "default",
        clearance: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        graph = self._store_graph_payload(clearance=clearance)
        if fmt.strip().lower() == "yaml":
            yaml_text = dump_backstage_yaml(graph, namespace=namespace)
            return {"format": "yaml", "ai_invoked": False, "content": yaml_text}
        entities = export_backstage_entities(graph, namespace=namespace)
        return {"format": "json", "ai_invoked": False, "count": len(entities), "entities": entities}

    # -- Shared Dynamic Events & Single-Flight Telemetry Refresh -----------
    def record_dynamic_event(self, event: dict[str, Any]) -> dict[str, Any]:
        payload = dict(event)
        payload.setdefault("replica_id", self.replica_id)
        return self.store.append_dynamic_event(payload)

    def list_dynamic_events(self, *, since_sequence: int = 0, limit: int = 200) -> dict[str, Any]:
        events = self.store.list_dynamic_events(since_sequence=since_sequence, limit=limit)
        return {
            "replica_id": self.replica_id,
            "current_sequence": self.store.current_sequence(),
            "count": len(events),
            "events": events,
        }

    def refresh_telemetry(
        self,
        *,
        ttl_seconds: float = 300.0,
        force: bool = False,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Collect telemetry using store-backed single-flight locking across replicas."""
        cache_key = "telemetry:latest"
        if not force:
            cached = self.store.get_cached_snapshot(cache_key, now_epoch=now_epoch)
            if cached is not None:
                return {"status": "cache_hit", "replica_id": self.replica_id, "snapshot": cached}

        lock_key = "refresh:telemetry"
        acquired = self.store.try_acquire_refresh_lock(
            lock_key,
            owner_id=self.replica_id,
            ttl_seconds=30.0,
            now_epoch=now_epoch,
        )
        if not acquired:
            cached = self.store.get_cached_snapshot(cache_key, now_epoch=now_epoch)
            return {
                "status": "refresh_in_progress",
                "replica_id": self.replica_id,
                "snapshot": cached,
            }

        try:
            nodes = self.store.get_kg_nodes()
            snapshot = self.metrics.collect_snapshot(nodes)
            snapshot["collected_by_replica"] = self.replica_id
            self.store.set_cached_snapshot(cache_key, snapshot, ttl_seconds=ttl_seconds, now_epoch=now_epoch)
            self.store.append_dynamic_event({
                "event_type": "telemetry_refreshed",
                "replica_id": self.replica_id,
                "node_count": len(nodes),
            })
            return {"status": "refreshed", "replica_id": self.replica_id, "snapshot": snapshot}
        finally:
            self.store.release_refresh_lock(lock_key, owner_id=self.replica_id)

    # -- Central Sync Facade -----------------------------------------------
    def central_config(self) -> dict[str, Any]:
        return self.central.get_config()

    def central_issue_lease(
        self,
        *,
        subject: str,
        user_rank: int = 0,
        user_compartments: list[str] | None = None,
        host_id: str = "workstation",
        host_max_rank: int = 100,
    ) -> dict[str, Any]:
        lease = self.central.issue_lease(
            subject=subject,
            user_clearance=SecurityLabel(user_rank, frozenset(user_compartments or ())),
            host_rating=HostRating(host_id=host_id, max_label=SecurityLabel(host_max_rank, frozenset(user_compartments or ()))),
        )
        return lease.to_dict()

    def central_get_slice(
        self,
        *,
        rank: int = 0,
        compartments: list[str] | None = None,
        tier: str | None = None,
    ) -> dict[str, Any]:
        clearance = SecurityLabel(rank, frozenset(compartments or ()))
        base = self.central.get_slice(clearance, tier=tier)
        norm_tier = str(tier).strip().lower() if tier is not None else ""
        # Merge live harvested + curated company nodes into central slices when no non-company tier is requested.
        if norm_tier in {"", "company"} and has_live_harvester_config():
            live_doc = self._load_live_cluster_graph(force_refresh=False)
            raw_live_nodes = live_doc.get("nodes") if isinstance(live_doc, dict) else None
            if raw_live_nodes:
                if isinstance(raw_live_nodes, Mapping):
                    live_list = [
                        {**dict(v), "id": str(k)}
                        for k, v in raw_live_nodes.items()
                        if isinstance(v, Mapping)
                    ]
                else:
                    live_list = [dict(n) for n in raw_live_nodes if isinstance(n, Mapping) and n.get("id")]
                visible_live = apply_visibility_filter(live_list, clearance)
                merged_by_id: dict[str, dict[str, Any]] = {}
                for node in base.get("nodes") or []:
                    if isinstance(node, dict) and node.get("id"):
                        merged_by_id[str(node["id"])] = dict(node)
                for node in visible_live:
                    nid = str(node["id"])
                    if nid not in merged_by_id:
                        entry = dict(node)
                        entry.setdefault("tier", "company")
                        merged_by_id[nid] = entry
                merged_nodes = list(merged_by_id.values())
                visible_ids = set(merged_by_id.keys())
                merged_edges: list[dict[str, Any]] = []
                seen_edges: set[tuple[str, str, str]] = set()
                for edge in list(base.get("edges") or []) + list((live_doc or {}).get("edges") or []):
                    if not isinstance(edge, Mapping):
                        continue
                    src = str(edge.get("source") or edge.get("from") or "")
                    tgt = str(edge.get("target") or edge.get("to") or "")
                    rel = str(edge.get("relation") or edge.get("type") or "")
                    if not src or not tgt or src not in visible_ids or tgt not in visible_ids:
                        continue
                    key = (src, tgt, rel)
                    if key in seen_edges:
                        continue
                    seen_edges.add(key)
                    e_out = dict(edge)
                    e_out.setdefault("source", src)
                    e_out.setdefault("target", tgt)
                    merged_edges.append(e_out)
                return {
                    **base,
                    "graph_revision": compute_graph_revision(merged_nodes, merged_edges),
                    "nodes": merged_nodes,
                    "edges": merged_edges,
                }
        return base

    def central_upsert_node(
        self,
        node: dict[str, Any],
        *,
        tier: str = "personal",
        clearance: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        return self.central.upsert_node(node, tier=tier, clearance=clearance)

    def central_add_edge(
        self,
        edge: dict[str, Any],
        *,
        tier: str = "personal",
        clearance: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        return self.central.add_edge(edge, tier=tier, clearance=clearance)

    def central_delete_node(
        self,
        node_id: str,
        *,
        clearance: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        return {"deleted": self.central.delete_node(node_id, clearance=clearance), "node_id": node_id}
