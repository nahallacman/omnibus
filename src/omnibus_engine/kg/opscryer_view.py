# SPDX-License-Identifier: Apache-2.0
"""OpsCryer spatial graph catalog builder and MLS clearance view filter."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

from omnibus_engine import get_runtime_version
from omnibus_engine.kg.graph import SPATIAL_SCHEMA_VERSION, compute_graph_revision, to_spatial_graph_contract
from omnibus_engine.platform.keystore import omnibus_home
from omnibus_engine.security.mls_lattice import (
    ClassificationPolicyRegistry,
    SecurityLabel,
    apply_visibility_filter,
)
from omnibus_engine.store.factory import read_json_safe

DEFAULT_OPSCRYER_URL = "http://127.0.0.1:8088"
VALID_OPSCRYER_VIEWS: frozenset[str] = frozenset({"local_links", "world_map_2d", "world_map_3d", "layer_boxes"})


def _validate_http_base_url(raw: str) -> str:
    raw_str = str(raw or "")
    # Reject control bytes BEFORE strip(), plus empty strings, non-HTTP(S) schemes, missing host, or userinfo.
    if not raw_str.strip() or any(ch in raw_str for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid OpsCryer URL '{raw}'. Expected http:// or https:// URL.")
    cleaned = raw_str.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not (parsed.hostname or "").strip()
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(f"Invalid OpsCryer URL '{raw}'. Expected http:// or https:// URL.")
    return cleaned


def resolve_opscryer_base_url(
    explicit_url: str | None = None,
    *,
    home: Path | None = None,
) -> str:
    """Resolve the active OpsCryer cockpit base URL from explicit arg, env, config.json, or local default."""
    if explicit_url and str(explicit_url).strip():
        return _validate_http_base_url(explicit_url)
    env_url = os.environ.get("OMNIBUS_OPSCRYER_URL", "").strip()
    if env_url:
        return _validate_http_base_url(env_url)
    cfg_path = (Path(home) if home is not None else omnibus_home()) / "config.json"
    cfg = read_json_safe(cfg_path, {})
    if isinstance(cfg, dict) and str(cfg.get("opscryer_url") or "").strip():
        return _validate_http_base_url(str(cfg["opscryer_url"]))
    return DEFAULT_OPSCRYER_URL


def build_opscryer_deep_link(
    node_id: str = "",
    *,
    base_url: str | None = None,
    view: str = "local_links",
    depth: int = 2,
    relation: str = "",
    path_to: str = "",
    query: str = "",
    home: Path | None = None,
) -> str:
    """Build a shareable OpsCryer deep link focused on a Knowledge Graph node and its N-hop relations."""
    base = resolve_opscryer_base_url(base_url, home=home)
    norm_view = str(view or "local_links").strip().lower()
    if norm_view not in VALID_OPSCRYER_VIEWS:
        norm_view = "local_links"
    clamped_depth = max(1, min(4, int(depth or 2)))

    params: list[tuple[str, str]] = []
    if str(node_id or "").strip():
        params.append(("node", str(node_id).strip()))
    params.append(("view", norm_view))
    params.append(("depth", str(clamped_depth)))
    if str(relation or "").strip():
        params.append(("relation", str(relation).strip()))
    if str(path_to or "").strip():
        params.append(("path_to", str(path_to).strip()))
    if str(query or "").strip():
        params.append(("q", str(query).strip()))
    return f"{base}/explore?{urlencode(params)}"


def export_spatial_graph(
    graph_payload: dict[str, Any],
    *,
    source_id: str = "omnibus-kg",
    title: str = "Omnibus Knowledge Graph",
) -> dict[str, Any]:
    """Export a single KG into the OpsCryer spatial graph contract."""
    return to_spatial_graph_contract(graph_payload, source_id=source_id, title=title)


def filter_spatial_catalog_by_clearance(
    spatial_graph: dict[str, Any],
    clearance: SecurityLabel,
    *,
    registry: ClassificationPolicyRegistry | None = None,
) -> dict[str, Any]:
    """Filter nodes and dangling edges in a spatial graph by MLS clearance."""
    visible_nodes = apply_visibility_filter(spatial_graph.get("nodes", []), clearance, registry=registry)
    visible_ids = {str(n["id"]) for n in visible_nodes}
    sanitized_nodes: list[dict[str, Any]] = []
    for node in visible_nodes:
        copy_node = dict(node)
        if isinstance(copy_node.get("drilldown_children"), list):
            copy_node["drilldown_children"] = [
                cid for cid in copy_node["drilldown_children"]
                if isinstance(cid, str) and cid in visible_ids and cid != copy_node["id"]
            ]
        sanitized_nodes.append(copy_node)
    visible_edges = [
        edge for edge in spatial_graph.get("edges", [])
        if str(edge.get("source")) in visible_ids and str(edge.get("target")) in visible_ids
    ]
    filtered = dict(spatial_graph)
    filtered["nodes"] = sanitized_nodes
    filtered["edges"] = visible_edges
    filtered["node_count"] = len(sanitized_nodes)
    filtered["edge_count"] = len(visible_edges)
    filtered["applied_clearance"] = clearance.to_dict()
    return filtered


def _safe_label_from_node(node: dict[str, Any]) -> SecurityLabel:
    try:
        return SecurityLabel.from_dict(node.get("security_label"))
    except (ValueError, TypeError):
        return SecurityLabel(100)


def build_spatial_graph_catalog(
    sources: dict[str, dict[str, Any]],
    *,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """Assemble a multi-source OpsCryer SpatialGraphContract v1 catalog with MLS filtering."""
    raw_spatials: list[dict[str, Any]] = []
    high_water_by_id: dict[str, SecurityLabel] = {}
    for source_id in sorted(sources.keys()):
        raw = sources[source_id]
        spatial = export_spatial_graph(
            raw,
            source_id=source_id,
            title=str(raw.get("title") or source_id),
        )
        raw_spatials.append(spatial)
        # Compute monotonic high-water MLS labels across all sources before applying clearance filtering.
        for node in spatial["nodes"]:
            nid = str(node["id"])
            lbl = _safe_label_from_node(node)
            prev_hw = high_water_by_id.get(nid)
            high_water_by_id[nid] = lbl if prev_hw is None else prev_hw.join(lbl)

    catalog_entries: list[dict[str, Any]] = []
    merged_nodes_by_id: dict[str, dict[str, Any]] = {}
    merged_edges: list[dict[str, Any]] = []
    seen_edge_keys: set[tuple[str, str, str]] = set()
    total_nodes = 0
    total_edges = 0
    for spatial in raw_spatials:
        for node in spatial["nodes"]:
            hw = high_water_by_id[str(node["id"])]
            node["security_label"] = hw.to_dict()
            if hw.rank > 0 or hw.compartments:
                node["mls"] = {
                    "classification_rank": hw.rank,
                    "compartments": sorted(hw.compartments),
                    "visibility": "OPAQUE" if hw.rank >= 30 else "STUB",
                }
        if clearance is not None:
            spatial = filter_spatial_catalog_by_clearance(spatial, clearance)
        total_nodes += spatial["node_count"]
        total_edges += spatial["edge_count"]
        catalog_entries.append(spatial)
        for node in spatial["nodes"]:
            nid = str(node["id"])
            if nid not in merged_nodes_by_id:
                merged_nodes_by_id[nid] = dict(node)
            else:
                # Fail closed on cross-source ID collision by taking the monotonic MLS join.
                prev = merged_nodes_by_id[nid]
                joined = _safe_label_from_node(prev).join(_safe_label_from_node(node))
                prev["security_label"] = joined.to_dict()
                if joined.rank > 0 or joined.compartments:
                    prev["mls"] = {
                        "classification_rank": joined.rank,
                        "compartments": sorted(joined.compartments),
                        "visibility": "OPAQUE" if joined.rank >= 30 else "STUB",
                    }
                if isinstance(node.get("control_plane_urls"), list) and not prev.get("control_plane_urls"):
                    prev["control_plane_urls"] = list(node["control_plane_urls"])
                if isinstance(node.get("drilldown_children"), list):
                    prev["drilldown_children"] = list(
                        dict.fromkeys(list(prev.get("drilldown_children") or []) + list(node["drilldown_children"]))
                    )
        for edge in spatial["edges"]:
            ekey = (str(edge["source"]), str(edge["target"]), str(edge["relation"]))
            if ekey not in seen_edge_keys:
                seen_edge_keys.add(ekey)
                merged_edges.append(dict(edge))

    merged_nodes = [merged_nodes_by_id[nid] for nid in sorted(merged_nodes_by_id.keys())]
    valid_ids = set(merged_nodes_by_id.keys())
    valid_edges = [e for e in merged_edges if str(e["source"]) in valid_ids and str(e["target"]) in valid_ids]

    return {
        "schema_version": SPATIAL_SCHEMA_VERSION,
        "title": "Omnibus Unified Spatial Catalog",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(merged_nodes, valid_edges),
        "source_count": len(catalog_entries),
        "total_nodes": total_nodes,
        "total_edges": total_edges,
        "node_count": len(merged_nodes),
        "edge_count": len(valid_edges),
        "nodes": merged_nodes,
        "edges": valid_edges,
        "sources": catalog_entries,
    }


def get_opscryer_integration_manifest(api_base_url: str = "") -> dict[str, Any]:
    """Describe Omnibus v2 endpoints consumed by OpsCryer visual cockpits."""
    base = _validate_http_base_url(api_base_url) if str(api_base_url or "").strip() else ""
    return {
        "schema_version": SPATIAL_SCHEMA_VERSION,
        "provider": "omnibus-engine",
        "version": get_runtime_version(),
        "endpoints": {
            "healthz": f"{base}/healthz",
            "readyz": f"{base}/readyz",
            "graph": f"{base}/api/v1/opscryer/graph",
            "catalog": f"{base}/api/v1/graph/catalog",
            "sources": f"{base}/api/v1/graph/sources",
            "ask": f"{base}/api/v1/ask",
            "backstage_entities": f"{base}/api/v1/backstage/entities",
            "dynamic_event": f"{base}/api/v1/graph/dynamic-event",
            "telemetry_refresh": f"{base}/api/v1/telemetry/refresh",
        },
    }
