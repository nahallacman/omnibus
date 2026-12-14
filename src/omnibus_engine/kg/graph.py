# SPDX-License-Identifier: Apache-2.0
"""Brain Knowledge Graph facade backed by ``meshworks.graph`` and spatial contracts."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable

from omnibus_engine.store.factory import write_json_atomic

try:
    from meshworks.graph import KnowledgeGraph, build_ecosystem_knowledge_graph
except ImportError:  # pragma: no cover - exercised in standalone no-meshworks tests

    class KnowledgeGraph:  # type: ignore[no-redef]
        """Lightweight standalone KnowledgeGraph fallback when optional ``meshworks`` is not installed."""

        def __init__(
            self,
            nodes: Iterable[dict[str, Any]] | None = None,
            edges: Iterable[dict[str, Any]] | None = None,
        ) -> None:
            self.nodes: dict[str, dict[str, Any]] = {}
            self.edges: list[dict[str, Any]] = []
            for node in nodes or ():
                if isinstance(node, dict) and node.get("id"):
                    self.nodes[str(node["id"])] = dict(node)
            for edge in edges or ():
                if isinstance(edge, dict):
                    self.edges.append(dict(edge))

        def add_node(self, node_id: str, **attrs: Any) -> dict[str, Any]:
            entry = {"id": str(node_id), **attrs}
            self.nodes[str(node_id)] = entry
            return entry

        def add_edge(self, source: str, target: str, relation: str = "depends_on", **metadata: Any) -> dict[str, Any]:
            edge = {"source": str(source), "target": str(target), "relation": str(relation), "metadata": metadata}
            self.edges.append(edge)
            return edge

        def to_dict(self) -> dict[str, Any]:
            node_list = [self.nodes[k] for k in sorted(self.nodes)]
            return {"nodes": node_list, "edges": list(self.edges)}

    def build_ecosystem_knowledge_graph(  # type: ignore[misc]
        *,
        manifest_path: Path | None = None,
        watch_state_path: Path | None = None,
        alerts_path: Path | None = None,
    ) -> dict[str, Any]:
        """Minimal standalone ecosystem KG builder when optional ``meshworks`` is absent."""
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        if manifest_path is not None and Path(manifest_path).is_file():
            raw = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for skill in raw.get("skills") or []:
                    if isinstance(skill, dict) and skill.get("id"):
                        nodes.append({
                            "id": f"skill:{skill['id']}",
                            "label": str(skill.get("name") or skill["id"]),
                            "kind": "skill",
                            "tier": str(skill.get("tier") or "company"),
                            "summary": str(skill.get("description") or ""),
                        })
        return {
            "schema_version": "2.0.0",
            "standalone_fallback": True,
            "sources": {
                "manifest_path": str(manifest_path) if manifest_path else "",
                "watch_state_path": str(watch_state_path) if watch_state_path else "",
                "alerts_path": str(alerts_path) if alerts_path else "",
            },
            "nodes": nodes,
            "edges": edges,
        }

SPATIAL_SCHEMA_VERSION = "1.0-separable-spatial-graph-contract"
SPATIAL_DOMAINS: tuple[str, ...] = (
    "company_org",
    "processes_workflows",
    "deployments_k8s",
    "hardware_topology",
)
_SPATIAL_DOMAIN_SET = frozenset(SPATIAL_DOMAINS)
_KIND_TO_DOMAIN: dict[str, str] = {
    "company": "company_org",
    "company_root": "company_org",
    "company_team": "company_org",
    "team": "company_org",
    "org": "company_org",
    "domain": "company_org",
    "project": "company_org",
    "engineering_project": "company_org",
    "repo": "company_org",
    "library": "company_org",
    "process": "processes_workflows",
    "operational_process": "processes_workflows",
    "workflow": "processes_workflows",
    "skill": "processes_workflows",
    "runbook": "processes_workflows",
    "concept": "processes_workflows",
    "knowledge_article": "processes_workflows",
    "hardware": "hardware_topology",
    "physical_hardware": "hardware_topology",
    "node": "hardware_topology",
    "host": "hardware_topology",
    "gpu": "hardware_topology",
    "cluster": "hardware_topology",
}
_SAFE_URL_SLUG_RE = re.compile(r"[^a-z0-9\-_.]")


def compute_graph_revision(nodes: Iterable[dict[str, Any]], edges: Iterable[dict[str, Any]]) -> str:
    """Compute a deterministic SHA-256 short revision over canonical nodes and edges."""
    canonical = json.dumps(
        {
            "nodes": sorted((dict(n) for n in nodes), key=lambda x: str(x.get("id", ""))),
            "edges": sorted(
                (dict(e) for e in edges),
                key=lambda x: (
                    str(x.get("source") or x.get("from") or ""),
                    str(x.get("target") or x.get("to") or ""),
                    str(x.get("relation") or x.get("type") or ""),
                ),
            ),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def write_ecosystem_knowledge_graph(
    output_path: Path,
    *,
    manifest_path: Path | None = None,
    watch_state_path: Path | None = None,
    alerts_path: Path | None = None,
) -> dict[str, Any]:
    """Build an ecosystem KG via ``meshworks.graph`` and atomically persist it."""
    payload = build_ecosystem_knowledge_graph(
        manifest_path=manifest_path,
        watch_state_path=watch_state_path,
        alerts_path=alerts_path,
    )
    doc = dict(payload)
    doc["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_nodes = doc.get("nodes", [])
    nodes_iter = list(raw_nodes.values()) if isinstance(raw_nodes, dict) else list(raw_nodes)
    doc["graph_revision"] = compute_graph_revision(nodes_iter, doc.get("edges", []))
    write_json_atomic(Path(output_path), doc)
    return doc


def _resolve_spatial_domain(raw: dict[str, Any], kind: str) -> str:
    explicit = str(raw.get("domain") or "").strip().lower()
    if explicit in _SPATIAL_DOMAIN_SET:
        return explicit
    return _KIND_TO_DOMAIN.get(kind.strip().lower(), "deployments_k8s")


def _extract_spatial_mls(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    raw_sec = raw.get("security_label")
    raw_mls = raw.get("mls")
    rank = 0
    comps: set[str] = set()
    visibility = ""
    has_explicit = False
    for carrier in (raw_sec, raw_mls):
        if isinstance(carrier, dict):
            has_explicit = True
            r_val = carrier.get("rank")
            if r_val is None:
                r_val = carrier.get("classification_rank", 0)
            if not isinstance(r_val, bool):
                try:
                    rank = max(rank, int(r_val))
                except (TypeError, ValueError):
                    rank = 100
            for c in carrier.get("compartments") or ():
                cleaned = str(c).strip().lower()
                if cleaned:
                    comps.add(cleaned)
            vis = str(carrier.get("visibility") or "").strip().upper()
            if vis in {"FULL", "STUB", "OPAQUE"}:
                visibility = "OPAQUE" if (visibility == "OPAQUE" or vis == "OPAQUE") else vis
    sec_label = {"rank": rank, "compartments": sorted(comps)}
    if rank > 0 or comps or isinstance(raw_mls, dict):
        eff_vis = visibility or ("OPAQUE" if rank >= 30 else "STUB")
        mls_doc = {
            "classification_rank": rank,
            "compartments": sorted(comps),
            "visibility": eff_vis,
        }
        return sec_label, mls_doc
    if has_explicit:
        return sec_label, None
    return sec_label, None


def to_spatial_graph_contract(
    graph_payload: dict[str, Any],
    *,
    source_id: str = "omnibus-kg",
    title: str = "Omnibus Knowledge Graph",
) -> dict[str, Any]:
    """Normalize a KG dictionary into OpsCryer's ``SpatialGraphContract v1`` schema."""
    raw_nodes = graph_payload.get("nodes", [])
    raw_edges = graph_payload.get("edges", [])
    nodes: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw in raw_nodes if isinstance(raw_nodes, list) else []:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        node_id = str(raw["id"]).strip()
        if not node_id or node_id in seen_ids:
            continue
        seen_ids.add(node_id)
        kind = str(raw.get("kind") or raw.get("type") or "service").strip() or "service"
        meta = dict(raw.get("metadata") or {}) if isinstance(raw.get("metadata"), dict) else {}
        slug = _SAFE_URL_SLUG_RE.sub("-", node_id.lower()).strip("-") or "node"
        primary_url = str(
            raw.get("primary_url")
            or meta.get("web_url")
            or meta.get("url")
            or f"https://brain.local/nodes/{slug}"
        ).strip()
        sec_label, mls_doc = _extract_spatial_mls(raw)
        entry: dict[str, Any] = {
            "id": node_id,
            "label": str(raw.get("label") or raw.get("name") or node_id).strip() or node_id,
            "kind": kind,
            "domain": _resolve_spatial_domain(raw, kind),
            "summary": str(raw.get("summary") or raw.get("description") or ""),
            "primary_url": primary_url,
            "drilldown_children": [
                str(c).strip()
                for c in (raw.get("drilldown_children") or [])
                if isinstance(c, str) and c.strip()
            ],
            "source_system": str(raw.get("source_system") or source_id),
            "tier": str(raw.get("tier") or "company"),
            "status": str(raw.get("status") or "healthy"),
            "security_label": sec_label,
            "metadata": meta,
            "tags": list(raw.get("tags") or []),
        }
        raw_cp_urls = raw.get("control_plane_urls")
        if isinstance(raw_cp_urls, list):
            cp_links = [
                {
                    "label": str(item.get("label") or item.get("url") or "").strip(),
                    "url": str(item.get("url") or "").strip(),
                    "system": str(item.get("system") or "web").strip(),
                }
                for item in raw_cp_urls
                if isinstance(item, dict) and str(item.get("url") or "").strip()
            ]
            if cp_links:
                entry["control_plane_urls"] = cp_links
        if isinstance(raw.get("section"), str) and raw["section"].strip():
            entry["section"] = raw["section"].strip()
        if isinstance(raw.get("level_index"), int) and not isinstance(raw.get("level_index"), bool):
            entry["level_index"] = int(raw["level_index"])
        if mls_doc is not None:
            entry["mls"] = mls_doc
        nodes.append(entry)

    # Filter drilldown_children to valid, deduplicated IDs present in this graph snapshot.
    for node in nodes:
        nid = node["id"]
        valid_children = [cid for cid in node["drilldown_children"] if cid in seen_ids and cid != nid]
        node["drilldown_children"] = list(dict.fromkeys(valid_children))

    edges: list[dict[str, Any]] = []
    for raw in raw_edges if isinstance(raw_edges, list) else []:
        if not isinstance(raw, dict):
            continue
        src = str(raw.get("source") or raw.get("from") or "").strip()
        dst = str(raw.get("target") or raw.get("to") or "").strip()
        if not src or not dst or src not in seen_ids or dst not in seen_ids:
            continue
        rel = str(raw.get("relation") or raw.get("type") or "depends_on").strip() or "depends_on"
        edges.append({
            "source": src,
            "target": dst,
            "relation": rel,
            "tier": str(raw.get("tier") or "company"),
            "metadata": dict(raw.get("metadata") or {}) if isinstance(raw.get("metadata"), dict) else {},
        })

    return {
        "schema_version": SPATIAL_SCHEMA_VERSION,
        "source_id": source_id,
        "title": title,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": nodes,
        "edges": edges,
    }


__all__ = [
    "KnowledgeGraph",
    "SPATIAL_SCHEMA_VERSION",
    "build_ecosystem_knowledge_graph",
    "compute_graph_revision",
    "to_spatial_graph_contract",
    "write_ecosystem_knowledge_graph",
]
