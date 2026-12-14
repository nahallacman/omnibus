# SPDX-License-Identifier: Apache-2.0
"""Three-tier Knowledge Graph curator (personal, group, company) with boundary enforcement."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.kg.opscryer_view import build_opscryer_deep_link
from omnibus_engine.kg.system1_nl import (
    DEFAULT_MIN_CONFIDENCE,
    PredicateScorer,
    interpret_natural_language_query,
)
from omnibus_engine.platform.tier_storage import (
    assert_external_kg_write_target,
    resolve_tier_kg_file,
)
from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate, lint_graph_payload
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

VALID_TIERS: tuple[str, ...] = ("company", "group", "personal")


def _empty_tier_doc(tier: str) -> dict[str, Any]:
    return {
        "schema_version": "2.0.0",
        "tier": tier,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nodes": [],
        "edges": [],
        "observations": [],
    }


def _normalize_tier(tier: str) -> str:
    norm = str(tier or "personal").strip().lower()
    if norm not in VALID_TIERS:
        raise ValueError(f"Unsupported KG tier '{tier}'. Expected one of {VALID_TIERS}.")
    return norm


def resolve_tier_graph_path(tier: str, *, explicit_path: Path | None = None, home: Path | None = None) -> Path:
    """Resolve the curated graph JSON path for ``tier``."""
    norm = _normalize_tier(tier)
    if explicit_path is not None:
        return Path(explicit_path)
    return resolve_tier_kg_file(norm, home=home)


def load_tier_graph(tier: str, *, explicit_path: Path | None = None, home: Path | None = None) -> dict[str, Any]:
    """Load a tier graph document, returning a clean empty document if absent."""
    norm = _normalize_tier(tier)
    path = resolve_tier_graph_path(norm, explicit_path=explicit_path, home=home)
    raw = read_json_safe(path, None)
    if not isinstance(raw, dict):
        return _empty_tier_doc(norm)
    doc = dict(raw)
    doc.setdefault("schema_version", "2.0.0")
    doc["tier"] = norm
    raw_nodes = doc.get("nodes", [])
    # Normalize v1 curated-graph dict-keyed nodes ({node_id: {...}}) into canonical list-of-dicts format.
    if isinstance(raw_nodes, dict):
        normalized_nodes: list[dict[str, Any]] = []
        for nid, payload in sorted(raw_nodes.items()):
            if isinstance(payload, dict) and str(nid).strip():
                entry = dict(payload)
                entry.setdefault("id", str(nid).strip())
                entry.setdefault("tier", norm)
                normalized_nodes.append(entry)
        doc["nodes"] = normalized_nodes
    elif not isinstance(raw_nodes, list):
        doc["nodes"] = []
    doc.setdefault("edges", [])
    doc.setdefault("observations", [])
    return doc


def _save_tier_graph(
    tier: str,
    doc: dict[str, Any],
    *,
    explicit_path: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    norm = _normalize_tier(tier)
    path = resolve_tier_graph_path(norm, explicit_path=explicit_path, home=home)
    assert_external_kg_write_target(path, allow_engine_repo_write=allow_engine_repo_write)
    enforce_graph_boundary_gate(doc, target_tier=norm)
    doc["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc["graph_revision"] = compute_graph_revision(doc.get("nodes", []), doc.get("edges", []))
    write_json_atomic(path, doc)
    return {"path": str(path), "tier": norm, "graph_revision": doc["graph_revision"]}


def upsert_curated_node(
    node: dict[str, Any],
    *,
    tier: str = "personal",
    explicit_path: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Insert or update a node in the target tier graph with full security gates."""
    norm = _normalize_tier(tier)
    node_id = str(node.get("id") or "").strip()
    if not node_id:
        raise ValueError("Curated node requires a non-empty 'id'.")

    doc = load_tier_graph(norm, explicit_path=explicit_path, home=home)
    nodes = [dict(n) for n in doc.get("nodes", []) if isinstance(n, dict)]
    updated_node = dict(node)
    updated_node["id"] = node_id
    updated_node["tier"] = norm
    updated_node.setdefault("provenance_tier", norm)
    updated_node["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    replaced = False
    for idx, existing in enumerate(nodes):
        if str(existing.get("id")) == node_id:
            merged = dict(existing)
            merged.update(updated_node)
            nodes[idx] = merged
            replaced = True
            break
    if not replaced:
        nodes.append(updated_node)
    doc["nodes"] = sorted(nodes, key=lambda item: str(item.get("id", "")))

    receipt = _save_tier_graph(
        norm,
        doc,
        explicit_path=explicit_path,
        home=home,
        allow_engine_repo_write=allow_engine_repo_write,
    )
    return {
        "action": "updated" if replaced else "created",
        "node_id": node_id,
        **receipt,
    }


def add_curated_edge(
    source: str,
    target: str,
    relation: str = "depends_on",
    *,
    tier: str = "personal",
    metadata: dict[str, Any] | None = None,
    explicit_path: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Add or update a directed edge in the target tier graph."""
    norm = _normalize_tier(tier)
    src = source.strip()
    dst = target.strip()
    rel = relation.strip() or "depends_on"
    if not src or not dst:
        raise ValueError("Edge requires non-empty source and target IDs.")

    doc = load_tier_graph(norm, explicit_path=explicit_path, home=home)
    edges = [dict(e) for e in doc.get("edges", []) if isinstance(e, dict)]
    edge_obj = {
        "source": src,
        "target": dst,
        "relation": rel,
        "tier": norm,
        "metadata": dict(metadata or {}),
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    key = (src, dst, rel)
    filtered = [
        e for e in edges
        if (str(e.get("source") or e.get("from")), str(e.get("target") or e.get("to")), str(e.get("relation") or e.get("type"))) != key
    ]
    filtered.append(edge_obj)
    doc["edges"] = filtered

    receipt = _save_tier_graph(
        norm,
        doc,
        explicit_path=explicit_path,
        home=home,
        allow_engine_repo_write=allow_engine_repo_write,
    )
    return {"action": "upserted_edge", "edge": f"{src}-[{rel}]->{dst}", **receipt}


def remove_curated_node(
    node_id: str,
    *,
    tier: str = "personal",
    explicit_path: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Remove a node and any incident edges from the target tier graph."""
    norm = _normalize_tier(tier)
    doc = load_tier_graph(norm, explicit_path=explicit_path, home=home)
    before = len(doc.get("nodes", []))
    doc["nodes"] = [n for n in doc.get("nodes", []) if str(n.get("id")) != node_id]
    doc["edges"] = [
        e for e in doc.get("edges", [])
        if str(e.get("source") or e.get("from")) != node_id and str(e.get("target") or e.get("to")) != node_id
    ]
    removed = len(doc["nodes"]) < before
    receipt = _save_tier_graph(
        norm,
        doc,
        explicit_path=explicit_path,
        home=home,
        allow_engine_repo_write=allow_engine_repo_write,
    )
    return {"removed": removed, "node_id": node_id, **receipt}


def record_jev_observation(
    *,
    subject_id: str,
    symptom: str,
    resolution: str,
    tier: str = "personal",
    tags: list[str] | None = None,
    explicit_path: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Append a structured Jev operational observation to the target tier graph."""
    norm = _normalize_tier(tier)
    doc = load_tier_graph(norm, explicit_path=explicit_path, home=home)
    observations = list(doc.get("observations", []))
    entry = {
        "id": f"obs-{len(observations) + 1:04d}",
        "subject_id": subject_id.strip(),
        "symptom": symptom.strip(),
        "resolution": resolution.strip(),
        "tags": sorted({t.strip().lower() for t in (tags or []) if t.strip()}),
        "tier": norm,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    observations.append(entry)
    doc["observations"] = observations
    receipt = _save_tier_graph(
        norm,
        doc,
        explicit_path=explicit_path,
        home=home,
        allow_engine_repo_write=allow_engine_repo_write,
    )
    return {"observation_id": entry["id"], **receipt}


def _load_merged_tiers(
    *,
    tiers: tuple[str, ...] = VALID_TIERS,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Load and merge nodes, edges, and observations across company -> group -> personal."""
    merged_nodes: dict[str, dict[str, Any]] = {}
    all_edges: list[dict[str, Any]] = []
    all_observations: list[dict[str, Any]] = []
    paths_map = tier_paths or {}

    for tier in tiers:
        doc = load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home)
        for node in doc.get("nodes", []):
            if isinstance(node, dict) and node.get("id"):
                existing = dict(merged_nodes.get(str(node["id"]), {}))
                existing.update(node)
                merged_nodes[str(node["id"])] = existing
        all_edges.extend(e for e in doc.get("edges", []) if isinstance(e, dict))
        all_observations.extend(o for o in doc.get("observations", []) if isinstance(o, dict))
    return merged_nodes, all_edges, all_observations


def ask_unified_knowledge(
    question: str,
    *,
    tiers: tuple[str, ...] = VALID_TIERS,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    limit: int = 8,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    opscryer_base_url: str | None = None,
    overrides_summary: dict[str, Any] | None = None,
    predicate_scorer: PredicateScorer | None = None,
) -> dict[str, Any]:
    """Answer a natural-language question deterministically across company -> group -> personal."""
    merged_nodes, all_edges, all_observations = _load_merged_tiers(tiers=tiers, tier_paths=tier_paths, home=home)
    graph = {
        "nodes": list(merged_nodes.values()),
        "edges": all_edges,
        "observations": all_observations,
    }
    res = interpret_natural_language_query(
        question,
        graph,
        limit=limit,
        min_confidence=min_confidence,
        opscryer_base_url=opscryer_base_url,
        home=home,
        overrides_summary=overrides_summary,
        predicate_scorer=predicate_scorer,
    )
    res["graph_revision"] = compute_graph_revision(merged_nodes.values(), all_edges)
    res["total_nodes"] = len(merged_nodes)
    return res


def query_unified_knowledge(
    query: str = "",
    *,
    tiers: tuple[str, ...] = VALID_TIERS,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    limit: int = 25,
    opscryer_base_url: str | None = None,
) -> dict[str, Any]:
    """Query merged nodes, edges, and observations with System-1 NL ranking and exact-match priority."""
    merged_nodes, all_edges, all_observations = _load_merged_tiers(tiers=tiers, tier_paths=tier_paths, home=home)
    clean_q = str(query or "").strip()

    if not clean_q:
        # Rank concrete notes/services ahead of structural folder containers for sharper bounded queries.
        ordered = sorted(
            merged_nodes.values(),
            key=lambda item: (1 if str(item.get("kind", "")).lower() == "folder" else 0, str(item.get("id", ""))),
        )
        top_nodes: list[dict[str, Any]] = []
        for item in ordered[:limit]:
            enriched = dict(item)
            enriched["opscryer_url"] = build_opscryer_deep_link(
                str(item["id"]),
                base_url=opscryer_base_url,
                view="local_links",
                depth=2,
                home=home,
            )
            top_nodes.append(enriched)
        return {
            "query": query,
            "graph_revision": compute_graph_revision(merged_nodes.values(), all_edges),
            "total_nodes": len(merged_nodes),
            "matched_nodes": top_nodes,
            "matched_edges": all_edges[: limit * 2],
            "matched_observations": all_observations[:limit],
        }

    interpreted = interpret_natural_language_query(
        clean_q,
        {"nodes": list(merged_nodes.values()), "edges": all_edges, "observations": all_observations},
        limit=limit,
        opscryer_base_url=opscryer_base_url,
        home=home,
    )
    return {
        "query": query,
        "graph_revision": compute_graph_revision(merged_nodes.values(), all_edges),
        "total_nodes": len(merged_nodes),
        "matched_nodes": interpreted["matched_nodes"],
        "matched_edges": interpreted["matched_edges"][: limit * 2],
        "matched_observations": interpreted["matched_observations"][:limit],
        "interpretation": {
            "engine": interpreted["engine"],
            "tree_digest": interpreted["tree_digest"],
            "intent": interpreted["intent"],
            "confidence": interpreted["confidence"],
            "entropy_bits": interpreted["entropy_bits"],
            "escalate_to_system2": interpreted["escalate_to_system2"],
            "escalation_reason": interpreted["escalation_reason"],
            "tokens": interpreted["tokens"],
            "answer": interpreted["answer"],
            "decision_trace": interpreted["decision_trace"],
            "meshworks_enriched": interpreted["meshworks_enriched"],
        },
    }


def traverse_relations(
    node_or_query: str,
    *,
    depth: int = 2,
    direction: str = "both",
    relation: str = "",
    limit: int = 40,
    tiers: tuple[str, ...] = VALID_TIERS,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    opscryer_base_url: str | None = None,
) -> dict[str, Any]:
    """Traverse N-hop Knowledge Graph relations around a node and emit OpsCryer deep links."""
    clamped_depth = max(1, min(4, int(depth or 2)))
    norm_dir = str(direction or "both").strip().lower()
    if norm_dir not in {"both", "inbound", "outbound"}:
        raise ValueError(f"Unsupported direction '{direction}'. Choose 'both', 'inbound', or 'outbound'.")
    rel_filter = str(relation or "").strip().lower()

    merged_nodes: dict[str, dict[str, Any]] = {}
    all_edges: list[dict[str, Any]] = []
    all_obs: list[dict[str, Any]] = []
    paths_map = tier_paths or {}
    for tier in tiers:
        doc = load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home)
        for node in doc.get("nodes", []):
            if isinstance(node, dict) and node.get("id"):
                existing = dict(merged_nodes.get(str(node["id"]), {}))
                existing.update(node)
                merged_nodes[str(node["id"])] = existing
        all_edges.extend(e for e in doc.get("edges", []) if isinstance(e, dict))
        all_obs.extend(o for o in doc.get("observations", []) if isinstance(o, dict))

    needle = str(node_or_query or "").strip()
    focus_id = needle if needle in merged_nodes else ""
    if not focus_id and needle:
        low = needle.lower()
        # Fall back to exact label match, then substring match across non-folder nodes first.
        candidates = sorted(
            merged_nodes.values(),
            key=lambda n: (1 if str(n.get("kind", "")).lower() == "folder" else 0, str(n.get("id", ""))),
        )
        for cand in candidates:
            if str(cand.get("label") or "").strip().lower() == low:
                focus_id = str(cand["id"])
                break
        if not focus_id:
            for cand in candidates:
                hay = f"{cand.get('id', '')} {cand.get('label', '')}".lower()
                if low in hay:
                    focus_id = str(cand["id"])
                    break

    if not focus_id:
        return {
            "found": False,
            "query": needle,
            "depth": clamped_depth,
            "direction": norm_dir,
            "opscryer_url": build_opscryer_deep_link(
                "",
                base_url=opscryer_base_url,
                view="local_links",
                depth=clamped_depth,
                query=needle,
                home=home,
            ),
            "hops": {},
            "edges": [],
            "relation_counts": {},
            "observations": [],
        }

    # Build directed adjacency from explicit edges plus structural drilldown_children links.
    normalized_edges: list[dict[str, Any]] = []
    seen_ekeys: set[tuple[str, str, str]] = set()
    for edge in all_edges:
        src = str(edge.get("source") or edge.get("from") or "").strip()
        dst = str(edge.get("target") or edge.get("to") or "").strip()
        rel = str(edge.get("relation") or "links_to").strip()
        if src in merged_nodes and dst in merged_nodes and (src, dst, rel) not in seen_ekeys:
            seen_ekeys.add((src, dst, rel))
            normalized_edges.append({"source": src, "target": dst, "relation": rel, "tier": edge.get("tier", "personal")})
    for nid, node in merged_nodes.items():
        for cid in node.get("drilldown_children") or []:
            if isinstance(cid, str) and cid in merged_nodes and (nid, cid, "contains") not in seen_ekeys:
                seen_ekeys.add((nid, cid, "contains"))
                normalized_edges.append({"source": nid, "target": cid, "relation": "contains", "tier": node.get("tier", "personal")})

    out_adj: dict[str, list[dict[str, Any]]] = {}
    in_adj: dict[str, list[dict[str, Any]]] = {}
    for e in normalized_edges:
        if rel_filter and str(e["relation"]).lower() != rel_filter:
            continue
        out_adj.setdefault(e["source"], []).append(e)
        in_adj.setdefault(e["target"], []).append(e)

    visited_hop: dict[str, int] = {focus_id: 0}
    node_dirs: dict[str, set[str]] = {}
    node_rels: dict[str, set[str]] = {}
    queue: deque[tuple[str, int]] = deque([(focus_id, 0)])
    max_nodes = max(1, min(200, int(limit or 40)))

    while queue and len(visited_hop) <= max_nodes:
        cur, dist = queue.popleft()
        if dist >= clamped_depth:
            continue
        step_edges: list[tuple[str, str, str]] = []
        if norm_dir in {"both", "outbound"}:
            step_edges.extend((e["target"], "outbound", e["relation"]) for e in out_adj.get(cur, []))
        if norm_dir in {"both", "inbound"}:
            step_edges.extend((e["source"], "inbound", e["relation"]) for e in in_adj.get(cur, []))
        for nxt, edge_dir, rel in step_edges:
            if nxt == focus_id:
                continue
            node_dirs.setdefault(nxt, set()).add(edge_dir)
            node_rels.setdefault(nxt, set()).add(rel)
            if nxt not in visited_hop and len(visited_hop) <= max_nodes:
                visited_hop[nxt] = dist + 1
                queue.append((nxt, dist + 1))

    visited_ids = set(visited_hop.keys())
    subgraph_edges: list[dict[str, Any]] = []
    relation_counts: dict[str, int] = {}
    for e in normalized_edges:
        if rel_filter and str(e["relation"]).lower() != rel_filter:
            continue
        if e["source"] in visited_ids and e["target"] in visited_ids:
            hop = max(visited_hop[e["source"]], visited_hop[e["target"]])
            rel = str(e["relation"])
            relation_counts[rel] = relation_counts.get(rel, 0) + 1
            subgraph_edges.append({**e, "hop": hop})

    hops: dict[str, list[dict[str, Any]]] = {}
    for nid, dist in sorted(visited_hop.items(), key=lambda kv: (kv[1], 1 if str(merged_nodes[kv[0]].get("kind", "")).lower() == "folder" else 0, kv[0])):
        if dist == 0:
            continue
        n = merged_nodes[nid]
        hops.setdefault(str(dist), []).append({
            "id": nid,
            "label": str(n.get("label") or nid),
            "kind": str(n.get("kind") or "node"),
            "tier": str(n.get("tier") or "personal"),
            "domain": str(n.get("domain") or "processes_workflows"),
            "summary": str(n.get("summary") or "")[:180],
            "directions": sorted(node_dirs.get(nid, set())),
            "relations": sorted(node_rels.get(nid, set())),
            "opscryer_url": build_opscryer_deep_link(
                nid,
                base_url=opscryer_base_url,
                view="local_links",
                depth=clamped_depth,
                relation=rel_filter,
                home=home,
            ),
        })

    focus_node = dict(merged_nodes[focus_id])
    opscryer_url = build_opscryer_deep_link(
        focus_id,
        base_url=opscryer_base_url,
        view="local_links",
        depth=clamped_depth,
        relation=rel_filter,
        home=home,
    )
    opscryer_map_url = build_opscryer_deep_link(
        focus_id,
        base_url=opscryer_base_url,
        view="world_map_2d",
        depth=clamped_depth,
        relation=rel_filter,
        home=home,
    )
    focus_node["opscryer_url"] = opscryer_url
    focus_node["opscryer_map_url"] = opscryer_map_url

    rel_obs = [o for o in all_obs if str(o.get("subject_id") or "") in visited_ids]
    return {
        "found": True,
        "focus": focus_node,
        "depth": clamped_depth,
        "direction": norm_dir,
        "relation_filter": rel_filter,
        "opscryer_url": opscryer_url,
        "opscryer_map_url": opscryer_map_url,
        "total_related_nodes": len(visited_ids) - 1,
        "total_edges": len(subgraph_edges),
        "relation_counts": dict(sorted(relation_counts.items())),
        "hops": hops,
        "edges": subgraph_edges,
        "observations": rel_obs,
    }


def validate_all_tiers(
    *,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Run boundary linter validation across all three KG tiers."""
    paths_map = tier_paths or {}
    reports: dict[str, Any] = {}
    all_ok = True
    for tier in VALID_TIERS:
        doc = load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home)
        report = lint_graph_payload(doc, target_tier=tier)
        reports[tier] = report
        if not report["ok"]:
            all_ok = False
    return {"ok": all_ok, "tiers": reports}


def merge_obsidian_harvest(
    payload: dict[str, Any],
    *,
    explicit_path: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Idempotently merge a harvested Obsidian vault into the personal-tier Knowledge Graph."""
    new_nodes = [dict(n) for n in payload.get("nodes", []) if isinstance(n, dict) and n.get("id")]
    new_edges = [dict(e) for e in payload.get("edges", []) if isinstance(e, dict)]

    vault_slug = ""
    for node in new_nodes:
        nid = str(node.get("id") or "")
        if nid.startswith("obsidian-vault:"):
            vault_slug = nid.split(":", 1)[1]
            break

    prefixes = (
        f"obsidian-vault:{vault_slug}",
        f"obsidian-folder:{vault_slug}:",
        f"obsidian-note:{vault_slug}:",
    ) if vault_slug else ()

    def _belongs_to_vault(node_id: str) -> bool:
        # Match exact vault root or folder/note prefixes so re-harvests only replace the same vault.
        return bool(vault_slug) and (
            node_id == prefixes[0] or node_id.startswith(prefixes[1]) or node_id.startswith(prefixes[2])
        )

    doc = load_tier_graph("personal", explicit_path=explicit_path, home=home)
    kept_nodes = [
        dict(n)
        for n in doc.get("nodes", [])
        if isinstance(n, dict) and not _belongs_to_vault(str(n.get("id") or ""))
    ]
    for node in new_nodes:
        node["tier"] = "personal"
        node["provenance_tier"] = "personal"
        kept_nodes.append(node)

    kept_edges = [
        dict(e)
        for e in doc.get("edges", [])
        if isinstance(e, dict)
        and not (
            _belongs_to_vault(str(e.get("source") or e.get("from") or ""))
            and _belongs_to_vault(str(e.get("target") or e.get("to") or ""))
        )
    ]
    for edge in new_edges:
        edge["tier"] = "personal"
        kept_edges.append(edge)

    doc["nodes"] = kept_nodes
    doc["edges"] = kept_edges
    saved = _save_tier_graph(
        "personal",
        doc,
        explicit_path=explicit_path,
        home=home,
        allow_engine_repo_write=allow_engine_repo_write,
    )
    return {
        **saved,
        "vault_slug": vault_slug,
        "nodes_total": len(kept_nodes),
        "edges_total": len(kept_edges),
    }


def curator_status(*, tier_paths: dict[str, Path] | None = None, home: Path | None = None) -> dict[str, Any]:
    """Summarize node, edge, and observation counts per tier."""
    paths_map = tier_paths or {}
    summary: dict[str, Any] = {}
    for tier in VALID_TIERS:
        path = resolve_tier_graph_path(tier, explicit_path=paths_map.get(tier), home=home)
        doc = load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home)
        summary[tier] = {
            "path": str(path),
            "exists": path.is_file(),
            "nodes": len(doc.get("nodes", [])),
            "edges": len(doc.get("edges", [])),
            "observations": len(doc.get("observations", [])),
            "graph_revision": compute_graph_revision(doc.get("nodes", []), doc.get("edges", [])),
        }
    return {"schema_version": "2.0.0", "tiers": summary}
