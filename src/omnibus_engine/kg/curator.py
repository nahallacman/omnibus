# SPDX-License-Identifier: Apache-2.0
"""Three-tier Knowledge Graph curator (personal, group, company) with boundary enforcement."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.kg.graphify_bridge import load_graphify_observations_and_playbooks
from omnibus_engine.kg.mr_stager import (
    apply_staged_preview_overlay, list_staged_proposals, load_tier_doc_from_rolling_branch,
    resolve_preview_file, should_stage_mr, stage_tier_file_mutation_mr,
)
from omnibus_engine.kg.opscryer_view import build_opscryer_deep_link
from omnibus_engine.kg.relations import traverse_graph_relations
from omnibus_engine.kg.system1_nl import DEFAULT_MIN_CONFIDENCE, PredicateScorer, interpret_natural_language_query
from omnibus_engine.platform.tier_storage import assert_external_kg_write_target, resolve_tier_kg_file
from omnibus_engine.security.boundary_linter import TIER_RANK, enforce_graph_boundary_gate, lint_graph_payload
from omnibus_engine.security.capsules import SessionTaintTracker
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel, apply_visibility_filter
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

VALID_TIERS: tuple[str, ...] = ("company", "group", "personal")
_POLICY_REGISTRY = ClassificationPolicyRegistry()
_MLS_CARRIER_KEYS: tuple[str, ...] = ("security_label", "mls_label", "mls", "classification")
_TIER_DEFAULT_WRITE_RANK: dict[str, int] = {
    "company": max(0, TIER_RANK.get("company", 10) - 10),
    "group": max(0, TIER_RANK.get("group", 20) - 10),
    "personal": 19,
}
_INTERP_KEYS: tuple[str, ...] = (
    "engine", "tree_digest", "intent", "confidence", "entropy_bits", "escalate_to_system2",
    "escalation_reason", "tokens", "answer", "decision_trace", "meshworks_enriched",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_node_security_label(node: dict[str, Any]) -> SecurityLabel:
    label = SecurityLabel(0)
    for key in _MLS_CARRIER_KEYS:
        if key not in node or node.get(key) is None:
            continue
        try:
            label = label.join(_POLICY_REGISTRY.resolve_label(node.get(key)))
        except (ValueError, TypeError):
            # Fail closed on malformed MLS carriers so invalid labels are never treated as public.
            return SecurityLabel(100, label.compartments)
    return label


def _sink_label_for_tier(norm: str, item: dict[str, Any] | None = None) -> SecurityLabel:
    """Resolve the Bell-LaPadula MLS sink label for writes targeting ``norm``."""
    tier_norm = _normalize_tier(norm)
    if tier_norm in {"company", "group"}:
        return SecurityLabel(_TIER_DEFAULT_WRITE_RANK[tier_norm])
    if isinstance(item, dict):
        item_label = _extract_node_security_label(item)
        if item_label.rank > 0 or item_label.compartments:
            return SecurityLabel(0).join(item_label)
    return SecurityLabel(0)


def _tier_target_label(tier: str, node: dict[str, Any] | None = None) -> SecurityLabel:
    """Map a target KG tier and optional item payload to its Bell-LaPadula sink SecurityLabel."""
    return _sink_label_for_tier(tier, node)


def _merge_node_preserving_mls(existing: dict[str, Any] | None, incoming: dict[str, Any]) -> dict[str, Any]:
    if not existing:
        return dict(incoming)
    joined = _extract_node_security_label(existing).join(_extract_node_security_label(incoming))
    merged = {**existing, **incoming}
    # Enforce monotonic Bell-LaPadula high-water join across cross-tier node merges.
    if joined.rank > 0 or joined.compartments or "security_label" in existing or "security_label" in incoming:
        merged["security_label"] = joined.to_dict()
        for key in ("classification", "mls_label"):
            if key in merged:
                try:
                    if not _POLICY_REGISTRY.resolve_label(merged[key]).dominates(joined):
                        del merged[key]
                except (ValueError, TypeError):
                    del merged[key]
        if "mls" in merged:
            merged["mls"] = {
                "classification_rank": joined.rank,
                "compartments": sorted(joined.compartments),
                "visibility": "OPAQUE" if joined.rank >= 30 else "STUB",
            }
    return merged


def _filter_by_clearance(
    merged_nodes: dict[str, dict[str, Any]], all_edges: list[dict[str, Any]], all_obs: list[dict[str, Any]],
    clearance: SecurityLabel | None, taint_tracker: SessionTaintTracker | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    effective_clearance = SecurityLabel(0) if clearance is None else clearance
    visible_nodes = apply_visibility_filter(merged_nodes.values(), effective_clearance, registry=_POLICY_REGISTRY)
    visible_map = {str(n["id"]): n for n in visible_nodes}
    hidden_ids = set(merged_nodes.keys()) - set(visible_map.keys())
    visible_edges = [
        e for e in apply_visibility_filter(all_edges, effective_clearance, registry=_POLICY_REGISTRY)
        if str(e.get("source") or e.get("from") or "") in visible_map
        and str(e.get("target") or e.get("to") or "") in visible_map
    ]
    visible_obs = [
        o for o in apply_visibility_filter(all_obs, effective_clearance, registry=_POLICY_REGISTRY)
        if str(o.get("subject_id") or "") not in hidden_ids
    ]
    if taint_tracker is not None:
        for node in visible_nodes:
            taint_tracker.observe(_extract_node_security_label(node), source="kg_read")
        for item in (*visible_edges, *visible_obs):
            item_lbl = _extract_node_security_label(item)
            if item_lbl.rank > 0 or item_lbl.compartments:
                taint_tracker.observe(item_lbl, source="kg_read")
    return visible_map, visible_edges, visible_obs


def _empty_tier_doc(tier: str) -> dict[str, Any]:
    return {"schema_version": "2.0.0", "tier": tier, "updated_at": _utc_now(), "nodes": [], "edges": [], "observations": []}


def _normalize_tier(tier: str) -> str:
    norm = str(tier or "personal").strip().lower()
    if norm not in VALID_TIERS:
        raise ValueError(f"Unsupported KG tier '{tier}'. Expected one of {VALID_TIERS}.")
    return norm


def resolve_tier_graph_path(tier: str, *, explicit_path: Path | None = None, home: Path | None = None) -> Path:
    """Resolve the curated graph JSON path for ``tier``."""
    norm = _normalize_tier(tier)
    return Path(explicit_path) if explicit_path is not None else resolve_tier_kg_file(norm, home=home)


def load_tier_graph(tier: str, *, explicit_path: Path | None = None, home: Path | None = None) -> dict[str, Any]:
    """Load a tier graph document, returning a clean empty document if absent."""
    norm = _normalize_tier(tier)
    raw = read_json_safe(resolve_tier_graph_path(norm, explicit_path=explicit_path, home=home), None)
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
    tier: str, doc: dict[str, Any], *, explicit_path: Path | None = None, home: Path | None = None,
    allow_engine_repo_write: bool = False, taint_tracker: SessionTaintTracker | None = None,
    target_label: SecurityLabel | None = None, verb: str = "update", slug: str | None = None,
    added_or_updated_nodes: list[dict[str, Any]] | None = None, added_edges: list[dict[str, Any]] | None = None,
    removed_node_ids: list[str] | None = None, direct: bool | None = None, stage_mr: bool | None = None,
    push: bool = False, open_mr: bool = False, cooldown_seconds: int = 120, max_active_pipelines: int = 3,
    max_open_passive_mrs: int = 2, gitlab_client: Any = None, gitlab_project_path: str | None = None,
) -> dict[str, Any]:
    norm = _normalize_tier(tier)
    if taint_tracker is not None:
        sink_label = target_label if target_label is not None else _sink_label_for_tier(norm)
        taint_tracker.assert_can_write_to(sink_label, destination=f"tier:{norm}")
    path = resolve_tier_graph_path(norm, explicit_path=explicit_path, home=home)
    will_stage = should_stage_mr(norm, path, direct=direct, stage_mr=stage_mr)
    assert_external_kg_write_target(
        path, allow_engine_repo_write=allow_engine_repo_write, allow_worktree_staging=will_stage, home=home,
    )
    enforce_graph_boundary_gate(doc, target_tier=norm)
    doc["updated_at"] = _utc_now()
    doc["graph_revision"] = compute_graph_revision(doc.get("nodes", []), doc.get("edges", []))
    if will_stage:
        return stage_tier_file_mutation_mr(
            tier=norm, target_path=path, payload=doc, verb=verb, slug=slug or "",
            added_or_updated_nodes=added_or_updated_nodes, added_edges=added_edges,
            removed_node_ids=removed_node_ids, push=push, open_mr=open_mr,
            cooldown_seconds=cooldown_seconds, max_active_pipelines=max_active_pipelines,
            max_open_passive_mrs=max_open_passive_mrs, gitlab_client=gitlab_client,
            gitlab_project_path=gitlab_project_path, home=home, allow_engine_repo_write=allow_engine_repo_write,
        )
    write_json_atomic(path, doc)
    return {"status": "applied_direct", "path": str(path), "tier": norm, "graph_revision": doc["graph_revision"]}


def _load_tier_for_mutation(
    norm: str, *, explicit_path: Path | None, home: Path | None, open_mr: bool, slug: str | None,
) -> dict[str, Any]:
    path = resolve_tier_graph_path(norm, explicit_path=explicit_path, home=home)
    if open_mr and not slug:
        rolling = load_tier_doc_from_rolling_branch(path, f"kg/{norm}/curated-updates")
        if isinstance(rolling, dict):
            for key in ("nodes", "edges", "observations"):
                rolling.setdefault(key, [])
            return rolling
    return load_tier_graph(norm, explicit_path=explicit_path, home=home)


def upsert_curated_node(
    node: dict[str, Any], *, tier: str = "personal", explicit_path: Path | None = None,
    home: Path | None = None, allow_engine_repo_write: bool = False,
    taint_tracker: SessionTaintTracker | None = None, **mr_kwargs: Any,
) -> dict[str, Any]:
    """Insert or update a node in the target tier graph with full security gates and optional MR staging."""
    norm = _normalize_tier(tier)
    node_id = str(node.get("id") or "").strip()
    if not node_id:
        raise ValueError("Curated node requires a non-empty 'id'.")
    doc = _load_tier_for_mutation(
        norm, explicit_path=explicit_path, home=home, open_mr=bool(mr_kwargs.get("open_mr")), slug=mr_kwargs.get("slug"),
    )
    nodes = [dict(n) for n in doc.get("nodes", []) if isinstance(n, dict)]
    updated_node = {**node, "id": node_id, "tier": norm, "updated_at": _utc_now()}
    updated_node.setdefault("provenance_tier", norm)
    replaced = False
    for idx, existing in enumerate(nodes):
        if str(existing.get("id")) == node_id:
            updated_node = _merge_node_preserving_mls(existing, updated_node)
            nodes[idx] = updated_node
            replaced = True
            break
    if not replaced:
        nodes.append(updated_node)
    doc["nodes"] = sorted(nodes, key=lambda item: str(item.get("id", "")))
    receipt = _save_tier_graph(
        norm, doc, explicit_path=explicit_path, home=home, allow_engine_repo_write=allow_engine_repo_write,
        taint_tracker=taint_tracker, target_label=_sink_label_for_tier(norm, updated_node), verb="upsert",
        slug=mr_kwargs.pop("slug", None) or ("" if mr_kwargs.get("open_mr") else node_id),
        added_or_updated_nodes=[updated_node], **mr_kwargs,
    )
    return {"action": "updated" if replaced else "created", "node_id": node_id, **receipt}


def add_curated_edge(
    source: str, target: str, relation: str = "depends_on", *, tier: str = "personal",
    metadata: dict[str, Any] | None = None, explicit_path: Path | None = None, home: Path | None = None,
    allow_engine_repo_write: bool = False, taint_tracker: SessionTaintTracker | None = None, **mr_kwargs: Any,
) -> dict[str, Any]:
    """Add or update a directed edge in the target tier graph."""
    norm = _normalize_tier(tier)
    src, dst, rel = source.strip(), target.strip(), relation.strip() or "depends_on"
    if not src or not dst:
        raise ValueError("Edge requires non-empty source and target IDs.")
    doc = _load_tier_for_mutation(
        norm, explicit_path=explicit_path, home=home, open_mr=bool(mr_kwargs.get("open_mr")), slug=mr_kwargs.get("slug"),
    )
    edge_obj = {
        "source": src, "target": dst, "relation": rel, "tier": norm,
        "metadata": dict(metadata or {}), "updated_at": _utc_now(),
    }
    key = (src, dst, rel)
    filtered = [
        dict(e) for e in doc.get("edges", []) if isinstance(e, dict)
        and (str(e.get("source") or e.get("from")), str(e.get("target") or e.get("to")), str(e.get("relation") or e.get("type"))) != key
    ]
    filtered.append(edge_obj)
    doc["edges"] = filtered
    receipt = _save_tier_graph(
        norm, doc, explicit_path=explicit_path, home=home, allow_engine_repo_write=allow_engine_repo_write,
        taint_tracker=taint_tracker, target_label=_sink_label_for_tier(norm, edge_obj), verb="link",
        slug=mr_kwargs.pop("slug", None) or ("" if mr_kwargs.get("open_mr") else f"{src}-{rel}-{dst}"),
        added_edges=[edge_obj], **mr_kwargs,
    )
    return {"action": "upserted_edge", "edge": f"{src}-[{rel}]->{dst}", **receipt}


def remove_curated_node(
    node_id: str, *, tier: str = "personal", explicit_path: Path | None = None, home: Path | None = None,
    allow_engine_repo_write: bool = False, taint_tracker: SessionTaintTracker | None = None, **mr_kwargs: Any,
) -> dict[str, Any]:
    """Remove a node and any incident edges from the target tier graph."""
    norm = _normalize_tier(tier)
    doc = _load_tier_for_mutation(
        norm, explicit_path=explicit_path, home=home, open_mr=bool(mr_kwargs.get("open_mr")), slug=mr_kwargs.get("slug"),
    )
    before = len(doc.get("nodes", []))
    doc["nodes"] = [n for n in doc.get("nodes", []) if str(n.get("id")) != node_id]
    doc["edges"] = [
        e for e in doc.get("edges", [])
        if str(e.get("source") or e.get("from")) != node_id and str(e.get("target") or e.get("to")) != node_id
    ]
    receipt = _save_tier_graph(
        norm, doc, explicit_path=explicit_path, home=home, allow_engine_repo_write=allow_engine_repo_write,
        taint_tracker=taint_tracker, target_label=_sink_label_for_tier(norm), verb="remove",
        slug=mr_kwargs.pop("slug", None) or ("" if mr_kwargs.get("open_mr") else node_id),
        removed_node_ids=[node_id], **mr_kwargs,
    )
    return {"removed": len(doc["nodes"]) < before, "node_id": node_id, **receipt}


def record_jev_observation(
    *, subject_id: str, symptom: str, resolution: str, tier: str = "personal",
    tags: list[str] | None = None, explicit_path: Path | None = None, home: Path | None = None,
    allow_engine_repo_write: bool = False, taint_tracker: SessionTaintTracker | None = None,
) -> dict[str, Any]:
    """Append a structured Jev operational observation to the target tier graph."""
    norm = _normalize_tier(tier)
    doc = load_tier_graph(norm, explicit_path=explicit_path, home=home)
    observations = list(doc.get("observations", []))
    entry = {
        "id": f"obs-{len(observations) + 1:04d}", "subject_id": subject_id.strip(),
        "symptom": symptom.strip(), "resolution": resolution.strip(),
        "tags": sorted({t.strip().lower() for t in (tags or []) if t.strip()}),
        "tier": norm, "recorded_at": _utc_now(),
    }
    observations.append(entry)
    doc["observations"] = observations
    receipt = _save_tier_graph(
        norm, doc, explicit_path=explicit_path, home=home, allow_engine_repo_write=allow_engine_repo_write,
        taint_tracker=taint_tracker, target_label=_sink_label_for_tier(norm, entry),
    )
    return {"observation_id": entry["id"], **receipt}


def _load_merged_tiers_with_meta(
    *, tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None,
    home: Path | None = None, graphify_workspace: Path | str | None = None,
    include_preview: bool = True, is_cloud_host: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Load and merge tiers (or Central AEAD+live slice + personal), staged previews, and .ai/graphify."""
    from omnibus_engine.kg.central_mode import load_central_graph_view, load_central_mode_settings

    merged_nodes: dict[str, dict[str, Any]] = {}
    all_edges: list[dict[str, Any]] = []
    all_observations: list[dict[str, Any]] = []
    paths_map = tier_paths or {}
    meta: dict[str, Any] = {"shared_source": "local", "stream_only_included": False}

    central_cfg = load_central_mode_settings(home=home) if tier_paths is None else None
    effective_tiers = tiers
    if central_cfg is not None:
        cview = load_central_graph_view(central_cfg, include_live=True, is_cloud_host=is_cloud_host)
        for nid, node in cview["nodes"].items():
            merged_nodes[str(nid)] = _merge_node_preserving_mls(merged_nodes.get(str(nid)), dict(node))
        all_edges.extend(cview["edges"])
        meta.update(shared_source=cview["shared_source"], stream_only_included=bool(cview["stream_only_included"]))
        effective_tiers = tuple(t for t in tiers if t == "personal")

    for tier in effective_tiers:
        doc = load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home)
        for node in doc.get("nodes", []):
            if isinstance(node, dict) and node.get("id"):
                nid = str(node["id"])
                merged_nodes[nid] = _merge_node_preserving_mls(merged_nodes.get(nid), node)
        all_edges.extend(e for e in doc.get("edges", []) if isinstance(e, dict))
        all_observations.extend(o for o in doc.get("observations", []) if isinstance(o, dict))
    if include_preview:
        prev_snapshot = {nid: dict(n) for nid, n in merged_nodes.items()}
        apply_staged_preview_overlay(merged_nodes, all_edges, home=home)
        for nid, old_node in prev_snapshot.items():
            if nid in merged_nodes:
                merged_nodes[nid] = _merge_node_preserving_mls(old_node, merged_nodes[nid])
    if graphify_workspace is not None:
        gdata = load_graphify_observations_and_playbooks(graphify_workspace)
        all_observations.extend(gdata["observations"])
        for pb in gdata["playbooks"]:
            merged_nodes.setdefault(str(pb["id"]), pb)
    return merged_nodes, all_edges, all_observations, meta


def _load_merged_tiers(
    *, tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None,
    home: Path | None = None, graphify_workspace: Path | str | None = None,
    include_preview: bool = True, is_cloud_host: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    nodes, edges, obs, _ = _load_merged_tiers_with_meta(
        tiers=tiers, tier_paths=tier_paths, home=home, graphify_workspace=graphify_workspace,
        include_preview=include_preview, is_cloud_host=is_cloud_host,
    )
    return nodes, edges, obs


def ask_unified_knowledge(
    question: str, *, tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None,
    home: Path | None = None, limit: int = 8, min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    opscryer_base_url: str | None = None, overrides_summary: dict[str, Any] | None = None,
    predicate_scorer: PredicateScorer | None = None, clearance: SecurityLabel | None = None,
    taint_tracker: SessionTaintTracker | None = None, is_cloud_host: bool = False,
) -> dict[str, Any]:
    """Answer a natural-language question deterministically across company -> group -> personal."""
    nodes, edges, obs = _filter_by_clearance(
        *_load_merged_tiers(tiers=tiers, tier_paths=tier_paths, home=home, is_cloud_host=is_cloud_host),
        clearance, taint_tracker=taint_tracker,
    )
    res = interpret_natural_language_query(
        question, {"nodes": list(nodes.values()), "edges": edges, "observations": obs},
        limit=limit, min_confidence=min_confidence, opscryer_base_url=opscryer_base_url,
        home=home, overrides_summary=overrides_summary, predicate_scorer=predicate_scorer,
    )
    res["graph_revision"] = compute_graph_revision(nodes.values(), edges)
    res["total_nodes"] = len(nodes)
    return res


def query_unified_knowledge(
    query: str = "", *, tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None,
    home: Path | None = None, limit: int = 25, opscryer_base_url: str | None = None,
    clearance: SecurityLabel | None = None, taint_tracker: SessionTaintTracker | None = None,
    is_cloud_host: bool = False,
) -> dict[str, Any]:
    """Query merged nodes, edges, and observations with System-1 NL ranking and exact-match priority."""
    merged_nodes, all_edges, all_observations, meta = _load_merged_tiers_with_meta(
        tiers=tiers, tier_paths=tier_paths, home=home, is_cloud_host=is_cloud_host,
    )
    merged_nodes, all_edges, all_observations = _filter_by_clearance(
        merged_nodes, all_edges, all_observations, clearance, taint_tracker=taint_tracker,
    )
    base = {
        "query": query, "graph_revision": compute_graph_revision(merged_nodes.values(), all_edges),
        "total_nodes": len(merged_nodes), "shared_source": meta["shared_source"],
        "stream_only_included": meta["stream_only_included"],
    }
    clean_q = str(query or "").strip()
    if not clean_q:
        # Rank concrete notes/services ahead of structural folder containers for sharper bounded queries.
        ordered = sorted(
            merged_nodes.values(),
            key=lambda item: (1 if str(item.get("kind", "")).lower() == "folder" else 0, str(item.get("id", ""))),
        )
        top_nodes = [
            {**item, "opscryer_url": build_opscryer_deep_link(str(item["id"]), base_url=opscryer_base_url, view="local_links", depth=2, home=home)}
            for item in ordered[:limit]
        ]
        return {
            **base, "matched_nodes": top_nodes, "brain_matches": top_nodes,
            "matched_edges": all_edges[: limit * 2], "matched_observations": all_observations[:limit],
        }
    interpreted = interpret_natural_language_query(
        clean_q, {"nodes": list(merged_nodes.values()), "edges": all_edges, "observations": all_observations},
        limit=limit, opscryer_base_url=opscryer_base_url, home=home,
    )
    return {
        **base, "matched_nodes": interpreted["matched_nodes"], "brain_matches": interpreted["matched_nodes"],
        "matched_edges": interpreted["matched_edges"][: limit * 2],
        "matched_observations": interpreted["matched_observations"][:limit],
        "interpretation": {k: interpreted[k] for k in _INTERP_KEYS},
    }


def traverse_relations(
    node_or_query: str, *, depth: int = 2, direction: str = "both", relation: str = "", limit: int = 40,
    tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None, home: Path | None = None,
    opscryer_base_url: str | None = None, clearance: SecurityLabel | None = None,
    taint_tracker: SessionTaintTracker | None = None, is_cloud_host: bool = False,
) -> dict[str, Any]:
    """Traverse N-hop Knowledge Graph relations around a node and emit OpsCryer deep links."""
    merged_nodes, all_edges, all_obs = _filter_by_clearance(
        *_load_merged_tiers(tiers=tiers, tier_paths=tier_paths, home=home, is_cloud_host=is_cloud_host),
        clearance, taint_tracker=taint_tracker,
    )
    return traverse_graph_relations(
        node_or_query, merged_nodes, all_edges, all_obs, depth=depth, direction=direction,
        relation=relation, limit=limit, home=home, opscryer_base_url=opscryer_base_url,
    )


def validate_all_tiers(*, tier_paths: dict[str, Path] | None = None, home: Path | None = None) -> dict[str, Any]:
    """Run boundary linter validation across all three KG tiers."""
    paths_map = tier_paths or {}
    reports = {
        tier: lint_graph_payload(load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home), target_tier=tier)
        for tier in VALID_TIERS
    }
    return {"ok": all(r["ok"] for r in reports.values()), "tiers": reports}


def merge_obsidian_harvest(
    payload: dict[str, Any], *, explicit_path: Path | None = None, home: Path | None = None,
    allow_engine_repo_write: bool = False, taint_tracker: SessionTaintTracker | None = None,
) -> dict[str, Any]:
    """Idempotently merge a harvested Obsidian vault into the personal-tier Knowledge Graph."""
    new_nodes = [dict(n) for n in payload.get("nodes", []) if isinstance(n, dict) and n.get("id")]
    new_edges = [dict(e) for e in payload.get("edges", []) if isinstance(e, dict)]
    vault_slug = next(
        (str(n["id"]).split(":", 1)[1] for n in new_nodes if str(n.get("id") or "").startswith("obsidian-vault:")), "",
    )
    prefixes = (f"obsidian-vault:{vault_slug}", f"obsidian-folder:{vault_slug}:", f"obsidian-note:{vault_slug}:") if vault_slug else ()

    def _belongs_to_vault(node_id: str) -> bool:
        return bool(vault_slug) and (node_id == prefixes[0] or node_id.startswith(prefixes[1]) or node_id.startswith(prefixes[2]))

    doc = load_tier_graph("personal", explicit_path=explicit_path, home=home)
    kept_nodes = [dict(n) for n in doc.get("nodes", []) if isinstance(n, dict) and not _belongs_to_vault(str(n.get("id") or ""))]
    kept_nodes.extend({**n, "tier": "personal", "provenance_tier": "personal"} for n in new_nodes)
    kept_edges = [
        dict(e) for e in doc.get("edges", [])
        if isinstance(e, dict) and not (
            _belongs_to_vault(str(e.get("source") or e.get("from") or ""))
            and _belongs_to_vault(str(e.get("target") or e.get("to") or ""))
        )
    ]
    kept_edges.extend({**e, "tier": "personal"} for e in new_edges)
    doc["nodes"], doc["edges"] = kept_nodes, kept_edges
    saved = _save_tier_graph(
        "personal", doc, explicit_path=explicit_path, home=home, allow_engine_repo_write=allow_engine_repo_write,
        taint_tracker=taint_tracker, target_label=_sink_label_for_tier("personal"),
    )
    return {**saved, "vault_slug": vault_slug, "nodes_total": len(kept_nodes), "edges_total": len(kept_edges)}


def curator_status(*, tier_paths: dict[str, Path] | None = None, home: Path | None = None) -> dict[str, Any]:
    """Summarize node, edge, observation, staged MR, queued write, and central sync status."""
    from omnibus_engine.kg.central_mode import load_central_mode_settings
    from omnibus_engine.kg.write_queue import count_pending_queued_writes

    paths_map = tier_paths or {}
    summary: dict[str, Any] = {}
    for tier in VALID_TIERS:
        path = resolve_tier_graph_path(tier, explicit_path=paths_map.get(tier), home=home)
        doc = load_tier_graph(tier, explicit_path=paths_map.get(tier), home=home)
        summary[tier] = {
            "path": str(path), "exists": path.is_file(), "nodes": len(doc.get("nodes", [])),
            "edges": len(doc.get("edges", [])), "observations": len(doc.get("observations", [])),
            "graph_revision": compute_graph_revision(doc.get("nodes", []), doc.get("edges", [])),
        }
    staged = list_staged_proposals(home=home)
    central_cfg = load_central_mode_settings(home=home)
    return {
        "schema_version": "2.0.0", "tiers": summary,
        "central": {"enabled": central_cfg is not None, "url": central_cfg.url if central_cfg else ""},
        "staged_count": staged["staged_count"], "preview_active": resolve_preview_file(home=home).is_file(),
        "queued_write_count": count_pending_queued_writes(home=home),
    }


class GraphCurator:
    """Stateful MLS-enforcing Knowledge Graph curator holding session clearance, taint, and host posture."""

    def __init__(
        self, *, clearance: SecurityLabel | None = None, taint_tracker: SessionTaintTracker | None = None,
        is_cloud_host: bool = True, home: Path | None = None, tier_paths: dict[str, Path] | None = None,
    ) -> None:
        self.clearance: SecurityLabel = SecurityLabel(0) if clearance is None else clearance
        self.taint_tracker: SessionTaintTracker = taint_tracker if taint_tracker is not None else SessionTaintTracker()
        self.is_cloud_host: bool = bool(is_cloud_host)
        self.home: Path | None = home
        self.tier_paths: dict[str, Path] | None = tier_paths

    def _eff_path(self, tier: str, explicit_path: Path | None) -> Path | None:
        return explicit_path if explicit_path is not None else (self.tier_paths or {}).get(_normalize_tier(tier))

    def query(
        self, query: str = "", *, tiers: tuple[str, ...] = VALID_TIERS,
        tier_paths: dict[str, Path] | None = None, limit: int = 25, opscryer_base_url: str | None = None,
    ) -> dict[str, Any]:
        return query_unified_knowledge(
            query, tiers=tiers, tier_paths=tier_paths if tier_paths is not None else self.tier_paths,
            home=self.home, limit=limit, opscryer_base_url=opscryer_base_url,
            clearance=self.clearance, taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
        )

    def ask(
        self, question: str, *, tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None,
        limit: int = 8, min_confidence: float = DEFAULT_MIN_CONFIDENCE, opscryer_base_url: str | None = None,
        overrides_summary: dict[str, Any] | None = None, predicate_scorer: PredicateScorer | None = None,
    ) -> dict[str, Any]:
        return ask_unified_knowledge(
            question, tiers=tiers, tier_paths=tier_paths if tier_paths is not None else self.tier_paths,
            home=self.home, limit=limit, min_confidence=min_confidence, opscryer_base_url=opscryer_base_url,
            overrides_summary=overrides_summary, predicate_scorer=predicate_scorer,
            clearance=self.clearance, taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
        )

    def relations(
        self, node_or_query: str, *, depth: int = 2, direction: str = "both", relation: str = "", limit: int = 40,
        tiers: tuple[str, ...] = VALID_TIERS, tier_paths: dict[str, Path] | None = None,
        opscryer_base_url: str | None = None,
    ) -> dict[str, Any]:
        return traverse_relations(
            node_or_query, depth=depth, direction=direction, relation=relation, limit=limit, tiers=tiers,
            tier_paths=tier_paths if tier_paths is not None else self.tier_paths, home=self.home,
            opscryer_base_url=opscryer_base_url, clearance=self.clearance,
            taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
        )

    def upsert_node(
        self, node: dict[str, Any], *, tier: str = "personal", explicit_path: Path | None = None,
        allow_engine_repo_write: bool = False, **mr_kwargs: Any,
    ) -> dict[str, Any]:
        return upsert_curated_node(
            node, tier=tier, explicit_path=self._eff_path(tier, explicit_path), home=self.home,
            allow_engine_repo_write=allow_engine_repo_write, taint_tracker=self.taint_tracker, **mr_kwargs,
        )

    def add_edge(
        self, source: str, target: str, relation: str = "depends_on", *, tier: str = "personal",
        metadata: dict[str, Any] | None = None, explicit_path: Path | None = None,
        allow_engine_repo_write: bool = False, **mr_kwargs: Any,
    ) -> dict[str, Any]:
        return add_curated_edge(
            source, target, relation, tier=tier, metadata=metadata, explicit_path=self._eff_path(tier, explicit_path),
            home=self.home, allow_engine_repo_write=allow_engine_repo_write, taint_tracker=self.taint_tracker, **mr_kwargs,
        )

    def remove_node(
        self, node_id: str, *, tier: str = "personal", explicit_path: Path | None = None,
        allow_engine_repo_write: bool = False, **mr_kwargs: Any,
    ) -> dict[str, Any]:
        return remove_curated_node(
            node_id, tier=tier, explicit_path=self._eff_path(tier, explicit_path), home=self.home,
            allow_engine_repo_write=allow_engine_repo_write, taint_tracker=self.taint_tracker, **mr_kwargs,
        )

    def record_observation(
        self, *, subject_id: str, symptom: str, resolution: str, tier: str = "personal",
        tags: list[str] | None = None, explicit_path: Path | None = None, allow_engine_repo_write: bool = False,
    ) -> dict[str, Any]:
        return record_jev_observation(
            subject_id=subject_id, symptom=symptom, resolution=resolution, tier=tier, tags=tags,
            explicit_path=self._eff_path(tier, explicit_path), home=self.home,
            allow_engine_repo_write=allow_engine_repo_write, taint_tracker=self.taint_tracker,
        )
