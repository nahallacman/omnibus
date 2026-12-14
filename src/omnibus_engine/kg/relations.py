# SPDX-License-Identifier: Apache-2.0
"""Multi-hop Knowledge Graph relation traversal with OpsCryer deep-link generation."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any

from omnibus_engine.kg.opscryer_view import build_opscryer_deep_link


def traverse_graph_relations(
    node_or_query: str,
    merged_nodes: dict[str, dict[str, Any]],
    all_edges: list[dict[str, Any]],
    all_obs: list[dict[str, Any]],
    *,
    depth: int = 2,
    direction: str = "both",
    relation: str = "",
    limit: int = 40,
    home: Path | None = None,
    opscryer_base_url: str | None = None,
) -> dict[str, Any]:
    """Traverse N-hop inbound/outbound relations around a matched node."""
    clamped_depth = max(1, min(4, int(depth or 2)))
    norm_dir = str(direction or "both").strip().lower()
    if norm_dir not in {"both", "inbound", "outbound"}:
        raise ValueError(f"Unsupported direction '{direction}'. Choose 'both', 'inbound', or 'outbound'.")
    rel_filter = str(relation or "").strip().lower()

    needle = str(node_or_query or "").strip()
    focus_id = needle if needle in merged_nodes else ""
    if not focus_id and needle:
        low = needle.lower()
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
                "", base_url=opscryer_base_url, view="local_links",
                depth=clamped_depth, query=needle, home=home,
            ),
            "hops": {},
            "edges": [],
            "relation_counts": {},
            "observations": [],
        }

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
    for nid, dist in sorted(
        visited_hop.items(),
        key=lambda kv: (kv[1], 1 if str(merged_nodes[kv[0]].get("kind", "")).lower() == "folder" else 0, kv[0]),
    ):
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
                nid, base_url=opscryer_base_url, view="local_links",
                depth=clamped_depth, relation=rel_filter, home=home,
            ),
        })

    focus_node = dict(merged_nodes[focus_id])
    opscryer_url = build_opscryer_deep_link(
        focus_id, base_url=opscryer_base_url, view="local_links",
        depth=clamped_depth, relation=rel_filter, home=home,
    )
    opscryer_map_url = build_opscryer_deep_link(
        focus_id, base_url=opscryer_base_url, view="world_map_2d",
        depth=clamped_depth, relation=rel_filter, home=home,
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
