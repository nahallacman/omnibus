# SPDX-License-Identifier: Apache-2.0
"""System-1 Decision Tree compiler and calibrated natural-language Knowledge Graph interpreter."""

from __future__ import annotations

from collections import deque
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Callable

from omnibus_engine.integrations.meshworks_client import has_meshworks
from omnibus_engine.kg.opscryer_view import build_opscryer_deep_link
from omnibus_engine.kg.system1_lexicon import (
    DEFAULT_HIGH_ENTROPY_THRESHOLD,
    DEFAULT_MIN_CONFIDENCE,
    ERROR_CODE_RE,
    INTENT_PREDICATES,
    SYSTEM1_ENGINE_ID,
    SYSTEM1_TREE_SCHEMA,
    is_single_compound_identifier,
    logistic_calibrated_prob,
    shannon_entropy_bernoulli,
    stem_token,
    tokenize_natural_language,
)

PredicateScorer = Callable[[str, list[dict[str, Any]]], dict[str, float]]
_REGISTERED_SCORER: PredicateScorer | None = None


def register_predicate_scorer(scorer: PredicateScorer | None) -> None:
    """Register (or clear with ``None``) an optional pluggable System-1 predicate scorer hook."""
    global _REGISTERED_SCORER
    _REGISTERED_SCORER = scorer


def extract_nl_parameters(question: str) -> dict[str, Any]:
    """Extract structured operational parameters from natural language (standalone + optional Meshworks)."""
    raw = str(question or "")
    params: dict[str, Any] = {}

    ns_match = re.search(r"(?:--namespace|-n|namespace[=:\s]+)\s*([A-Za-z0-9._-]{1,64})", raw, flags=re.IGNORECASE)
    if ns_match:
        params["namespace"] = ns_match.group(1)

    br_match = re.search(r"(?:branch\s+|origin/)([A-Za-z0-9._/-]{1,80})", raw, flags=re.IGNORECASE)
    if br_match:
        params["branch"] = br_match.group(1)

    tgt_match = re.search(
        r"\b((?:deploy|deployment|pod|svc|service|ing|ingress|repo|component)/[A-Za-z0-9._-]+)\b",
        raw,
        flags=re.IGNORECASE,
    )
    if tgt_match:
        params["target"] = tgt_match.group(1)

    tier_match = re.search(
        r"\b(company|group|personal|project)\s+(?:tier|layer|repo|skill|graph)\b",
        raw,
        flags=re.IGNORECASE,
    )
    if tier_match:
        params["tier_hint"] = tier_match.group(1).lower()

    err_codes = sorted({m.lower() for m in ERROR_CODE_RE.findall(raw)})
    if err_codes:
        params["error_signals"] = err_codes

    if has_meshworks():
        try:
            from meshworks.decision_tree import extract_task_parameters as mw_extract

            mw_params = mw_extract(raw)
            for key in ("namespace", "branch", "target", "test_target"):
                val = str(mw_params.get(key) or "").strip()
                # Preserve explicit non-default parameter values surfaced by Meshworks.
                if val and val not in {"default", "main", "cluster-default", "tests"} and key not in params:
                    params[key] = val
        except Exception:
            pass
    return params


def evaluate_intent_predicates(
    question: str,
    *,
    predicate_scorer: PredicateScorer | None = None,
    high_entropy_threshold: float = DEFAULT_HIGH_ENTROPY_THRESHOLD,
) -> dict[str, Any]:
    """Evaluate typed System-1 intent predicates with calibrated probabilities and Shannon entropy."""
    q_low = str(question or "").strip().lower()
    all_tokens = set(tokenize_natural_language(q_low, keep_stopwords=True))
    stemmed_tokens = {stem_token(t) for t in all_tokens}

    evaluations: list[dict[str, Any]] = []
    for spec in INTENT_PREDICATES:
        matched_phrases = [ph for ph in spec["phrases"] if ph in q_low]
        matched_kws = [
            kw for kw in spec["keywords"]
            if kw in all_tokens or stem_token(kw) in stemmed_tokens
        ]
        # Log-odds calibration: phrases carry strong evidence; keywords accumulate bounded evidence.
        log_odds = -1.6 + (2.4 * len(matched_phrases)) + (1.15 * min(4, len(matched_kws)))
        if spec["id"] == "topology_lookup" and not matched_phrases and not matched_kws:
            log_odds = -0.35
        prob = logistic_calibrated_prob(log_odds)
        entropy = shannon_entropy_bernoulli(prob)
        evaluations.append({
            "id": spec["id"],
            "label": spec["label"],
            "action": spec["action"],
            "priority": spec["priority"],
            "probability": prob,
            "entropy_bits": entropy,
            "matched_phrases": matched_phrases,
            "matched_keywords": matched_kws,
            "preferred_kinds": list(spec["preferred_kinds"]),
        })

    evaluations.sort(key=lambda item: (-item["probability"], item["priority"]))
    best = evaluations[0]
    scorer_invoked = False
    active_scorer = predicate_scorer if predicate_scorer is not None else _REGISTERED_SCORER

    # Only invoke an optional external/local System-1 scorer if registered AND entropy exceeds threshold.
    if active_scorer is not None and (best["entropy_bits"] >= high_entropy_threshold or best["probability"] < 0.70):
        try:
            overrides = active_scorer(question, [dict(e) for e in evaluations])
            if isinstance(overrides, dict):
                applied_any = False
                for ev in evaluations:
                    if ev["id"] in overrides:
                        raw_ov = overrides[ev["id"]]
                        if isinstance(raw_ov, bool):
                            continue
                        try:
                            parsed_p = float(raw_ov)
                        except (TypeError, ValueError):
                            continue
                        # Guard math.isfinite so NaN/Inf never get clamped to 0.99 by min(0.99, nan).
                        if not math.isfinite(parsed_p):
                            continue
                        p_val = max(0.01, min(0.99, parsed_p))
                        ev["probability"] = round(p_val, 4)
                        ev["entropy_bits"] = shannon_entropy_bernoulli(p_val)
                        applied_any = True
                if applied_any:
                    scorer_invoked = True
                    evaluations.sort(key=lambda item: (-item["probability"], item["priority"]))
                    best = evaluations[0]
        except Exception:
            scorer_invoked = False

    if not best["matched_phrases"] and not best["matched_keywords"] and not scorer_invoked:
        topo = next(e for e in evaluations if e["id"] == "topology_lookup")
        best = dict(topo)
        best["probability"] = 0.62
        best["entropy_bits"] = shannon_entropy_bernoulli(0.62)

    return {
        "primary": best,
        "alternatives": [
            {"id": e["id"], "probability": e["probability"], "entropy_bits": e["entropy_bits"]}
            for e in evaluations[1:4]
        ],
        "scorer_invoked": scorer_invoked,
    }


def compile_graph_decision_tree(graph: dict[str, Any]) -> dict[str, Any]:
    """Compile a deterministic, acyclic System-1 decision tree directly from harvested KG data."""
    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict) and n.get("id")]
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]
    observations = [o for o in (graph.get("observations") or []) if isinstance(o, dict)]

    by_kind: dict[str, list[str]] = {}
    by_domain: dict[str, list[str]] = {}
    for node in nodes:
        nid = str(node["id"])
        by_kind.setdefault(str(node.get("kind") or "node").strip().lower(), []).append(nid)
        by_domain.setdefault(str(node.get("domain") or "general").strip().lower(), []).append(nid)

    obs_subjects = sorted({
        str(o.get("subject_id") or "").strip()
        for o in observations
        if str(o.get("subject_id") or "").strip()
    })
    branches = [
        {
            "intent_id": spec["id"],
            "action": spec["action"],
            "preferred_kinds": list(spec["preferred_kinds"]),
            "candidate_node_count": sum(len(by_kind.get(k, [])) for k in spec["preferred_kinds"]),
        }
        for spec in INTENT_PREDICATES
    ]
    tree_body = {
        "schema_version": SYSTEM1_TREE_SCHEMA,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "observation_count": len(observations),
        "observation_subjects": obs_subjects,
        "domains": sorted(by_domain.keys()),
        "kinds": {k: len(v) for k, v in sorted(by_kind.items())},
        "branches": branches,
    }
    digest = hashlib.sha256(
        json.dumps(tree_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]
    return {**tree_body, "tree_digest": digest}


def _score_node_for_nl(
    node: dict[str, Any],
    tokens: list[str],
    stems: list[str],
    *,
    preferred_kinds: set[str],
    tier_hint: str = "",
    strict_compound_id: str = "",
) -> tuple[float, list[str]]:
    """Compute weighted deterministic relevance score and matched tokens for one KG node."""
    if not tokens:
        return (0.5 if str(node.get("kind", "")).lower() == "folder" else 1.0), []

    nid = str(node.get("id") or "").lower()
    label = str(node.get("label") or node.get("name") or "").lower()
    kind = str(node.get("kind") or node.get("type") or "").lower()
    domain = str(node.get("domain") or "").lower()
    tier = str(node.get("tier") or "").lower()
    summary = str(node.get("summary") or node.get("description") or "").lower()
    tags_list = [str(t).lower() for t in (node.get("tags") or []) if str(t).strip()]
    tags_text = " ".join(tags_list)
    meta = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
    meta_text = " ".join(
        str(meta.get(k) or "")
        for k in ("owner", "repo", "layer", "relative_path", "source_id", "component")
    ).lower()

    full_text = f"{nid} {label} {kind} {domain} {tags_text} {summary} {meta_text}"
    node_token_set = set(tokenize_natural_language(full_text, keep_stopwords=False))
    node_stem_set = {stem_token(t) for t in node_token_set}

    # For single compound identifiers (e.g. PRIVATE_CANARY_EXCLUDED or payments-api), require
    # either the full identifier or ALL of its constituent parts to match so unrelated words don't leak in.
    if strict_compound_id:
        parts = [p for p in re.split(r"[-_/:.]+", strict_compound_id) if len(p) >= 2]
        full_hit = strict_compound_id in full_text
        all_parts_hit = bool(parts) and all(
            (p in full_text or stem_token(p) in node_stem_set) for p in parts
        )
        if not full_hit and not all_parts_hit:
            return 0.0, []

    score = 0.0
    matched: list[str] = []
    joined_query = " ".join(tokens)
    if joined_query == nid or joined_query == label:
        score += 18.0

    for tok, st in zip(tokens, stems):
        hit = False
        if tok == nid or tok == label:
            score += 14.0
            hit = True
        elif tok in nid or tok in label:
            score += 7.5
            hit = True
        elif tok in tags_list or tok == kind or tok == domain:
            score += 4.5
            hit = True
        elif tok in node_token_set:
            score += 3.0
            hit = True
        elif tok in summary or tok in meta_text:
            score += 2.2
            hit = True
        elif st in node_stem_set:
            score += 2.0
            hit = True
        if hit:
            matched.append(tok)

    if not matched:
        return 0.0, []

    coverage = len(matched) / max(1, len(tokens))
    score += 6.0 * coverage
    if preferred_kinds and kind in preferred_kinds:
        score += 2.5
    if tier_hint and (tier == tier_hint or str(meta.get("layer") or "").lower() == tier_hint):
        score += 2.0
    if kind == "folder":
        score = max(0.5, score - 3.5)
    return round(score, 2), matched


def _score_observation_for_nl(
    obs: dict[str, Any],
    tokens: list[str],
    stems: list[str],
    top_node_ids: set[str],
    strict_compound_id: str = "",
) -> tuple[float, list[str]]:
    subject = str(obs.get("subject_id") or "")
    text = f"{subject} {obs.get('symptom', '')} {obs.get('resolution', '')} {' '.join(obs.get('tags') or [])}".lower()
    obs_tokens = set(tokenize_natural_language(text, keep_stopwords=False))
    obs_stems = {stem_token(t) for t in obs_tokens}
    if strict_compound_id:
        parts = [p for p in re.split(r"[-_/:.]+", strict_compound_id) if len(p) >= 2]
        if strict_compound_id not in text and not (parts and all(p in text for p in parts)):
            return 0.0, []
    score = 6.0 if (subject and subject in top_node_ids) else 0.0
    matched: list[str] = []
    for tok, st in zip(tokens, stems):
        if tok in obs_tokens or tok in text:
            score += 3.5
            matched.append(tok)
        elif st in obs_stems:
            score += 2.0
            matched.append(tok)
    return round(score, 2), matched


def _expand_neighbors(
    seed_ids: list[str],
    nodes_by_id: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    max_depth: int = 1,
    limit: int = 24,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Bounded BFS expansion around top matched nodes for 1-hop context or 2-hop blast radius."""
    if not seed_ids:
        return [], []
    adj: dict[str, list[tuple[str, str, str]]] = {}
    norm_edges: list[dict[str, Any]] = []
    for edge in edges:
        src = str(edge.get("source") or edge.get("from") or "").strip()
        dst = str(edge.get("target") or edge.get("to") or "").strip()
        rel = str(edge.get("relation") or edge.get("type") or "depends_on").strip()
        if not src or not dst:
            continue
        norm_edges.append({"source": src, "target": dst, "relation": rel})
        adj.setdefault(src, []).append((dst, rel, "outbound"))
        adj.setdefault(dst, []).append((src, rel, "inbound"))

    visited: dict[str, int] = {sid: 0 for sid in seed_ids if sid in nodes_by_id}
    rels_seen: dict[str, set[str]] = {}
    dirs_seen: dict[str, set[str]] = {}
    q: deque[tuple[str, int]] = deque((sid, 0) for sid in visited)
    while q and len(visited) < (len(seed_ids) + limit):
        cur, dist = q.popleft()
        if dist >= max_depth:
            continue
        for nxt, rel, direction in adj.get(cur, []):
            if nxt in seed_ids:
                continue
            rels_seen.setdefault(nxt, set()).add(rel)
            dirs_seen.setdefault(nxt, set()).add(direction)
            if nxt not in visited and len(visited) < (len(seed_ids) + limit):
                visited[nxt] = dist + 1
                q.append((nxt, dist + 1))

    neighbors: list[dict[str, Any]] = []
    for nid, hop in sorted(visited.items(), key=lambda kv: (kv[1], kv[0])):
        if hop == 0:
            continue
        node = nodes_by_id.get(nid, {})
        neighbors.append({
            "id": nid,
            "label": str(node.get("label") or nid),
            "kind": str(node.get("kind") or "node"),
            "tier": str(node.get("tier") or "personal"),
            "hop": hop,
            "directions": sorted(dirs_seen.get(nid, set())),
            "relations": sorted(rels_seen.get(nid, set())),
        })
    visited_set = set(visited.keys())
    sub_edges = [e for e in norm_edges if e["source"] in visited_set and e["target"] in visited_set][: limit * 2]
    return neighbors[:limit], sub_edges


def _collect_quick_links(nodes: list[dict[str, Any]]) -> list[dict[str, str]]:
    links: list[dict[str, str]] = []
    seen: set[str] = set()
    for node in nodes:
        nid = str(node.get("id") or "")
        label = str(node.get("label") or nid)
        candidates: list[tuple[str, str]] = []
        if node.get("primary_url"):
            candidates.append((f"{label} (Source)", str(node["primary_url"])))
        meta = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
        for key in ("web_url", "url"):
            if meta.get(key):
                candidates.append((label, str(meta[key])))
        for cp in node.get("control_plane_urls") or []:
            if isinstance(cp, dict) and cp.get("url"):
                candidates.append((f"{label}: {cp.get('label') or cp.get('system') or 'Link'}", str(cp["url"])))
        for link_label, url in candidates:
            clean = url.strip()
            if clean and clean not in seen:
                seen.add(clean)
                links.append({"node_id": nid, "label": link_label, "url": clean})
    return links[:16]


def _synthesize_answer(
    *,
    question: str,
    intent_id: str,
    top_nodes: list[dict[str, Any]],
    matched_obs: list[dict[str, Any]],
    neighbors: list[dict[str, Any]],
    overrides_summary: dict[str, Any] | None,
) -> str:
    """Build a concise, grounded 1-3 sentence deterministic answer from matched graph facts."""
    if not top_nodes and not matched_obs and not overrides_summary:
        return f"No Knowledge Graph nodes or operational observations matched '{question}'. Escalate to System-2 or sync additional sources."
    names = ", ".join(str(n.get("label") or n.get("id")) for n in top_nodes[:4])
    if intent_id == "blast_radius" and top_nodes:
        anchor = str(top_nodes[0].get("label") or top_nodes[0].get("id"))
        dep_names = ", ".join(n["label"] for n in neighbors[:5]) or "no direct dependents indexed"
        return f"Blast-radius analysis for {anchor}: {len(neighbors)} connected node(s) within 2 hops ({dep_names})."
    if intent_id == "ownership_lookup" and top_nodes:
        owner_parts: list[str] = []
        for node in top_nodes[:3]:
            meta = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
            owner = str(meta.get("owner") or node.get("owner") or "").strip()
            lbl = str(node.get("label") or node.get("id"))
            owner_parts.append(f"{lbl} -> {owner}" if owner else f"{lbl} ({node.get('tier', 'personal')} tier)")
        return f"Ownership lookup matched: {'; '.join(owner_parts)}."
    if intent_id == "governance_override" and overrides_summary:
        ov_cnt = overrides_summary.get("overrides_count", 0)
        lock_cnt = overrides_summary.get("locks_count", 0)
        blk_cnt = overrides_summary.get("blocked_count", 0)
        base = (
            f"Precedence policy resolved {overrides_summary.get('total_skills', 0)} skill(s) "
            f"({ov_cnt} overrides, {lock_cnt} non-overridable lock(s), {blk_cnt} blocked)."
        )
        return f"{base} Related graph nodes: {names}." if names else base
    if intent_id == "incident_triage" and matched_obs:
        first_obs = matched_obs[0]
        return (
            f"Matched known operational observation `{first_obs.get('id', 'obs')}` on `{first_obs.get('subject_id', '')}`: "
            f"{first_obs.get('resolution', '')}" + (f" Related nodes: {names}." if names else "")
        )
    parts: list[str] = []
    if top_nodes:
        parts.append(f"Matched {len(top_nodes)} node(s) ({names}) with {len(neighbors)} neighbor link(s)")
    if matched_obs:
        parts.append(f"and {len(matched_obs)} recorded operational observation(s)")
    return " ".join(parts) + "."


def interpret_natural_language_query(
    question: str,
    graph: dict[str, Any],
    *,
    limit: int = 8,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    opscryer_base_url: str | None = None,
    home: Path | None = None,
    overrides_summary: dict[str, Any] | None = None,
    predicate_scorer: PredicateScorer | None = None,
) -> dict[str, Any]:
    """Interpret a natural-language question deterministically over a multi-source Knowledge Graph."""
    clean_q = str(question or "").strip()
    strict_compound = clean_q.lower() if is_single_compound_identifier(clean_q) else ""
    tokens = tokenize_natural_language(clean_q, keep_stopwords=False)
    stems = [stem_token(t) for t in tokens]
    params = extract_nl_parameters(clean_q)
    intent_eval = evaluate_intent_predicates(clean_q, predicate_scorer=predicate_scorer)
    primary_intent = intent_eval["primary"]
    intent_id = str(primary_intent["id"])
    tree = compile_graph_decision_tree(graph)

    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict) and n.get("id")]
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]
    observations = [o for o in (graph.get("observations") or []) if isinstance(o, dict)]
    nodes_by_id = {str(n["id"]): n for n in nodes}

    preferred_kinds = set(primary_intent.get("preferred_kinds") or ())
    tier_hint = str(params.get("tier_hint") or "")
    intent_kws = {stem_token(kw) for kw in (primary_intent.get("matched_keywords") or ())}
    entity_tokens = [t for t in tokens if stem_token(t) not in intent_kws] or tokens

    scored_nodes: list[tuple[float, list[str], dict[str, Any]]] = []
    for node in nodes:
        pts, hit_tokens = _score_node_for_nl(
            node, tokens, stems,
            preferred_kinds=preferred_kinds,
            tier_hint=tier_hint,
            strict_compound_id=strict_compound,
        )
        if pts > 0.0:
            scored_nodes.append((pts, hit_tokens, node))
    scored_nodes.sort(key=lambda item: (-item[0], str(item[2].get("id", ""))))

    max_hits = max(1, int(limit or 8))
    top_nodes: list[dict[str, Any]] = []
    top_score = scored_nodes[0][0] if scored_nodes else 0.0
    top_hits = set(scored_nodes[0][1]) if scored_nodes else set()
    # Measure entity token coverage separately from intent-trigger verbs (e.g. 'breaks', 'restarts').
    entity_coverage = (
        sum(1 for t in entity_tokens if t in top_hits) / max(1, len(entity_tokens))
        if scored_nodes and entity_tokens
        else 0.0
    )
    for pts, hit_tokens, node in scored_nodes[:max_hits]:
        enriched = dict(node)
        enriched["match_score"] = pts
        enriched["matched_tokens"] = hit_tokens
        enriched.setdefault(
            "opscryer_url",
            build_opscryer_deep_link(
                str(node["id"]),
                base_url=opscryer_base_url,
                view="local_links",
                depth=2 if intent_id == "blast_radius" else 1,
                home=home,
            ),
        )
        top_nodes.append(enriched)

    top_ids = [str(n["id"]) for n in top_nodes]
    scored_obs: list[tuple[float, dict[str, Any]]] = []
    for obs in observations:
        o_pts, _ = _score_observation_for_nl(obs, tokens, stems, set(top_ids), strict_compound_id=strict_compound)
        if o_pts > 0.0:
            scored_obs.append((o_pts, obs))
    scored_obs.sort(key=lambda pair: (-pair[0], str(pair[1].get("id", ""))))
    matched_obs = [obs for _, obs in scored_obs[:max_hits]]

    expand_depth = 2 if intent_id == "blast_radius" else 1
    seed_ids = top_ids[:1] if intent_id == "blast_radius" else top_ids[:4]
    neighbors, sub_edges = _expand_neighbors(seed_ids, nodes_by_id, edges, max_depth=expand_depth, limit=max_hits * 3)
    quick_links = _collect_quick_links(top_nodes)

    meshworks_enriched = False
    meshworks_triage: dict[str, Any] | None = None
    if has_meshworks() and intent_id in {"incident_triage", "runbook_how_to"} and clean_q:
        try:
            from omnibus_engine.integrations.meshworks_client import resolve_incident_triage

            tr = resolve_incident_triage(clean_q, enable_live_probes=False)
            if isinstance(tr, dict):
                meshworks_enriched = True
                meshworks_triage = {
                    "status": tr.get("status"),
                    "playbook": tr.get("playbook"),
                    "matched_skill_id": tr.get("matched_skill_id"),
                    "score": tr.get("score"),
                    "summary": tr.get("summary"),
                    "commands": tr.get("commands", [])[:4],
                }
        except Exception:
            meshworks_enriched = False

    if not clean_q:
        overall_prob = 0.90 if top_nodes else 0.50
    elif not top_nodes and not matched_obs and not (intent_id == "governance_override" and overrides_summary):
        overall_prob = 0.12
    else:
        retrieval_log_odds = -1.2 + min(3.4, top_score * 0.18) + (1.6 * entity_coverage) + (0.9 if matched_obs else 0.0)
        retrieval_prob = logistic_calibrated_prob(retrieval_log_odds)
        overall_prob = round(min(0.99, (0.65 * retrieval_prob) + (0.35 * float(primary_intent["probability"]))), 4)

    overall_entropy = shannon_entropy_bernoulli(overall_prob)
    # Guard non-finite or boolean min_confidence so NaN never skips System-2 escalation.
    eff_min_conf = (
        float(min_confidence)
        if isinstance(min_confidence, (int, float))
        and not isinstance(min_confidence, bool)
        and math.isfinite(float(min_confidence))
        else DEFAULT_MIN_CONFIDENCE
    )
    escalate = overall_prob < eff_min_conf
    escalation_reason = ""
    if escalate:
        escalation_reason = "no_graph_match" if not top_nodes and not matched_obs else "low_confidence_or_ambiguous_match"

    answer = _synthesize_answer(
        question=clean_q,
        intent_id=intent_id,
        top_nodes=top_nodes,
        matched_obs=matched_obs,
        neighbors=neighbors,
        overrides_summary=overrides_summary,
    )
    decision_trace = [
        f"tokenize({len(tokens)} content token(s))",
        f"intent_predicate -> {intent_id} (p={primary_intent['probability']}, H={primary_intent['entropy_bits']})",
        f"decision_tree[{tree['tree_digest']}] -> {primary_intent['action']} (depth={expand_depth})",
        f"grounding -> {len(top_nodes)} node(s), {len(matched_obs)} observation(s), {len(neighbors)} neighbor(s)",
        "decision -> escalate_to_system2" if escalate else "decision -> resolved_by_system1",
    ]
    result: dict[str, Any] = {
        "ai_invoked": bool(intent_eval["scorer_invoked"]),
        "llm_tokens": 0,
        "engine": SYSTEM1_ENGINE_ID,
        "tree_digest": tree["tree_digest"],
        "question": clean_q,
        "tokens": tokens,
        "parameters": params,
        "intent": {
            "id": intent_id,
            "label": primary_intent["label"],
            "action": primary_intent["action"],
            "confidence": primary_intent["probability"],
            "entropy_bits": primary_intent["entropy_bits"],
            "alternatives": intent_eval["alternatives"],
        },
        "confidence": overall_prob,
        "entropy_bits": overall_entropy,
        "escalate_to_system2": escalate,
        "escalation_reason": escalation_reason,
        "decision_trace": decision_trace,
        "answer": answer,
        "matched_nodes": top_nodes,
        "matched_edges": sub_edges,
        "matched_observations": matched_obs,
        "neighbors": neighbors,
        "quick_links": quick_links,
        "meshworks_enriched": meshworks_enriched,
    }
    if meshworks_triage is not None:
        result["meshworks_triage"] = meshworks_triage
    if overrides_summary is not None:
        result["overrides_summary"] = overrides_summary
    return result


__all__ = [
    "DEFAULT_HIGH_ENTROPY_THRESHOLD",
    "DEFAULT_MIN_CONFIDENCE",
    "INTENT_PREDICATES",
    "PredicateScorer",
    "SYSTEM1_ENGINE_ID",
    "SYSTEM1_TREE_SCHEMA",
    "compile_graph_decision_tree",
    "evaluate_intent_predicates",
    "extract_nl_parameters",
    "interpret_natural_language_query",
    "logistic_calibrated_prob",
    "register_predicate_scorer",
    "shannon_entropy_bernoulli",
    "stem_token",
    "tokenize_natural_language",
]
