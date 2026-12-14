# SPDX-License-Identifier: Apache-2.0
"""Deterministic Zero-AI Knowledge Graph Q&A engine (``ai_invoked: false``)."""

from __future__ import annotations

import re
from typing import Any

_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "do", "does", "for", "from",
    "how", "in", "is", "it", "of", "on", "or", "show", "tell", "that", "the",
    "to", "what", "where", "which", "who", "with",
})
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-_.:/]*")


def tokenize_question(question: str) -> list[str]:
    """Extract normalized search tokens from a natural-language graph question."""
    raw = _TOKEN_RE.findall(str(question or "").lower())
    seen: list[str] = []
    for tok in raw:
        if len(tok) >= 2 and tok not in _STOPWORDS and tok not in seen:
            seen.append(tok)
    return seen


def _score_node(node: dict[str, Any], tokens: list[str]) -> int:
    if not tokens:
        return 1
    nid = str(node.get("id") or "").lower()
    label = str(node.get("label") or node.get("name") or "").lower()
    summary = str(node.get("summary") or node.get("description") or "").lower()
    kind = str(node.get("kind") or node.get("type") or "").lower()
    tags = " ".join(str(t).lower() for t in (node.get("tags") or []))
    score = 0
    for tok in tokens:
        if tok == nid or tok == label:
            score += 10
        elif tok in nid or tok in label:
            score += 5
        elif tok in tags or tok in kind:
            score += 3
        elif tok in summary:
            score += 1
    return score


def answer_graph_question(
    question: str,
    graph: dict[str, Any],
    *,
    limit: int = 8,
) -> dict[str, Any]:
    """Answer a topology question deterministically over KG nodes and 1-hop edges."""
    tokens = tokenize_question(question)
    nodes = [n for n in (graph.get("nodes") or []) if isinstance(n, dict) and n.get("id")]
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]

    scored: list[tuple[int, dict[str, Any]]] = []
    for node in nodes:
        pts = _score_node(node, tokens)
        if pts > 0:
            scored.append((pts, node))
    scored.sort(key=lambda pair: (-pair[0], str(pair[1].get("id", ""))))
    top_nodes = [node for _, node in scored[: max(1, int(limit))]]
    top_ids = {str(n["id"]) for n in top_nodes}

    neighbors: list[dict[str, Any]] = []
    quick_links: list[dict[str, str]] = []
    for edge in edges:
        src = str(edge.get("source") or edge.get("from") or "")
        dst = str(edge.get("target") or edge.get("to") or "")
        if src in top_ids or dst in top_ids:
            neighbors.append({
                "source": src,
                "target": dst,
                "relation": str(edge.get("relation") or edge.get("type") or "depends_on"),
            })

    for node in top_nodes:
        meta = node.get("metadata") if isinstance(node.get("metadata"), dict) else {}
        url = str(meta.get("web_url") or meta.get("url") or "").strip()
        if url:
            quick_links.append({"node_id": str(node["id"]), "label": str(node.get("label") or node["id"]), "url": url})

    if top_nodes:
        names = ", ".join(str(n.get("label") or n["id"]) for n in top_nodes[:5])
        summary = f"Matched {len(top_nodes)} graph nodes ({names}) with {len(neighbors)} 1-hop relationships."
    else:
        summary = f"No graph nodes matched query '{question}'."

    return {
        "ai_invoked": False,
        "engine": "brain-zero-ai-ask-v2",
        "question": question,
        "tokens": tokens,
        "answer": summary,
        "matched_nodes": top_nodes,
        "neighbors": neighbors[: limit * 3],
        "quick_links": quick_links,
    }
