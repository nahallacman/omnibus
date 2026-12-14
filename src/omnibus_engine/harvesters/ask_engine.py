# SPDX-License-Identifier: Apache-2.0
"""Deterministic Zero-AI Knowledge Graph Q&A engine backed by the System-1 Decision Tree."""

from __future__ import annotations

from typing import Any

from omnibus_engine.kg.system1_nl import (
    interpret_natural_language_query,
    tokenize_natural_language,
)


def tokenize_question(question: str) -> list[str]:
    """Extract normalized search tokens from a natural-language graph question."""
    return tokenize_natural_language(question, keep_stopwords=False)


def answer_graph_question(
    question: str,
    graph: dict[str, Any],
    *,
    limit: int = 8,
) -> dict[str, Any]:
    """Answer a natural-language topology question deterministically via the System-1 Decision Tree."""
    interpreted = interpret_natural_language_query(question, graph, limit=limit)
    max_limit = max(1, int(limit))
    return {
        "ai_invoked": interpreted["ai_invoked"],
        "llm_tokens": interpreted["llm_tokens"],
        "engine": interpreted["engine"],
        "tree_digest": interpreted["tree_digest"],
        "question": question,
        "tokens": interpreted["tokens"],
        "parameters": interpreted["parameters"],
        "intent": interpreted["intent"],
        "confidence": interpreted["confidence"],
        "entropy_bits": interpreted["entropy_bits"],
        "escalate_to_system2": interpreted["escalate_to_system2"],
        "escalation_reason": interpreted["escalation_reason"],
        "decision_trace": interpreted["decision_trace"],
        "answer": interpreted["answer"],
        "matched_nodes": interpreted["matched_nodes"],
        "matched_observations": interpreted["matched_observations"],
        # Preserve 1-hop edge list in 'neighbors' for API backwards compatibility and expose node summaries in 'related_nodes'.
        "neighbors": interpreted["matched_edges"][: max_limit * 3],
        "related_nodes": interpreted["neighbors"][: max_limit * 3],
        "quick_links": interpreted["quick_links"],
        "meshworks_enriched": interpreted["meshworks_enriched"],
    }
