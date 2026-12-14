# SPDX-License-Identifier: Apache-2.0
"""Latency and token-reduction profiler for Knowledge Graph curator operations."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import time
from typing import Any, Callable, Iterator

from omnibus_engine.kg.curator import query_unified_knowledge


@contextmanager
def profile_span(name: str, collector: list[dict[str, Any]]) -> Iterator[None]:
    """Measure wall-clock execution duration in milliseconds for a named span."""
    started = time.perf_counter()
    try:
        yield
    finally:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        collector.append({"span": name, "elapsed_ms": elapsed_ms})


def profile_operation(name: str, fn: Callable[[], Any]) -> dict[str, Any]:
    """Execute ``fn`` and return its result alongside wall-clock telemetry."""
    started = time.perf_counter()
    result = fn()
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {"operation": name, "elapsed_ms": elapsed_ms, "result": result}


def compute_raw_corpus_baseline(paths: list[Path]) -> dict[str, Any]:
    """Estimate raw corpus byte and approximate token cost for comparison against KG slicing."""
    total_bytes = 0
    file_count = 0
    for path in paths:
        p = Path(path)
        if p.is_file():
            total_bytes += p.stat().st_size
            file_count += 1
    return {
        "files": file_count,
        "total_bytes": total_bytes,
        "estimated_tokens": max(0, total_bytes // 4),
    }


def run_curator_profile_suite(
    queries: list[str],
    *,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Benchmark a set of unified KG queries and report aggregate latency."""
    spans: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for query in queries:
        with profile_span(f"query:{query}", spans):
            res = query_unified_knowledge(query, tier_paths=tier_paths, home=home)
            results.append({"query": query, "matched_nodes": len(res.get("matched_nodes", []))})
    total_ms = round(sum(s["elapsed_ms"] for s in spans), 3)
    return {
        "query_count": len(queries),
        "total_elapsed_ms": total_ms,
        "spans": spans,
        "results": results,
    }
