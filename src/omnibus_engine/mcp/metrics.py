# SPDX-License-Identifier: Apache-2.0
"""Empirical telemetry ledger measuring Omnibus MCP, hook, override, and Obsidian value."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

METRICS_FILENAME = "omnibus_metrics.jsonl"
DEFAULT_MAX_EVENTS = 5000


def resolve_metrics_path(data_dir: Path | str | None = None) -> Path:
    """Resolve the unified cross-host JSONL metrics ledger path outside any code repository."""
    raw_dir = str(data_dir).strip() if data_dir is not None else ""
    # Ignore unexpanded template placeholders such as "${PLUGIN_DATA}" so all hosts share one ledger.
    if raw_dir and not (raw_dir.startswith("${") and raw_dir.endswith("}")):
        return Path(raw_dir) / METRICS_FILENAME
    omnibus_data = os.environ.get("OMNIBUS_DATA_DIR", "").strip()
    if omnibus_data:
        return Path(omnibus_data) / METRICS_FILENAME
    omnibus_home = os.environ.get("OMNIBUS_HOME", "").strip()
    if omnibus_home:
        return Path(omnibus_home) / "data" / METRICS_FILENAME
    return Path.home() / ".omnibus" / "data" / METRICS_FILENAME


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(float(ordered[idx]), 2)


class MetricsLedger:
    """Append-only local JSONL ledger for empirical multi-host CLI/IDE/MCP effectiveness metrics."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else resolve_metrics_path()

    def record(self, event_type: str, **fields: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event": str(event_type),
        }
        entry.update(fields)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)
        return entry

    def read_events(self, limit: int = DEFAULT_MAX_EVENTS) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        events: list[dict[str, Any]] = []
        try:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        for raw in lines[-max(1, int(limit)):]:
            raw = raw.strip()
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    events.append(parsed)
            except ValueError:
                continue
        return events

    def summarize(self, limit: int = DEFAULT_MAX_EVENTS) -> dict[str, Any]:
        events = self.read_events(limit=limit)
        mcp_latencies: list[float] = []
        hook_latencies: list[float] = []
        tool_counts: dict[str, int] = {}
        hook_blocks_by_rule: dict[str, int] = {}
        total_bytes_avoided = 0
        total_payload_bytes = 0
        total_raw_bytes = 0
        total_corpus_bytes = 0
        total_corpus_bytes_avoided = 0
        mcp_calls = 0
        mcp_errors = 0
        hook_runs = 0
        hook_blocks = 0
        sessions_started = 0
        overrides_resolved = 0
        locks_enforced = 0
        obsidian_harvests = 0
        obsidian_notes_indexed = 0
        obsidian_edges_indexed = 0
        secrets_redacted = 0
        source_syncs = 0
        source_files_indexed = 0
        source_corpus_bytes_indexed = 0
        source_nodes_indexed = 0
        source_edges_indexed = 0
        source_types_synced: set[str] = set()

        for ev in events:
            etype = str(ev.get("event") or "")
            lat = ev.get("latency_ms")
            if etype == "mcp_call":
                mcp_calls += 1
                tool = str(ev.get("tool") or "unknown")
                tool_counts[tool] = tool_counts.get(tool, 0) + 1
                if not ev.get("ok", True):
                    mcp_errors += 1
                if isinstance(lat, (int, float)):
                    mcp_latencies.append(float(lat))
                raw_b = int(ev.get("raw_bytes", 0) or 0)
                pay_b = int(ev.get("payload_bytes", 0) or 0)
                avoided = int(ev.get("bytes_avoided", max(0, raw_b - pay_b)) or 0)
                corp_b = int(ev.get("corpus_bytes", 0) or 0)
                corp_avoided = int(ev.get("corpus_bytes_avoided", max(0, corp_b - pay_b) if corp_b > 0 else 0) or 0)
                total_raw_bytes += max(0, raw_b)
                total_payload_bytes += max(0, pay_b)
                total_bytes_avoided += max(0, avoided)
                total_corpus_bytes += max(0, corp_b)
                total_corpus_bytes_avoided += max(0, corp_avoided)
                overrides_resolved += int(ev.get("overrides_count", 0) or 0)
                locks_enforced += int(ev.get("locks_count", 0) or 0)
            elif etype == "hook_pre_tool_use":
                hook_runs += 1
                if isinstance(lat, (int, float)):
                    hook_latencies.append(float(lat))
                if str(ev.get("decision") or "") == "deny":
                    hook_blocks += 1
                    rule = str(ev.get("rule") or "policy")
                    hook_blocks_by_rule[rule] = hook_blocks_by_rule.get(rule, 0) + 1
                total_bytes_avoided += max(0, int(ev.get("bytes_avoided", 0) or 0))
            elif etype == "hook_session_start":
                sessions_started += 1
                if isinstance(lat, (int, float)):
                    hook_latencies.append(float(lat))
                overrides_resolved += int(ev.get("overrides_count", 0) or 0)
                locks_enforced += int(ev.get("locks_count", 0) or 0)
            elif etype == "obsidian_harvest":
                obsidian_harvests += 1
                obsidian_notes_indexed += int(ev.get("notes_indexed", 0) or 0)
                obsidian_edges_indexed += int(ev.get("edges_indexed", 0) or 0)
                secrets_redacted += int(ev.get("secrets_redacted", 0) or 0)
            elif etype == "source_sync":
                source_syncs += 1
                source_files_indexed += int(ev.get("files_scanned", 0) or 0)
                source_corpus_bytes_indexed += int(ev.get("source_bytes_scanned", 0) or 0)
                source_nodes_indexed += int(ev.get("nodes_indexed", 0) or 0)
                source_edges_indexed += int(ev.get("edges_indexed", 0) or 0)
                stype = str(ev.get("source_type") or "").strip()
                if stype:
                    source_types_synced.add(stype)

        estimated_tokens_saved = total_bytes_avoided // 4
        reduction_pct = (
            round((total_bytes_avoided / total_raw_bytes) * 100.0, 1)
            if total_raw_bytes > 0
            else 0.0
        )
        estimated_corpus_tokens_saved = total_corpus_bytes_avoided // 4
        corpus_reduction_pct = (
            round((total_corpus_bytes_avoided / total_corpus_bytes) * 100.0, 1)
            if total_corpus_bytes > 0
            else 0.0
        )

        return {
            "metrics_path": str(self.path),
            "events_recorded": len(events),
            "mcp": {
                "calls": mcp_calls,
                "errors": mcp_errors,
                "p50_latency_ms": _percentile(mcp_latencies, 50.0),
                "p95_latency_ms": _percentile(mcp_latencies, 95.0),
                "calls_by_tool": tool_counts,
            },
            "hooks": {
                "sessions_started": sessions_started,
                "pre_tool_checks": hook_runs,
                "violations_blocked": hook_blocks,
                "blocked_by_rule": hook_blocks_by_rule,
                "p50_latency_ms": _percentile(hook_latencies, 50.0),
                "p95_latency_ms": _percentile(hook_latencies, 95.0),
            },
            "context_efficiency": {
                "raw_graph_bytes_total": total_raw_bytes,
                "bounded_payload_bytes_total": total_payload_bytes,
                "context_bytes_saved": total_bytes_avoided,
                "estimated_tokens_saved": estimated_tokens_saved,
                "context_reduction_pct": reduction_pct,
                "corpus_bytes_total": total_corpus_bytes,
                "corpus_bytes_saved": total_corpus_bytes_avoided,
                "estimated_corpus_tokens_saved": estimated_corpus_tokens_saved,
                "corpus_reduction_pct": corpus_reduction_pct,
            },
            "governance": {
                "overrides_resolved": overrides_resolved,
                "non_overridable_locks_enforced": locks_enforced,
            },
            "obsidian": {
                "harvests": obsidian_harvests,
                "notes_indexed": obsidian_notes_indexed,
                "edges_indexed": obsidian_edges_indexed,
                "secrets_redacted": secrets_redacted,
            },
            "sources": {
                "syncs": source_syncs,
                "files_indexed": source_files_indexed,
                "corpus_bytes_indexed": source_corpus_bytes_indexed,
                "nodes_indexed": source_nodes_indexed,
                "edges_indexed": source_edges_indexed,
                "types_synced": sorted(source_types_synced),
            },
        }


def record_metric_event(event_type: str, *, data_dir: Path | str | None = None, **fields: Any) -> dict[str, Any]:
    """Record one telemetry event into the local metrics ledger."""
    return MetricsLedger(resolve_metrics_path(data_dir)).record(event_type, **fields)


def summarize_metrics(*, data_dir: Path | str | None = None, limit: int = DEFAULT_MAX_EVENTS) -> dict[str, Any]:
    """Return the aggregated empirical effectiveness scorecard."""
    return MetricsLedger(resolve_metrics_path(data_dir)).summarize(limit=limit)
