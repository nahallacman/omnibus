# SPDX-License-Identifier: Apache-2.0
"""Empirical telemetry ledger measuring Omnibus MCP, hook, override, and Obsidian value."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
from typing import Any

from omnibus_engine.security.path_and_dlp_guards import sanitize_untrusted_text

METRICS_FILENAME = "omnibus_metrics.jsonl"
DEFAULT_MAX_EVENTS = 20000
MAX_METRIC_TOOL_NAME_LEN = 80
MAX_METRICS_READ_BYTES = 8 * 1024 * 1024
DEFAULT_CLOUD_USD_PER_1M_TOKENS = 3.00


def _resolve_usd_per_1m_tokens(explicit: float | None = None) -> float:
    raw = explicit if explicit is not None else os.environ.get("OMNIBUS_CLOUD_USD_PER_1M_TOKENS", "").strip()
    if raw == "" or raw is None:
        return DEFAULT_CLOUD_USD_PER_1M_TOKENS
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_CLOUD_USD_PER_1M_TOKENS
    if not math.isfinite(val) or val < 0.0:
        return DEFAULT_CLOUD_USD_PER_1M_TOKENS
    return min(1000.0, val)


def estimate_cloud_usd_saved(tokens_saved: int, *, usd_per_1m_tokens: float | None = None) -> float:
    """Convert avoided cloud tokens into a conservative estimated USD savings figure."""
    rate = _resolve_usd_per_1m_tokens(usd_per_1m_tokens)
    return round((max(0, int(tokens_saved or 0)) / 1_000_000.0) * rate, 4)


def _event_within_days(ev: dict[str, Any], cutoff: datetime) -> bool:
    ts_raw = str(ev.get("ts") or "").strip().replace("Z", "+00:00")
    if not ts_raw:
        return False
    try:
        dt = datetime.fromisoformat(ts_raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt >= cutoff
    except ValueError:
        return False
_LOOKUP_TOOLS = frozenset({"omnibus_ask", "omnibus_query", "omnibus_relations", "omnibus_resolve_overrides"})
_BOUNDED_SAVINGS_LOOKUP_TOOLS = frozenset({"omnibus_ask", "omnibus_query", "omnibus_relations"})
_TIER0_TOOLS = frozenset({"omnibus_decide", "omnibus_route_local"})
_DIRECT_WRITE_TOOLS = frozenset({"omnibus_ingest", "omnibus_add_node", "omnibus_add_edge", "omnibus_observe", "omnibus_queue"})
_READ_HOOK_TOOLS = frozenset({"read_file", "view_file", "read"})
_EXEC_HOOK_TOOLS = frozenset({"run_command", "bash", "shell", "terminal"})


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
    omnibus_state_root = os.environ.get("OMNIBUS_STATE_ROOT", "").strip()
    if omnibus_state_root:
        return Path(omnibus_state_root) / "data" / METRICS_FILENAME
    cfg_path = Path.home() / ".omnibus" / "config.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            raw_cfg_dir = str(cfg.get("data_dir") or "").strip() if isinstance(cfg, dict) else ""
            if raw_cfg_dir:
                return Path(raw_cfg_dir) / METRICS_FILENAME
        except (OSError, ValueError, TypeError):
            pass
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
        safe_event = sanitize_untrusted_text(event_type, max_len=MAX_METRIC_TOOL_NAME_LEN) or "event"
        clean_fields = dict(fields)
        # Bound and sanitize dynamic identifier fields (e.g. unknown tool names) to prevent ledger bloat.
        for key in ("tool", "rule", "source_type"):
            if key in clean_fields and clean_fields[key] is not None:
                clean_fields[key] = sanitize_untrusted_text(clean_fields[key], max_len=MAX_METRIC_TOOL_NAME_LEN) or "unknown"
        entry: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event": safe_event,
        }
        entry.update(clean_fields)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)
        return entry

    def read_events(
        self,
        limit: int = DEFAULT_MAX_EVENTS,
        *,
        max_bytes: int = MAX_METRICS_READ_BYTES,
    ) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        events: list[dict[str, Any]] = []
        cap = max(1024, int(max_bytes))
        try:
            with open(self.path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size > cap:
                    fh.seek(size - cap, os.SEEK_SET)
                    raw_bytes = fh.read(cap)
                    # Drop the leading partial JSONL line when reading from a mid-file tail offset.
                    _, sep, rest = raw_bytes.partition(b"\n")
                    raw_bytes = rest if sep else b""
                else:
                    fh.seek(0, os.SEEK_SET)
                    raw_bytes = fh.read(cap)
            lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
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

    def summarize(
        self,
        limit: int = DEFAULT_MAX_EVENTS,
        *,
        since_days: int | None = None,
        usd_per_1m_tokens: float | None = None,
    ) -> dict[str, Any]:
        events = self.read_events(limit=limit)
        if since_days is not None:
            cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, int(since_days)))
            events = [ev for ev in events if _event_within_days(ev, cutoff)]
        rate = _resolve_usd_per_1m_tokens(usd_per_1m_tokens)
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
        kg_lookups = 0
        tier0_decisions = 0
        direct_writes = 0
        file_reads_observed = 0
        shell_cmds_observed = 0
        fast_path_hints = 0
        fast_path_hints_by_category: dict[str, int] = {}
        realistic_tokens_saved = 0
        dec_total = 0
        route_local_calls = 0
        dec_by_layer: dict[str, int] = {}
        dec_by_tier: dict[str, int] = {}
        dec_mls_clamped = 0
        dec_blocked = 0
        dec_local_tokens = 0
        dec_cloud_tokens_saved = 0

        for ev in events:
            etype = str(ev.get("event") or "")
            lat = ev.get("latency_ms")
            if etype == "cli_decide":
                dec_total += 1
                tier0_decisions += 1
                layer = str(ev.get("layer_resolved") or "unknown").strip() or "unknown"
                tier = str(ev.get("target_tier") or "unknown").strip() or "unknown"
                dec_by_layer[layer] = dec_by_layer.get(layer, 0) + 1
                dec_by_tier[tier] = dec_by_tier.get(tier, 0) + 1
                if ev.get("mls_clamped"):
                    dec_mls_clamped += 1
                if ev.get("blocked"):
                    dec_blocked += 1
                dec_local_tokens += max(0, int(ev.get("llm_tokens_local", 0) or 0))
                saved_toks = max(0, int(ev.get("cloud_tokens_saved", int(ev.get("bytes_avoided", 0) or 0) // 4) or 0))
                dec_cloud_tokens_saved += saved_toks
                if ev.get("ok", True):
                    realistic_tokens_saved += saved_toks
                total_bytes_avoided += max(0, int(ev.get("bytes_avoided", 0) or 0))
                continue
            if etype == "cli_route":
                route_local_calls += 1
                tier0_decisions += 1
                saved_b = max(0, int(ev.get("bytes_avoided", 0) or 0))
                total_bytes_avoided += saved_b
                if ev.get("ok", True):
                    realistic_tokens_saved += saved_b // 4
                continue
            if etype == "mcp_call":
                mcp_calls += 1
                tool = str(ev.get("tool") or "unknown")
                tool_counts[tool] = tool_counts.get(tool, 0) + 1
                ev_ok = bool(ev.get("ok", True))
                if not ev_ok:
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
                if tool in _LOOKUP_TOOLS:
                    kg_lookups += 1
                    # Cap per-lookup savings at a conservative 8K billed tokens vs scanning full corpora.
                    if ev_ok and tool in _BOUNDED_SAVINGS_LOOKUP_TOOLS:
                        realistic_tokens_saved += min(max(0, avoided) // 4, 8000)
                elif tool in _TIER0_TOOLS:
                    tier0_decisions += 1
                    saved_toks = max(0, avoided) // 4
                    if ev_ok:
                        realistic_tokens_saved += saved_toks
                    if tool == "omnibus_decide":
                        dec_total += 1
                        layer = str(ev.get("layer_resolved") or "unknown").strip() or "unknown"
                        tier = str(ev.get("target_tier") or "unknown").strip() or "unknown"
                        dec_by_layer[layer] = dec_by_layer.get(layer, 0) + 1
                        dec_by_tier[tier] = dec_by_tier.get(tier, 0) + 1
                        if ev.get("mls_clamped"):
                            dec_mls_clamped += 1
                        if ev.get("blocked"):
                            dec_blocked += 1
                        dec_local_tokens += max(0, int(ev.get("llm_tokens_local", 0) or 0))
                        explicit_saved = ev.get("cloud_tokens_saved")
                        dec_cloud_tokens_saved += max(0, int(explicit_saved)) if explicit_saved is not None else saved_toks
                    elif tool == "omnibus_route_local":
                        route_local_calls += 1
                        if ev.get("blocked"):
                            dec_blocked += 1
                        dec_local_tokens += max(0, int(ev.get("llm_tokens_local", 0) or 0))
                        explicit_saved = ev.get("cloud_tokens_saved")
                        dec_cloud_tokens_saved += max(0, int(explicit_saved)) if explicit_saved is not None else saved_toks
                elif tool in _DIRECT_WRITE_TOOLS:
                    direct_writes += 1
                    if ev_ok:
                        realistic_tokens_saved += 6000
            elif etype == "hook_pre_tool_use":
                hook_runs += 1
                htool = str(ev.get("tool") or "").strip().lower()
                if htool in _READ_HOOK_TOOLS:
                    file_reads_observed += 1
                elif htool in _EXEC_HOOK_TOOLS:
                    shell_cmds_observed += 1
                if isinstance(lat, (int, float)):
                    hook_latencies.append(float(lat))
                if str(ev.get("decision") or "") == "deny":
                    hook_blocks += 1
                    rule = str(ev.get("rule") or "policy")
                    hook_blocks_by_rule[rule] = hook_blocks_by_rule.get(rule, 0) + 1
                    blocked_bytes = max(0, int(ev.get("bytes_avoided", 0) or 0))
                    total_bytes_avoided += blocked_bytes
                    realistic_tokens_saved += blocked_bytes // 4
            elif etype == "hook_fast_path_hint":
                fast_path_hints += 1
                cat = str(ev.get("category") or "general").strip() or "general"
                fast_path_hints_by_category[cat] = fast_path_hints_by_category.get(cat, 0) + 1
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
                sync_status = str(ev.get("status") or "ok")
                nodes_idx = int(ev.get("nodes_indexed", 0) or 0)
                edges_idx = int(ev.get("edges_indexed", 0) or 0)
                files_idx = int(ev.get("files_scanned", 0) or 0)
                source_files_indexed += files_idx
                source_corpus_bytes_indexed += int(ev.get("source_bytes_scanned", 0) or 0)
                source_nodes_indexed += nodes_idx
                source_edges_indexed += edges_idx
                stype = str(ev.get("source_type") or "").strip()
                if stype:
                    source_types_synced.add(stype)
                # Count successful unified source_sync Obsidian runs alongside standalone harvests.
                if stype == "obsidian_vault" and sync_status == "ok":
                    obsidian_harvests += 1
                    obsidian_notes_indexed += files_idx or nodes_idx
                    obsidian_edges_indexed += edges_idx
                    secrets_redacted += int(ev.get("secrets_redacted", 0) or 0)
                if sync_status == "ok" and nodes_idx > 0:
                    realistic_tokens_saved += 2000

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
        lookup_denom = kg_lookups + file_reads_observed
        lookup_to_read_pct = round((kg_lookups / lookup_denom) * 100.0, 1) if lookup_denom > 0 else 0.0
        tier0_denom = tier0_decisions + shell_cmds_observed
        tier0_to_cmd_pct = round((tier0_decisions / tier0_denom) * 100.0, 1) if tier0_denom > 0 else 0.0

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
                "estimated_usd_saved": estimate_cloud_usd_saved(estimated_tokens_saved, usd_per_1m_tokens=rate),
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
            "adoption": {
                "kg_lookups": kg_lookups,
                "tier0_decisions": tier0_decisions,
                "direct_writes": direct_writes,
                "file_reads_observed": file_reads_observed,
                "shell_cmds_observed": shell_cmds_observed,
                "lookup_to_read_pct": lookup_to_read_pct,
                "tier0_to_cmd_pct": tier0_to_cmd_pct,
                "fast_path_hints": fast_path_hints,
                "fast_path_hints_by_category": fast_path_hints_by_category,
                "realistic_tokens_saved": realistic_tokens_saved,
            },
            "decision_cascade": {
                "decisions_total": dec_total,
                "route_local_calls": route_local_calls,
                "by_layer": dec_by_layer,
                "by_target_tier": dec_by_tier,
                "mls_clamped_count": dec_mls_clamped,
                "blocked_count": dec_blocked,
                "local_tokens_used": dec_local_tokens,
                "cloud_tokens_saved": dec_cloud_tokens_saved,
                "estimated_usd_saved": estimate_cloud_usd_saved(dec_cloud_tokens_saved, usd_per_1m_tokens=rate),
                "usd_per_1m_tokens": rate,
                "local_llm_cost_usd": 0.0,
            },
        }


def format_metrics_markdown(payload: dict[str, Any]) -> str:
    """Format the empirical metrics scorecard as concise Markdown."""
    mcp = payload["mcp"]
    hooks = payload["hooks"]
    ctx = payload["context_efficiency"]
    gov = payload["governance"]
    obs = payload["obsidian"]
    adopt = payload.get("adoption") or {}
    dec = payload.get("decision_cascade") or {}
    src_block = ""
    if ctx.get("corpus_bytes_total", 0) > 0:
        src_block = (
            f"\n- **vs. Multi-Source Corpus:** {ctx.get('corpus_bytes_saved', 0)} bytes "
            f"(~{ctx.get('estimated_corpus_tokens_saved', 0)} tokens, {ctx.get('corpus_reduction_pct', 0.0)}% saved)"
        )
    adopt_block = ""
    if adopt:
        adopt_block = (
            f"\n- **Est. Real Savings:** ~{adopt.get('realistic_tokens_saved', 0)} tokens "
            "(conservative billed-token estimate)"
            f"\n- **Fast-Path Adoption:** {adopt.get('kg_lookups', 0)} KG lookups "
            f"({adopt.get('lookup_to_read_pct', 0.0)}% vs file reads), "
            f"{adopt.get('tier0_decisions', 0)} Tier-0 routes "
            f"({adopt.get('tier0_to_cmd_pct', 0.0)}% vs shell), "
            f"{adopt.get('direct_writes', 0)} direct writes, "
            f"{adopt.get('fast_path_hints', 0)} fast-path hints"
        )
    dec_block = ""
    if dec and (dec.get("decisions_total", 0) > 0 or dec.get("route_local_calls", 0) > 0):
        dec_block = (
            f"\n- **Decision Cascade:** {dec.get('decisions_total', 0)} decisions, "
            f"{dec.get('route_local_calls', 0)} local routes | "
            f"clamped: {dec.get('mls_clamped_count', 0)}, blocked: {dec.get('blocked_count', 0)} | "
            f"local tok: {dec.get('local_tokens_used', 0)} ($0.00), "
            f"saved: ~{dec.get('cloud_tokens_saved', 0)} tok (~${dec.get('estimated_usd_saved', 0.0):.4f})"
        )
    return (
        "## Omnibus Empirical Proof Scorecard\n"
        f"- **MCP Calls:** {mcp['calls']} (errors: {mcp['errors']}, p50: {mcp['p50_latency_ms']}ms, p95: {mcp['p95_latency_ms']}ms)\n"
        f"- **Hooks:** {hooks['sessions_started']} sessions, {hooks['pre_tool_checks']} PreToolUse checks, "
        f"**{hooks['violations_blocked']} violations blocked** (p50: {hooks['p50_latency_ms']}ms)\n"
        f"- **Context Saved:** {ctx['context_bytes_saved']} bytes (~{ctx['estimated_tokens_saved']} tokens, "
        f"{ctx['context_reduction_pct']}% reduction vs raw KG reads){src_block}{adopt_block}{dec_block}\n"
        f"- **Governance:** {gov['overrides_resolved']} local overrides resolved, "
        f"{gov['non_overridable_locks_enforced']} non-overridable locks enforced\n"
        f"- **Obsidian:** {obs['harvests']} harvests, {obs['notes_indexed']} notes, "
        f"{obs['edges_indexed']} wikilink edges, {obs['secrets_redacted']} secrets redacted"
    )


def record_metric_event(event_type: str, *, data_dir: Path | str | None = None, **fields: Any) -> dict[str, Any]:
    """Record one telemetry event into the local metrics ledger."""
    return MetricsLedger(resolve_metrics_path(data_dir)).record(event_type, **fields)


def summarize_metrics(
    *,
    data_dir: Path | str | None = None,
    limit: int = DEFAULT_MAX_EVENTS,
    since_days: int | None = None,
    usd_per_1m_tokens: float | None = None,
) -> dict[str, Any]:
    """Return the aggregated empirical effectiveness scorecard."""
    return MetricsLedger(resolve_metrics_path(data_dir)).summarize(
        limit=limit,
        since_days=since_days,
        usd_per_1m_tokens=usd_per_1m_tokens,
    )
