# SPDX-License-Identifier: Apache-2.0
"""Zero-extra-dependency portable stdio MCP server for Omnibus (open MCP + SEP-1865 UI)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, BinaryIO

from omnibus_engine import __version__
from omnibus_engine.harvesters.obsidian import DEFAULT_OBSIDIAN_EXCLUDE_DIRS, _redact_secrets, harvest_obsidian_vault
from omnibus_engine.harvesters.vault_browser import (
    _allowed_roots,
    browse_vault_directory,
    preview_vault_markdown,
    remember_obsidian_vault,
)
from omnibus_engine.kg.curator import (
    add_curated_edge, curator_status, merge_obsidian_harvest, query_unified_knowledge,
    record_jev_observation, traverse_relations, upsert_curated_node,
)
from omnibus_engine.mcp.app_ui import APP_MIME_TYPE, APP_RESOURCE_URI, load_app_html
from omnibus_engine.mcp.ask_tools import format_ask_markdown, format_query_markdown, handle_omnibus_ask
from omnibus_engine.mcp.framing import (
    MAX_MCP_HEADER_LINE_BYTES,
    MAX_MCP_HEADERS,
    MAX_MCP_MESSAGE_BYTES,
    MCPProtocolError,
    _filter_harvest_warnings,
    _read_message,
    _reject_nul_in_value,
    _validate_bool_arg,
    _validate_bounded_str,
    _validate_harvest_output_path,
    _validate_int_arg,
    _validate_opscryer_url,
    _write_message,
)
from omnibus_engine.mcp.decide_tools import build_decide_metric_fields, format_decide_markdown, handle_omnibus_decide
from omnibus_engine.mcp.standup_tools import format_standup_markdown, handle_omnibus_standup
from omnibus_engine.mcp.metrics import MetricsLedger, format_metrics_markdown, resolve_metrics_path
from omnibus_engine.mcp.ingest_tools import format_ingest_markdown, handle_omnibus_ingest
from omnibus_engine.mcp.queue_tools import format_queue_markdown, handle_omnibus_queue
from omnibus_engine.mcp.route_tools import build_route_metric_fields, format_route_markdown, handle_omnibus_route_local
from omnibus_engine.mcp.schema_validator import validate_tool_arguments
from omnibus_engine.mcp.source_tools import (
    build_curated_node_payload,
    build_inspector_sources_snapshot,
    estimate_corpus_bytes,
    format_sources_markdown,
    handle_omnibus_sources,
)
from omnibus_engine.mcp.tool_schemas import INSPECTOR_META as _INSPECTOR_META
from omnibus_engine.mcp.tool_schemas import TOOL_DEFINITIONS
from omnibus_engine.platform.keystore import omnibus_home
from omnibus_engine.platform.tier_storage import resolve_tier_kg_file, resolve_workstation_tier_dirs
from omnibus_engine.security.mls_lattice import SecurityLabel, apply_visibility_filter
from omnibus_engine.security.path_and_dlp_guards import (
    frame_untrusted_excerpt,
    is_junction_path_compat,
    reject_unc_or_device_path,
    sanitize_untrusted_text,
)
from omnibus_engine.security.security_mode import resolve_security_mode
from omnibus_engine.skills.sync import TIER_PRECEDENCE, discover_all_sources, resolve_precedence
from omnibus_engine.store.factory import write_json_atomic

MCP_PROTOCOL_VERSION = "2025-03-26"
_PROTOCOL_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z", re.ASCII)
_VALID_INSPECTOR_TABS = frozenset({"overrides", "graph", "sources", "obsidian", "metrics"})
_VALID_BROWSE_ACTIONS = frozenset({"browse", "preview"})


def _resolve_mcp_clearance() -> SecurityLabel:
    """Resolve operator-configured MCP MLS clearance ceiling (default: cloud-safe rank 29, no compartments)."""
    raw_rank = os.environ.get("OMNIBUS_MCP_MAX_RANK", "").strip()
    rank = 29
    if raw_rank:
        try:
            parsed = int(raw_rank)
        except ValueError as exc:
            raise ValueError(f"Invalid OMNIBUS_MCP_MAX_RANK '{raw_rank}': expected integer 0..100.") from exc
        if parsed < 0 or parsed > 100:
            raise ValueError(f"OMNIBUS_MCP_MAX_RANK out of bounds [0, 100]: {parsed}.")
        rank = parsed
    raw_comps = os.environ.get("OMNIBUS_MCP_COMPARTMENTS", "").strip()
    comps = frozenset(c.strip().lower() for c in raw_comps.split(",") if c.strip()) if raw_comps else frozenset()
    return SecurityLabel(rank=rank, compartments=comps)


def _is_vault_rememberable(resolved_vault: Path) -> bool:
    """Allow persisting a vault into config.json only when already inside home, omnibus_home, or allowed roots."""
    allowed = [Path.home().resolve(), omnibus_home().resolve(), *_allowed_roots()]
    return any(resolved_vault == root or resolved_vault.is_relative_to(root) for root in allowed)


def _estimate_raw_kg_bytes() -> int:
    total = 0
    for tier in ("company", "group", "personal"):
        kg_path = resolve_tier_kg_file(tier)
        if kg_path.is_file():
            try:
                total += kg_path.stat().st_size
            except OSError:
                continue
    return total


def resolve_tier_overrides(
    *,
    workspace: str | Path | None = None,
    explicit_tier_dirs: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compile five-tier precedence across workstation tiers and optional workspace .ai/ skills."""
    tier_dirs: dict[str, Path] = {}
    for tier, path in resolve_workstation_tier_dirs().items():
        if path.is_dir():
            tier_dirs[tier] = path

    env_tiers_root = os.environ.get("OMNIBUS_TIERS_DIR", "").strip()
    if env_tiers_root:
        for tier in ("company", "group", "personal"):
            cand = Path(env_tiers_root) / f"{tier}-skills"
            if cand.is_dir():
                tier_dirs.setdefault(tier, cand)

    if explicit_tier_dirs:
        for tier, raw in explicit_tier_dirs.items():
            if tier in TIER_PRECEDENCE and str(raw).strip():
                tier_dirs[tier] = Path(str(raw))

    if workspace and str(workspace).strip():
        ws = Path(str(workspace))
        if (ws / ".ai" / "skills").is_dir():
            tier_dirs["project"] = ws / ".ai" / "skills"
        if (ws / ".ai" / "local" / "skills").is_dir():
            tier_dirs["project_local"] = ws / ".ai" / "local" / "skills"

    candidates = discover_all_sources(tier_dirs)
    by_skill: dict[str, list[dict[str, Any]]] = {}
    for item in candidates:
        by_skill.setdefault(str(item["id"]), []).append(item)

    result = resolve_precedence(candidates)
    resolved_map = result["resolved"]
    blocked = result["blocked_overrides"]

    winning_skills: list[dict[str, Any]] = []
    overrides_applied: list[dict[str, Any]] = []
    locks_active: list[dict[str, Any]] = []

    for skill_id, winner in sorted(resolved_map.items()):
        seen_tiers = [str(c["tier"]) for c in by_skill.get(skill_id, [])]
        win_tier = str(winner["tier"])
        overridden = [t for t in seen_tiers if t != win_tier]
        locked_by = winner.get("locked_by_tier")
        row = {
            "id": skill_id,
            "name": str(winner.get("name") or skill_id),
            "winning_tier": win_tier,
            "description": str(winner.get("description") or ""),
            "overridden_tiers": overridden,
            "locked_by_tier": locked_by,
        }
        winning_skills.append(row)
        if overridden and not locked_by:
            overrides_applied.append({
                "skill_id": skill_id,
                "baseline_tiers": overridden,
                "winning_tier": win_tier,
            })
        if locked_by:
            locks_active.append({"skill_id": skill_id, "locked_by_tier": locked_by})

    return {
        "tiers_scanned": {k: str(v) for k, v in tier_dirs.items()},
        "total_skills": len(winning_skills),
        "overrides_count": len(overrides_applied),
        "locks_count": len(locks_active),
        "blocked_count": len(blocked),
        "winning_skills": winning_skills,
        "overrides_applied": overrides_applied,
        "locks_active": locks_active,
        "blocked_overrides": blocked,
    }


def _format_cli_markdown(tool_name: str, payload: dict[str, Any]) -> str:
    """Render concise Markdown summary for CLI terminals, text-only MCP hosts, and LLM context."""
    if payload.get("ok") is False and payload.get("error"):
        return f"Omnibus error ({tool_name}): {payload['error']}"
    if tool_name == "omnibus_open_inspector":
        tiers = (payload.get("status") or {}).get("tiers") or {}
        ov = payload.get("overrides") or {}
        met = payload.get("metrics") or {}
        ctx = met.get("context_efficiency") or {}
        tier_summary = ", ".join(
            f"{t}: {info.get('nodes', 0)}n/{info.get('edges', 0)}e"
            for t, info in tiers.items()
        )
        return (
            f"## Omnibus Inspector (tab: `{payload.get('tab', 'overrides')}`)\n"
            f"- **Tiers:** {tier_summary}\n"
            f"- **Precedence:** {ov.get('total_skills', 0)} skills, "
            f"{ov.get('overrides_count', 0)} overrides, {ov.get('locks_count', 0)} locked, "
            f"{ov.get('blocked_count', 0)} blocked\n"
            f"- **Context Saved:** {ctx.get('context_bytes_saved', 0)} B "
            f"(~{ctx.get('estimated_tokens_saved', 0)} tokens, {ctx.get('context_reduction_pct', 0.0)}%)"
        )
    if tool_name == "omnibus_metrics":
        return format_metrics_markdown(payload)
    if tool_name == "omnibus_resolve_overrides":
        lines = [
            f"## Omnibus Precedence ({payload['total_skills']} skills, "
            f"{payload['overrides_count']} overrides, {payload['locks_count']} locked)"
        ]
        for ov in payload["overrides_applied"][:10]:
            lines.append(f"- `{ov['skill_id']}`: **{ov['winning_tier']}** overrides {', '.join(ov['baseline_tiers'])}")
        for blk in payload["blocked_overrides"][:10]:
            lines.append(f"- LOCKED `{blk['skill_id']}`: `{blk['locked_tier']}` blocked `{blk['blocked_tier']}` ({blk['reason']})")
        return "\n".join(lines)
    if tool_name == "omnibus_sources":
        return format_sources_markdown(payload)
    if tool_name == "omnibus_queue":
        return format_queue_markdown(payload)
    if tool_name == "omnibus_ask":
        return format_ask_markdown(payload)
    if tool_name == "omnibus_query":
        return format_query_markdown(payload)
    if tool_name == "omnibus_relations":
        if not payload.get("found"):
            return f"No KG node matched `{sanitize_untrusted_text(payload.get('query', ''), max_len=160)}`. [Search in OpsCryer]({payload.get('opscryer_url', '')})"
        focus = payload.get("focus") or {}
        focus_lbl = sanitize_untrusted_text(focus.get("label") or focus.get("id") or "", max_len=160)
        lines = [
            f"## Relations for `{focus_lbl}` (depth={payload.get('depth', 2)}, {payload.get('total_related_nodes', 0)} neighbors)",
            f"- **Delve in OpsCryer:** [Multi-Hop Links]({payload.get('opscryer_url', '')}) | [2D Map]({payload.get('opscryer_map_url', '')})",
        ]
        for hop_key, items in sorted((payload.get("hops") or {}).items()):
            lines.append(f"### Hop {hop_key} ({len(items)})")
            for item in items[:12]:
                rels = ", ".join(sanitize_untrusted_text(r, max_len=64) for r in (item.get("relations") or []))
                item_id = sanitize_untrusted_text(item.get("id", ""), max_len=160)
                item_lbl = sanitize_untrusted_text(item.get("label", ""), max_len=160)
                lines.append(f"- `{item_id}` ({rels}): {item_lbl} ([OpsCryer]({item.get('opscryer_url', '')}))")
        return "\n".join(lines)
    if tool_name == "omnibus_browse_vault":
        if payload.get("excerpt") is not None:
            safe_lbl = sanitize_untrusted_text(payload.get("label", "Note"), max_len=160) or "Note"
            safe_rel = sanitize_untrusted_text(payload.get("relative_path", ""), max_len=240)
            framed_excerpt = frame_untrusted_excerpt(str(payload.get("excerpt", ""))[:400])
            return (
                f"## {safe_lbl} (`{safe_rel}`)\n"
                f"- **Meta:** kind=`{payload.get('kind')}`, domain=`{payload.get('domain')}`, "
                f"rank=`{(payload.get('security_label') or {}).get('rank', 0)}`\n\n"
                f"{framed_excerpt}"
            )
        return (
            f"## Vault Browser: `{payload.get('current_path', '')}`\n"
            f"- **Detected Vaults:** {len(payload.get('vaults') or [])} | "
            f"**Folders:** {payload.get('total_directories', 0)} | "
            f"**Markdown Notes:** {payload.get('total_markdown_files', 0)}"
        )
    if tool_name == "omnibus_route_local":
        return format_route_markdown(payload)
    if tool_name == "omnibus_decide":
        return format_decide_markdown(payload)
    if tool_name == "omnibus_standup":
        return format_standup_markdown(payload)
    if tool_name == "omnibus_ingest":
        return format_ingest_markdown(payload)
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)


class OmnibusMCPServer:
    """In-process and stdio JSON-RPC 2.0 MCP server for Omnibus."""

    def __init__(
        self,
        *,
        data_dir: Path | str | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.ledger = MetricsLedger(resolve_metrics_path(self.data_dir))
        self.clearance: SecurityLabel = clearance if clearance is not None else _resolve_mcp_clearance()
        self.security_mode: str = resolve_security_mode(security_mode)

    def _safe_record_metric(self, event_type: str, **fields: Any) -> None:
        try:
            self.ledger.record(event_type, **fields)
        except OSError:
            pass

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        raw_bytes = 0
        corpus_bytes = 0
        extra_metrics: dict[str, Any] = {}
        ok = True
        try:
            validate_tool_arguments(name, arguments)
            if name == "omnibus_open_inspector":
                tab = str(arguments.get("tab") or "overrides").strip().lower()
                if tab not in _VALID_INSPECTOR_TABS:
                    raise ValueError(f"Unsupported inspector tab '{tab}'.")
                ws = arguments.get("workspace") or os.environ.get("OMNIBUS_WORKSPACE") or ""
                if str(ws).strip():
                    reject_unc_or_device_path(str(ws))
                status = curator_status()
                overrides = resolve_tier_overrides(workspace=ws or None)
                metrics = self.ledger.summarize()
                try:
                    vb = browse_vault_directory()
                except Exception:
                    vb = None
                payload: dict[str, Any] = {
                    "tab": tab,
                    "status": status,
                    "overrides": overrides,
                    "sources": build_inspector_sources_snapshot(),
                    "metrics": metrics,
                    "recent_matches": query_unified_knowledge("", limit=20, clearance=self.clearance).get("matched_nodes", []),
                    "vault_browser": vb,
                }
                extra_metrics = {
                    "overrides_count": overrides["overrides_count"],
                    "locks_count": overrides["locks_count"],
                }
            elif name == "omnibus_status":
                raw_bytes = _estimate_raw_kg_bytes()
                payload = curator_status()
            elif name == "omnibus_query":
                raw_bytes = _estimate_raw_kg_bytes()
                corpus_bytes = estimate_corpus_bytes()
                q = str(arguments.get("query") or "")
                limit = _validate_int_arg(arguments.get("limit"), 8, min_val=1, max_val=50, name="limit")
                safe_url = _validate_opscryer_url(arguments.get("opscryer_url"))
                payload = query_unified_knowledge(q, limit=limit, opscryer_base_url=safe_url, clearance=self.clearance)
            elif name == "omnibus_ask":
                raw_bytes = _estimate_raw_kg_bytes()
                corpus_bytes = estimate_corpus_bytes()
                payload = handle_omnibus_ask(arguments, resolve_overrides_fn=resolve_tier_overrides, clearance=self.clearance)
            elif name == "omnibus_relations":
                raw_bytes = _estimate_raw_kg_bytes()
                corpus_bytes = estimate_corpus_bytes()
                safe_url = _validate_opscryer_url(arguments.get("opscryer_url"))
                payload = traverse_relations(
                    str(arguments.get("node") or ""),
                    depth=_validate_int_arg(arguments.get("depth"), 2, min_val=1, max_val=4, name="depth"),
                    direction=str(arguments.get("direction") or "both"),
                    relation=str(arguments.get("relation") or ""),
                    limit=_validate_int_arg(arguments.get("limit"), 30, min_val=1, max_val=100, name="limit"),
                    opscryer_base_url=safe_url,
                    clearance=self.clearance,
                )
            elif name == "omnibus_resolve_overrides":
                raw_ws = arguments.get("workspace")
                if raw_ws is not None and str(raw_ws).strip():
                    reject_unc_or_device_path(str(raw_ws))
                raw_tier_dirs = arguments.get("tier_dirs")
                if raw_tier_dirs is not None and not isinstance(raw_tier_dirs, dict):
                    raise ValueError("Parameter 'tier_dirs' must be an object mapping tier -> path.")
                if isinstance(raw_tier_dirs, dict):
                    allow_shared_dirs = os.environ.get("OMNIBUS_ALLOW_MCP_TIER_DIRS", "").strip() == "1"
                    for tier_k, tier_v in raw_tier_dirs.items():
                        t_norm = str(tier_k or "").strip().lower()
                        val_str = str(tier_v or "").strip()
                        # Refuse caller-supplied company/group baseline tier_dirs over MCP unless operator opts in.
                        if t_norm in {"company", "group"} and val_str and not allow_shared_dirs:
                            raise PermissionError(
                                f"MCP_TIER_DIRS_OVERRIDE_BLOCKED: Caller-supplied '{t_norm}' tier_dirs override is "
                                "forbidden over MCP (set OMNIBUS_ALLOW_MCP_TIER_DIRS=1 to permit)."
                            )
                        if val_str:
                            reject_unc_or_device_path(val_str)
                payload = resolve_tier_overrides(
                    workspace=raw_ws,
                    explicit_tier_dirs=raw_tier_dirs,
                )
                extra_metrics = {
                    "overrides_count": payload["overrides_count"],
                    "locks_count": payload["locks_count"],
                }
            elif name == "omnibus_add_node":
                _reject_nul_in_value(arguments, field="arguments")
                node_id = _validate_bounded_str(arguments.get("id"), name="id", max_len=160)
                tier = _validate_bounded_str(arguments.get("tier"), name="tier", max_len=32, required=False, default="personal")
                payload = upsert_curated_node(
                    build_curated_node_payload({**arguments, "id": node_id}),
                    tier=tier,
                    clearance=self.clearance,
                    security_mode=self.security_mode,
                )
            elif name == "omnibus_add_edge":
                _reject_nul_in_value(arguments, field="arguments")
                src = _validate_bounded_str(arguments.get("source"), name="source", max_len=160)
                dst = _validate_bounded_str(arguments.get("target"), name="target", max_len=160)
                rel = _validate_bounded_str(arguments.get("relation"), name="relation", max_len=64, required=False, default="depends_on")
                tier = _validate_bounded_str(arguments.get("tier"), name="tier", max_len=32, required=False, default="personal")
                payload = add_curated_edge(src, dst, rel, tier=tier)
            elif name == "omnibus_observe":
                _reject_nul_in_value(arguments, field="arguments")
                subject = _validate_bounded_str(arguments.get("subject"), name="subject", max_len=160)
                symptom = _validate_bounded_str(arguments.get("symptom"), name="symptom", max_len=500)
                resolution = _validate_bounded_str(arguments.get("resolution"), name="resolution", max_len=1000)
                tier = _validate_bounded_str(arguments.get("tier"), name="tier", max_len=32, required=False, default="personal")
                payload = record_jev_observation(subject_id=subject, symptom=symptom, resolution=resolution, tier=tier)
            elif name == "omnibus_harvest_obsidian":
                raw_vault = arguments.get("vault")
                # Require a non-empty vault path string without embedded NUL bytes, UNC shares, or device names.
                if not isinstance(raw_vault, str) or not raw_vault.strip():
                    raise ValueError("Parameter 'vault' must be a non-empty path string.")
                reject_unc_or_device_path(raw_vault.strip())
                vault_path = Path(raw_vault.strip())
                if vault_path.is_symlink() or is_junction_path_compat(vault_path):
                    raise ValueError("Refused symlink or junction Obsidian vault root.")
                resolved_vault = vault_path.resolve(strict=True)
                if not resolved_vault.is_dir() or resolved_vault == resolved_vault.parent:
                    raise ValueError(f"Refused non-directory or filesystem root vault path: '{resolved_vault}'.")
                raw_exclude = arguments.get("exclude")
                if raw_exclude is not None and not isinstance(raw_exclude, list):
                    raise ValueError("Parameter 'exclude' must be an array of directory names.")
                excludes = set(DEFAULT_OBSIDIAN_EXCLUDE_DIRS)
                for ex in raw_exclude or []:
                    if str(ex).strip():
                        excludes.add(str(ex).strip())
                out_path: Path | None = None
                if arguments.get("output"):
                    out_path = _validate_harvest_output_path(arguments["output"])
                persist = _validate_bool_arg(arguments.get("persist"), True, name="persist")
                harvested = harvest_obsidian_vault(resolved_vault, exclude_dirs=excludes)
                persisted_to: str | None = None
                personal_rev: str | None = None
                if out_path is not None:
                    write_json_atomic(out_path, harvested)
                    persisted_to = str(out_path)
                elif persist:
                    saved = merge_obsidian_harvest(harvested)
                    # Only remember vaults already inside home/omnibus_home/allowed roots so browse roots cannot widen.
                    if _is_vault_rememberable(resolved_vault):
                        remember_obsidian_vault(resolved_vault)
                    persisted_to = saved["path"]
                    personal_rev = saved["graph_revision"]
                all_nodes = harvested.get("nodes", [])
                note_nodes = [n for n in all_nodes if str(n.get("id") or "").startswith("obsidian-note:")]
                visible_notes = apply_visibility_filter(note_nodes, self.clearance)
                safe_warnings = _filter_harvest_warnings(
                    harvested.get("warnings", []), note_nodes, visible_notes, self.clearance
                )
                vault_hash = hashlib.sha256(str(resolved_vault).encode("utf-8")).hexdigest()[:12]
                redacted = sum(1 for n in note_nodes if "[REDACTED" in str(n.get("summary") or ""))
                self._safe_record_metric(
                    "obsidian_harvest",
                    vault_hash=vault_hash,
                    notes_indexed=len(note_nodes),
                    edges_indexed=len(harvested.get("edges", [])),
                    secrets_redacted=redacted,
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                )
                payload = {
                    "ok": True,
                    "tier": "personal",
                    "graph_revision": personal_rev or harvested.get("graph_revision"),
                    "persisted_to": persisted_to,
                    "notes_indexed": len(note_nodes),
                    "total_nodes": len(all_nodes),
                    "edges_indexed": len(harvested.get("edges", [])),
                    "secrets_redacted": redacted,
                    "warnings": safe_warnings,
                    "sample_nodes": visible_notes[:15],
                }
            elif name == "omnibus_browse_vault":
                action = str(arguments.get("action") or "browse").strip().lower()
                if action not in _VALID_BROWSE_ACTIONS:
                    raise ValueError(f"Unsupported browse action '{action}'. Choose 'browse' or 'preview'.")
                if action == "preview":
                    payload = preview_vault_markdown(
                        str(arguments.get("path") or ""),
                        vault_root=arguments.get("vault_root"),
                        clearance=self.clearance,
                    )
                else:
                    payload = browse_vault_directory(
                        arguments.get("path"),
                        limit=_validate_int_arg(arguments.get("limit"), 120, min_val=1, max_val=300, name="limit"),
                    )
            elif name == "omnibus_sources":
                payload = handle_omnibus_sources(arguments, data_dir=self.data_dir)
            elif name == "omnibus_queue":
                payload = handle_omnibus_queue(arguments, clearance=self.clearance, security_mode=self.security_mode)
            elif name == "omnibus_ingest":
                payload = handle_omnibus_ingest(arguments, clearance=self.clearance, security_mode=self.security_mode)
            elif name == "omnibus_route_local":
                payload = handle_omnibus_route_local(arguments, clearance=self.clearance)
                raw_bytes = int(payload.get("estimated_cloud_tokens_saved", 0) or 0) * 4
                extra_metrics = build_route_metric_fields(payload)
            elif name == "omnibus_decide":
                payload = handle_omnibus_decide(
                    arguments,
                    clearance=self.clearance,
                    query_fn=lambda q, lim: query_unified_knowledge(q, limit=lim, clearance=self.clearance),
                )
                raw_bytes = int(payload.get("estimated_cloud_tokens_saved", 0) or 0) * 4
                extra_metrics = build_decide_metric_fields(payload)
            elif name == "omnibus_standup":
                payload = handle_omnibus_standup(arguments, data_dir=self.data_dir)
            elif name == "omnibus_metrics":
                payload = self.ledger.summarize()
            else:
                raise KeyError(f"Unknown tool: {name}")
        except Exception as exc:
            ok = False
            payload = {"ok": False, "error": _redact_secrets(str(exc))}

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        text = _format_cli_markdown(name, payload)
        payload_bytes = len(text.encode("utf-8"))
        if name != "omnibus_metrics":
            self._safe_record_metric(
                "mcp_call",
                tool=name,
                ok=ok,
                latency_ms=elapsed_ms,
                raw_bytes=raw_bytes,
                payload_bytes=payload_bytes,
                bytes_avoided=max(0, raw_bytes - payload_bytes) if raw_bytes > 0 else 0,
                corpus_bytes=corpus_bytes,
                corpus_bytes_avoided=max(0, corpus_bytes - payload_bytes) if corpus_bytes > 0 else 0,
                **extra_metrics,
            )
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": payload,
            "isError": not ok,
        }

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = request.get("id") if isinstance(request, dict) else None
        try:
            return self._dispatch_request(request)
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Internal error: {_redact_secrets(str(exc))}"}}

    def _dispatch_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(request, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object."}}
        req_id = request.get("id")
        raw_method = request.get("method")
        if raw_method is not None and not isinstance(raw_method, str):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request: method must be a string."}}
        method = str(raw_method or "")
        raw_params = request.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: expected JSON object."}}
        params = raw_params or {}

        if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
            return None
        if method == "initialize":
            raw_ver = params.get("protocolVersion")
            # Negotiate caller protocolVersion only when strictly YYYY-MM-DD (ASCII); otherwise fall back safely.
            proto_ver = (
                raw_ver
                if isinstance(raw_ver, str) and len(raw_ver) == 10 and _PROTOCOL_VERSION_RE.fullmatch(raw_ver)
                else MCP_PROTOCOL_VERSION
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto_ver,
                    "capabilities": {"tools": {"listChanged": True}, "resources": {"listChanged": True}},
                    "serverInfo": {"name": "omnibus-engine", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
        if method == "tools/call":
            raw_name = params.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: tool name must be a non-empty string."}}
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params: tool arguments must be a JSON object."}}
            return {"jsonrpc": "2.0", "id": req_id, "result": self._call_tool(raw_name, raw_args or {})}
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {
                            "uri": APP_RESOURCE_URI,
                            "name": "Omnibus Inspector",
                            "description": "Interactive tier-override, Knowledge Graph, Obsidian, and metrics view.",
                            "mimeType": APP_MIME_TYPE,
                            "_meta": {"ui": {"prefersBorder": False, "csp": {"connectDomains": [], "resourceDomains": []}}},
                        }
                    ]
                },
            }
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if uri != APP_RESOURCE_URI:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
                }
            try:
                html = load_app_html()
            except OSError as exc:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32603, "message": f"Unable to load UI resource: {exc}"}}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"contents": [{"uri": APP_RESOURCE_URI, "mimeType": APP_MIME_TYPE, "text": html}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_stdio(
    *,
    data_dir: Path | str | None = None,
    stdin_buf: BinaryIO | None = None,
    stdout_buf: BinaryIO | None = None,
    max_bytes: int = MAX_MCP_MESSAGE_BYTES,
) -> int:
    """Run the stdio MCP JSON-RPC loop until EOF, emitting structured JSON-RPC errors on bad frames."""
    server = OmnibusMCPServer(data_dir=data_dir)
    in_stream = stdin_buf if stdin_buf is not None else sys.stdin.buffer
    out_stream = stdout_buf if stdout_buf is not None else sys.stdout.buffer
    while True:
        try:
            msg, framing = _read_message(in_stream, max_bytes=max_bytes)
        except MCPProtocolError as exc:
            err_resp = {"jsonrpc": "2.0", "id": None, "error": {"code": exc.code, "message": str(exc)}}
            _write_message(out_stream, err_resp, exc.framing)
            if exc.fatal:
                return 0
            continue
        if msg is None:
            return 0
        try:
            resp = server.handle_request(msg)
        except Exception as exc:
            resp = {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32603, "message": f"Internal error: {_redact_secrets(str(exc))}"}}
        if resp is not None:
            _write_message(out_stream, resp, framing)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omnibus-mcp", description="Omnibus portable stdio MCP server.")
    parser.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    args = parser.parse_args(argv)
    return serve_stdio(data_dir=args.data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
