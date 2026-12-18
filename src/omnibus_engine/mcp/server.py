# SPDX-License-Identifier: Apache-2.0
"""Zero-extra-dependency portable stdio MCP server for Omnibus (open MCP + SEP-1865 UI)."""

from __future__ import annotations

import argparse, hashlib, json, os, sys, time
from pathlib import Path
from typing import Any, BinaryIO

from omnibus_engine import __version__
from omnibus_engine.harvesters.obsidian import DEFAULT_OBSIDIAN_EXCLUDE_DIRS, _redact_secrets, harvest_obsidian_vault
from omnibus_engine.harvesters.vault_browser import _allowed_roots, browse_vault_directory, preview_vault_markdown
from omnibus_engine.kg.curator import (
    add_curated_edge, curator_status, merge_obsidian_harvest, query_unified_knowledge,
    record_jev_observation, traverse_relations, upsert_curated_node,
)
from omnibus_engine.mcp.app_ui import APP_MIME_TYPE, APP_RESOURCE_URI, load_app_html
from omnibus_engine.mcp.ask_tools import (
    ASK_TOOL_DEFINITION, _safe_md_url, _wrap_untrusted,
    format_ask_markdown, format_query_markdown, handle_omnibus_ask,
)
from omnibus_engine.mcp.framing import (
    MAX_MCP_HEADER_LINE_BYTES, MAX_MCP_HEADERS, MAX_MCP_MESSAGE_BYTES, MCPProtocolError,
    _read_message, _validate_int_arg, _validate_opscryer_url, _write_message,
)
from omnibus_engine.mcp.metrics import MetricsLedger, resolve_metrics_path
from omnibus_engine.mcp.queue_tools import QUEUE_TOOL_DEFINITION, format_queue_markdown, handle_omnibus_queue
from omnibus_engine.mcp.source_tools import (
    build_curated_node_payload, build_inspector_sources_snapshot, estimate_corpus_bytes,
    format_sources_markdown, handle_omnibus_sources,
)
from omnibus_engine.platform.tier_storage import resolve_tier_kg_file, resolve_workstation_tier_dirs
from omnibus_engine.security.capsules import SessionTaintTracker
from omnibus_engine.security.mls_lattice import SecurityLabel, resolve_mcp_session_clearance
from omnibus_engine.skills.sync import TIER_PRECEDENCE, discover_all_sources, resolve_precedence

MCP_PROTOCOL_VERSION = "2025-03-26"
_VALID_INSPECTOR_TABS = frozenset({"overrides", "graph", "sources", "obsidian", "metrics"})
_VALID_BROWSE_ACTIONS = frozenset({"browse", "preview"})
_READONLY_SOURCES_ACTIONS = frozenset({"list", "types", "status"})
_OVERRIDE_SCOPE_ERR = "OVERRIDE_PATH_OUT_OF_SCOPE: tier_dirs/workspace must stay within registered tiers or the active workspace."

# Standard SEP-1865 MCP App UI URI + optional progressive host entrypoint hints (ignored by other hosts).
_INSPECTOR_META: dict[str, Any] = {
    "ui": {"resourceUri": APP_RESOURCE_URI},
    "com.google.antigravity/ui": {"entrypoints": [{"type": "aux_pane", "title": "Omnibus"}, {"type": "global", "title": "Omnibus"}]},
}

_MCP_SOURCES_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_sources", "title": "Inspect Omnibus Sources",
    "description": (
        "List registered sources, harvester plugin types, or corpus sync status (read-only over MCP). "
        "Adding, removing, or syncing sources requires the local CLI (`omnibus sources add|remove|sync`)."
    ),
    "inputSchema": {"type": "object", "properties": {
        "action": {"type": "string", "enum": ["list", "types", "status"], "default": "list", "description": "Read-only source inspection action: list, types, or status."},
    }},
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "omnibus_open_inspector", "title": "Omnibus Inspector", "_meta": _INSPECTOR_META,
        "description": "Open the Omnibus Inspector across tiers, overrides, Obsidian notes, and empirical metrics. Renders an interactive SEP-1865 MCP App in GUI hosts and concise structured Markdown in CLI hosts.",
        "inputSchema": {"type": "object", "properties": {
            "workspace": {"type": "string", "description": "Optional workspace path to inspect .ai/ overrides."},
            "tab": {"type": "string", "enum": ["overrides", "graph", "sources", "obsidian", "metrics"], "description": "Initial inspector view tab."},
        }},
    },
    {
        "name": "omnibus_status", "title": "Omnibus Status",
        "description": "Show Omnibus Knowledge Graph tier counts, graph revisions, and storage status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "omnibus_query", "title": "Query Knowledge Graph",
        "description": "Run a bounded deterministic zero-LLM keyword and graph search across company, group, and personal Omnibus Knowledge Graphs.",
        "inputSchema": {"type": "object", "properties": {
            "query": {"type": "string", "description": "Search keywords or natural-language question."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 8},
            "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL for deep links."},
        }},
    },
    ASK_TOOL_DEFINITION,
    {
        "name": "omnibus_relations", "title": "Delve Into KG Relations",
        "description": "Traverse N-hop inbound/outbound Knowledge Graph relations around a node across all tiers and return clickable OpsCryer deep links for visual multi-hop exploration.",
        "inputSchema": {"type": "object", "required": ["node"], "properties": {
            "node": {"type": "string", "description": "Node ID or search label to delve into."},
            "depth": {"type": "integer", "minimum": 1, "maximum": 4, "default": 2},
            "direction": {"type": "string", "enum": ["both", "inbound", "outbound"], "default": "both"},
            "relation": {"type": "string", "description": "Optional edge relation filter."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
            "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL override."},
        }},
    },
    {
        "name": "omnibus_resolve_overrides", "title": "Resolve Precedence Overrides",
        "description": "Compile company < group < personal < project .ai/ < project_local skill precedence, showing winning local overrides and any non_overridable baseline locks.",
        "inputSchema": {"type": "object", "properties": {
            "workspace": {"type": "string", "description": "Optional repository root containing .ai/skills."},
            "tier_dirs": {"type": "object", "description": "Optional explicit map of tier -> directory path."},
        }},
    },
    {
        "name": "omnibus_add_node", "title": "Upsert KG Node",
        "description": "Add or update a node in a Knowledge Graph tier. Direct MCP writes are restricted to the local `personal` tier; shared `group`/`company` tiers must use `omnibus_queue(action=\"enqueue\")`.",
        "inputSchema": {"type": "object", "required": ["id"], "properties": {
            "id": {"type": "string"}, "label": {"type": "string"}, "kind": {"type": "string", "default": "service"},
            "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
            "domain": {"type": "string"}, "summary": {"type": "string", "default": ""}, "primary_url": {"type": "string"},
            "tags": {"type": "array", "items": {"type": "string"}}, "control_plane_urls": {"type": "array", "items": {"type": "object"}},
        }},
    },
    {
        "name": "omnibus_add_edge", "title": "Add KG Edge",
        "description": "Add a directed dependency/relationship edge between two Knowledge Graph nodes. Direct MCP writes are restricted to the local `personal` tier; shared `group`/`company` tiers must use `omnibus_queue(action=\"enqueue\")`.",
        "inputSchema": {"type": "object", "required": ["source", "target"], "properties": {
            "source": {"type": "string"}, "target": {"type": "string"}, "relation": {"type": "string", "default": "depends_on"},
            "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
        }},
    },
    {
        "name": "omnibus_observe", "title": "Record Operational Observation",
        "description": "Record a structured operational symptom and resolution into a Knowledge Graph tier. Direct MCP writes are restricted to the local `personal` tier; shared `group`/`company` tiers must use `omnibus_queue(action=\"enqueue\")`.",
        "inputSchema": {"type": "object", "required": ["subject", "symptom", "resolution"], "properties": {
            "subject": {"type": "string"}, "symptom": {"type": "string"}, "resolution": {"type": "string"},
            "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
        }},
    },
    {
        "name": "omnibus_harvest_obsidian", "title": "Harvest Obsidian Vault",
        "description": "Deterministically harvest an already CLI-registered local Obsidian Markdown vault into your `OMNIBUS_HOME` personal tier (YAML frontmatter, wikilinks, tags, MLS labels, automatic secret redaction).",
        "inputSchema": {"type": "object", "required": ["vault"], "properties": {
            "vault": {"type": "string", "description": "Path to a CLI-registered local Obsidian vault directory."},
            "exclude": {"type": "array", "items": {"type": "string"}},
        }},
    },
    {
        "name": "omnibus_browse_vault", "title": "Browse Obsidian Vault & Folders",
        "description": "Browse directories and .md notes or preview a secret-redacted Markdown note (sandboxed read-only to explicitly CLI-registered Obsidian vaults, MLS clearance filtered).",
        "inputSchema": {"type": "object", "properties": {
            "action": {"type": "string", "enum": ["browse", "preview"], "default": "browse"},
            "path": {"type": "string", "description": "Directory path (browse) or .md file path (preview)."},
            "vault_root": {"type": "string", "description": "Optional vault root for preview deep links."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 300, "default": 120},
        }},
    },
    _MCP_SOURCES_TOOL_DEFINITION,
    QUEUE_TOOL_DEFINITION,
    {
        "name": "omnibus_metrics", "title": "Empirical Proof Scorecard",
        "description": "Return live empirical metrics proving Omnibus value: MCP latency, context bytes/tokens saved vs. raw KG reads, hook guardrails enforced, overrides resolved, and Obsidian notes indexed.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _is_within_any(target: Path, bases: list[Path]) -> bool:
    for base in bases:
        try:
            target.relative_to(base)
            return True
        except ValueError:
            continue
    return False


def _resolve_bases(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        try:
            out.append(p.resolve())
        except OSError:
            continue
    return out


def _confine_path(raw_str: str, allowed_bases: list[Path], confine: bool) -> Path:
    if "\x00" in raw_str:
        raise PermissionError(_OVERRIDE_SCOPE_ERR)
    path = Path(raw_str)
    if confine:
        path = path.resolve()
        if not _is_within_any(path, allowed_bases):
            raise PermissionError(_OVERRIDE_SCOPE_ERR)
    return path


def _require_personal_tier(raw_tier: Any) -> str:
    tier = str(raw_tier or "personal").strip().lower()
    if tier != "personal":
        raise PermissionError(
            f"MCP_SHARED_TIER_WRITE_DENIED: Direct MCP writes to '{tier}' are disabled. "
            "Enqueue a proposal with omnibus_queue(action='enqueue', ...) for human CLI review."
        )
    return tier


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
    confine_to_registered: bool = False,
) -> dict[str, Any]:
    """Compile five-tier precedence across workstation tiers and optional workspace .ai/ skills."""
    workstation_dirs = resolve_workstation_tier_dirs()
    tier_dirs: dict[str, Path] = {t: p for t, p in workstation_dirs.items() if p.is_dir()}
    env_tiers_root = os.environ.get("OMNIBUS_TIERS_DIR", "").strip()
    if env_tiers_root:
        for tier in ("company", "group", "personal"):
            cand = Path(env_tiers_root) / f"{tier}-skills"
            if cand.is_dir():
                tier_dirs.setdefault(tier, cand)

    allowed_bases: list[Path] = []
    if confine_to_registered:
        raw_bases = list(workstation_dirs.values())
        if env_tiers_root:
            raw_bases.append(Path(env_tiers_root))
        env_workspace = os.environ.get("OMNIBUS_WORKSPACE", "").strip()
        if env_workspace:
            raw_bases.append(Path(env_workspace))
        try:
            raw_bases.append(Path.cwd())
        except OSError:
            pass
        allowed_bases = _resolve_bases(raw_bases)

    if explicit_tier_dirs:
        for tier, raw in explicit_tier_dirs.items():
            raw_str = str(raw).strip()
            if not raw_str:
                continue
            cand_path = _confine_path(raw_str, allowed_bases, confine_to_registered)
            if tier in TIER_PRECEDENCE:
                tier_dirs[tier] = cand_path

    if workspace and str(workspace).strip():
        ws = _confine_path(str(workspace).strip(), allowed_bases, confine_to_registered)
        if (ws / ".ai" / "skills").is_dir():
            tier_dirs["project"] = ws / ".ai" / "skills"
        if (ws / ".ai" / "local" / "skills").is_dir():
            tier_dirs["project_local"] = ws / ".ai" / "local" / "skills"

    candidates = discover_all_sources(tier_dirs)
    by_skill: dict[str, list[dict[str, Any]]] = {}
    for item in candidates:
        by_skill.setdefault(str(item["id"]), []).append(item)

    result = resolve_precedence(candidates)
    resolved_map, blocked = result["resolved"], result["blocked_overrides"]
    winning_skills: list[dict[str, Any]] = []
    overrides_applied: list[dict[str, Any]] = []
    locks_active: list[dict[str, Any]] = []
    for skill_id, winner in sorted(resolved_map.items()):
        win_tier = str(winner["tier"])
        overridden = [str(c["tier"]) for c in by_skill.get(skill_id, []) if str(c["tier"]) != win_tier]
        locked_by = winner.get("locked_by_tier")
        winning_skills.append({
            "id": skill_id, "name": str(winner.get("name") or skill_id),
            "winning_tier": win_tier, "description": str(winner.get("description") or ""),
            "overridden_tiers": overridden, "locked_by_tier": locked_by,
        })
        if overridden and not locked_by:
            overrides_applied.append({"skill_id": skill_id, "baseline_tiers": overridden, "winning_tier": win_tier})
        if locked_by:
            locks_active.append({"skill_id": skill_id, "locked_by_tier": locked_by})

    return {
        "tiers_scanned": {k: str(v) for k, v in tier_dirs.items()},
        "total_skills": len(winning_skills), "overrides_count": len(overrides_applied),
        "locks_count": len(locks_active), "blocked_count": len(blocked),
        "winning_skills": winning_skills, "overrides_applied": overrides_applied,
        "locks_active": locks_active, "blocked_overrides": blocked,
    }


def _format_cli_markdown(tool_name: str, payload: dict[str, Any]) -> str:
    """Render concise Markdown summary for CLI terminals, text-only MCP hosts, and LLM context."""
    if payload.get("ok") is False and payload.get("error"):
        return f"Omnibus error ({tool_name}): {payload['error']}"
    if tool_name == "omnibus_open_inspector":
        tiers = (payload.get("status") or {}).get("tiers") or {}
        ov = payload.get("overrides") or {}
        ctx = (payload.get("metrics") or {}).get("context_efficiency") or {}
        tier_summary = ", ".join(f"{t}: {i.get('nodes', 0)}n/{i.get('edges', 0)}e" for t, i in tiers.items())
        return (
            f"## Omnibus Inspector (tab: `{payload.get('tab', 'overrides')}`)\n"
            f"- **Tiers:** {tier_summary}\n"
            f"- **Precedence:** {ov.get('total_skills', 0)} skills, {ov.get('overrides_count', 0)} overrides, "
            f"{ov.get('locks_count', 0)} locked, {ov.get('blocked_count', 0)} blocked\n"
            f"- **Context Saved:** {ctx.get('context_bytes_saved', 0)} B "
            f"(~{ctx.get('estimated_tokens_saved', 0)} tokens, {ctx.get('context_reduction_pct', 0.0)}%)"
        )
    if tool_name == "omnibus_metrics":
        mcp, hooks, ctx = payload["mcp"], payload["hooks"], payload["context_efficiency"]
        gov, obs = payload["governance"], payload["obsidian"]
        src_block = (
            f"\n- **vs. Multi-Source Corpus:** {ctx.get('corpus_bytes_saved', 0)} bytes "
            f"(~{ctx.get('estimated_corpus_tokens_saved', 0)} tokens, {ctx.get('corpus_reduction_pct', 0.0)}% saved)"
            if ctx.get("corpus_bytes_total", 0) > 0 else ""
        )
        return (
            "## Omnibus Empirical Proof Scorecard\n"
            f"- **MCP Calls:** {mcp['calls']} (errors: {mcp['errors']}, p50: {mcp['p50_latency_ms']}ms, p95: {mcp['p95_latency_ms']}ms)\n"
            f"- **Hooks:** {hooks['sessions_started']} sessions, {hooks['pre_tool_checks']} PreToolUse checks, "
            f"**{hooks['violations_blocked']} violations blocked** (p50: {hooks['p50_latency_ms']}ms)\n"
            f"- **Context Saved:** {ctx['context_bytes_saved']} bytes (~{ctx['estimated_tokens_saved']} tokens, "
            f"{ctx['context_reduction_pct']}% reduction vs raw KG reads){src_block}\n"
            f"- **Governance:** {gov['overrides_resolved']} local overrides resolved, "
            f"{gov['non_overridable_locks_enforced']} non-overridable locks enforced\n"
            f"- **Obsidian:** {obs['harvests']} harvests, {obs['notes_indexed']} notes, "
            f"{obs['edges_indexed']} wikilink edges, {obs['secrets_redacted']} secrets redacted"
        )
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
            safe_q = _wrap_untrusted(str(payload.get("query") or ""))
            safe_url = _safe_md_url(str(payload.get("opscryer_url") or ""))
            return f"No KG node matched {safe_q}. [Search in OpsCryer]({safe_url})"
        focus = payload.get("focus") or {}
        focus_label = _wrap_untrusted(str(focus.get("label") or focus.get("id") or ""))
        lines = [
            f"## Relations for {focus_label} (depth={payload.get('depth', 2)}, {payload.get('total_related_nodes', 0)} neighbors)",
            f"- **Delve in OpsCryer:** [Multi-Hop Links]({_safe_md_url(str(payload.get('opscryer_url') or ''))}) | "
            f"[2D Map]({_safe_md_url(str(payload.get('opscryer_map_url') or ''))})",
        ]
        for hop_key, items in sorted((payload.get("hops") or {}).items()):
            lines.append(f"### Hop {hop_key} ({len(items)})")
            for item in items[:12]:
                rels = ", ".join(item.get("relations") or [])
                item_label = _wrap_untrusted(str(item.get("label") or ""))
                item_url = _safe_md_url(str(item.get("opscryer_url") or ""))
                lines.append(f"- `{item['id']}` ({rels}): {item_label} ([OpsCryer]({item_url}))")
        return "\n".join(lines)
    if tool_name == "omnibus_browse_vault":
        if payload.get("excerpt") is not None:
            safe_label = _wrap_untrusted(str(payload.get("label") or "Note"))
            safe_excerpt = _wrap_untrusted(str(payload.get("excerpt") or "")[:400])
            return (
                f"## {safe_label} (`{payload.get('relative_path', '')}`)\n"
                f"- **Meta:** kind=`{payload.get('kind')}`, domain=`{payload.get('domain')}`, "
                f"rank=`{(payload.get('security_label') or {}).get('rank', 0)}`\n\n{safe_excerpt}"
            )
        return (
            f"## Vault Browser: `{payload.get('current_path', '')}`\n"
            f"- **Detected Vaults:** {len(payload.get('vaults') or [])} | "
            f"**Folders:** {payload.get('total_directories', 0)} | "
            f"**Markdown Notes:** {payload.get('total_markdown_files', 0)}"
        )
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)


class OmnibusMCPServer:
    """In-process and stdio JSON-RPC 2.0 MCP server for Omnibus."""

    def __init__(
        self, *, data_dir: Path | str | None = None,
        clearance: SecurityLabel | None = None, is_cloud_host: bool = True,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.ledger = MetricsLedger(resolve_metrics_path(self.data_dir))
        raw_cloud = os.environ.get("OMNIBUS_MCP_CLOUD_HOST", "").strip().lower()
        if raw_cloud in {"0", "false", "no", "off"}:
            self.is_cloud_host = False
        elif raw_cloud in {"1", "true", "yes", "on"}:
            self.is_cloud_host = True
        else:
            self.is_cloud_host = bool(is_cloud_host)
        self.clearance = (
            clearance if clearance is not None
            else resolve_mcp_session_clearance(os.environ, is_cloud_host=self.is_cloud_host)
        )
        self.taint_tracker = SessionTaintTracker()

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        raw_bytes = corpus_bytes = 0
        extra_metrics: dict[str, Any] = {}
        ok = True
        try:
            if name == "omnibus_open_inspector":
                tab = str(arguments.get("tab") or "overrides").strip().lower()
                if tab not in _VALID_INSPECTOR_TABS:
                    raise ValueError(f"Unsupported inspector tab '{tab}'.")
                ws = arguments.get("workspace") or os.environ.get("OMNIBUS_WORKSPACE") or ""
                overrides = resolve_tier_overrides(workspace=ws or None, confine_to_registered=True)
                try:
                    vb = browse_vault_directory(clearance=self.clearance)
                except Exception:
                    vb = None
                recent = query_unified_knowledge(
                    "", limit=20, clearance=self.clearance,
                    taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
                ).get("matched_nodes", [])
                payload: dict[str, Any] = {
                    "tab": tab, "status": curator_status(), "overrides": overrides,
                    "sources": build_inspector_sources_snapshot(), "metrics": self.ledger.summarize(),
                    "recent_matches": recent, "vault_browser": vb,
                }
                extra_metrics = {"overrides_count": overrides["overrides_count"], "locks_count": overrides["locks_count"]}
            elif name == "omnibus_status":
                raw_bytes = _estimate_raw_kg_bytes()
                payload = curator_status()
            elif name == "omnibus_query":
                raw_bytes, corpus_bytes = _estimate_raw_kg_bytes(), estimate_corpus_bytes()
                limit = _validate_int_arg(arguments.get("limit"), 8, min_val=1, max_val=50, name="limit")
                safe_url = _validate_opscryer_url(arguments.get("opscryer_url"))
                payload = query_unified_knowledge(
                    str(arguments.get("query") or ""), limit=limit, opscryer_base_url=safe_url,
                    clearance=self.clearance, taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
                )
            elif name == "omnibus_ask":
                raw_bytes, corpus_bytes = _estimate_raw_kg_bytes(), estimate_corpus_bytes()
                payload = handle_omnibus_ask(
                    arguments,
                    resolve_overrides_fn=lambda **kw: resolve_tier_overrides(confine_to_registered=True, **kw),
                    clearance=self.clearance, taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
                )
            elif name == "omnibus_relations":
                raw_bytes, corpus_bytes = _estimate_raw_kg_bytes(), estimate_corpus_bytes()
                payload = traverse_relations(
                    str(arguments.get("node") or ""),
                    depth=_validate_int_arg(arguments.get("depth"), 2, min_val=1, max_val=4, name="depth"),
                    direction=str(arguments.get("direction") or "both"),
                    relation=str(arguments.get("relation") or ""),
                    limit=_validate_int_arg(arguments.get("limit"), 30, min_val=1, max_val=100, name="limit"),
                    opscryer_base_url=_validate_opscryer_url(arguments.get("opscryer_url")),
                    clearance=self.clearance, taint_tracker=self.taint_tracker, is_cloud_host=self.is_cloud_host,
                )
            elif name == "omnibus_resolve_overrides":
                raw_tier_dirs = arguments.get("tier_dirs")
                if raw_tier_dirs is not None and not isinstance(raw_tier_dirs, dict):
                    raise ValueError("Parameter 'tier_dirs' must be an object mapping tier -> path.")
                payload = resolve_tier_overrides(
                    workspace=arguments.get("workspace"), explicit_tier_dirs=raw_tier_dirs, confine_to_registered=True,
                )
                extra_metrics = {"overrides_count": payload["overrides_count"], "locks_count": payload["locks_count"]}
            elif name == "omnibus_add_node":
                tier = _require_personal_tier(arguments.get("tier"))
                payload = upsert_curated_node(build_curated_node_payload(arguments), tier=tier, taint_tracker=self.taint_tracker)
            elif name == "omnibus_add_edge":
                tier = _require_personal_tier(arguments.get("tier"))
                payload = add_curated_edge(
                    str(arguments["source"]), str(arguments["target"]), str(arguments.get("relation") or "depends_on"),
                    tier=tier, taint_tracker=self.taint_tracker,
                )
            elif name == "omnibus_observe":
                tier = _require_personal_tier(arguments.get("tier"))
                payload = record_jev_observation(
                    subject_id=str(arguments["subject"]), symptom=str(arguments["symptom"]),
                    resolution=str(arguments["resolution"]), tier=tier, taint_tracker=self.taint_tracker,
                )
            elif name == "omnibus_harvest_obsidian":
                if arguments.get("output"):
                    raise PermissionError(
                        "MCP_OUTPUT_PATH_DENIED: Arbitrary 'output' paths are disabled over MCP; "
                        "harvests always persist under OMNIBUS_HOME."
                    )
                raw_vault = arguments.get("vault")
                if not isinstance(raw_vault, str) or not raw_vault.strip() or "\x00" in raw_vault:
                    raise ValueError("Parameter 'vault' must be a non-empty path string.")
                vault_path = Path(raw_vault.strip())
                resolved_vault = vault_path.resolve(strict=True)
                if not _is_within_any(resolved_vault, _resolve_bases(_allowed_roots())):
                    raise PermissionError(
                        f"MCP_VAULT_NOT_REGISTERED: Vault '{vault_path}' is not an explicitly registered vault root. "
                        "Register it via CLI first."
                    )
                raw_exclude = arguments.get("exclude")
                if raw_exclude is not None and not isinstance(raw_exclude, list):
                    raise ValueError("Parameter 'exclude' must be an array of directory names.")
                excludes = set(DEFAULT_OBSIDIAN_EXCLUDE_DIRS) | {str(ex).strip() for ex in (raw_exclude or []) if str(ex).strip()}
                harvested = harvest_obsidian_vault(resolved_vault, exclude_dirs=excludes)
                saved = merge_obsidian_harvest(harvested)
                all_nodes = harvested.get("nodes", [])
                note_nodes = [n for n in all_nodes if str(n.get("id") or "").startswith("obsidian-note:")]
                vault_hash = hashlib.sha256(str(resolved_vault).encode("utf-8")).hexdigest()[:12]
                redacted = sum(1 for n in note_nodes if "[REDACTED" in str(n.get("summary") or ""))
                self.ledger.record(
                    "obsidian_harvest", vault_hash=vault_hash, notes_indexed=len(note_nodes),
                    edges_indexed=len(harvested.get("edges", [])), secrets_redacted=redacted,
                    latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
                )
                payload = {
                    "ok": True, "tier": "personal",
                    "graph_revision": saved["graph_revision"] or harvested.get("graph_revision"),
                    "persisted_to": saved["path"], "notes_indexed": len(note_nodes),
                    "total_nodes": len(all_nodes), "edges_indexed": len(harvested.get("edges", [])),
                    "secrets_redacted": redacted, "warnings": harvested.get("warnings", []),
                    "sample_nodes": note_nodes[:15],
                }
            elif name == "omnibus_browse_vault":
                action = str(arguments.get("action") or "browse").strip().lower()
                if action not in _VALID_BROWSE_ACTIONS:
                    raise ValueError(f"Unsupported browse action '{action}'. Choose 'browse' or 'preview'.")
                if action == "preview":
                    payload = preview_vault_markdown(
                        str(arguments.get("path") or ""), vault_root=arguments.get("vault_root"), clearance=self.clearance,
                    )
                else:
                    payload = browse_vault_directory(
                        arguments.get("path"),
                        limit=_validate_int_arg(arguments.get("limit"), 120, min_val=1, max_val=300, name="limit"),
                        clearance=self.clearance,
                    )
            elif name == "omnibus_sources":
                action = str(arguments.get("action") or "list").strip().lower()
                if action not in _READONLY_SOURCES_ACTIONS:
                    raise PermissionError(
                        f"MCP_SOURCES_MUTATION_DENIED: Source action '{action}' requires human CLI execution. "
                        f"Run `omnibus sources {action}` from your terminal."
                    )
                if action == "status":
                    payload = {**handle_omnibus_sources({**arguments, "action": "list"}, data_dir=self.data_dir), "action": "status"}
                else:
                    payload = handle_omnibus_sources({**arguments, "action": action}, data_dir=self.data_dir)
            elif name == "omnibus_queue":
                payload = handle_omnibus_queue(arguments)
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
            self.ledger.record(
                "mcp_call", tool=name, ok=ok, latency_ms=elapsed_ms,
                raw_bytes=raw_bytes, payload_bytes=payload_bytes,
                bytes_avoided=max(0, raw_bytes - payload_bytes) if raw_bytes > 0 else 0,
                corpus_bytes=corpus_bytes,
                corpus_bytes_avoided=max(0, corpus_bytes - payload_bytes) if corpus_bytes > 0 else 0,
                **extra_metrics,
            )
        return {"content": [{"type": "text", "text": text}], "structuredContent": payload, "isError": not ok}

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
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
            return {"jsonrpc": "2.0", "id": req_id, "result": {
                "protocolVersion": str(params.get("protocolVersion") or MCP_PROTOCOL_VERSION),
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": "omnibus-engine", "version": __version__},
            }}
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
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{
                "uri": APP_RESOURCE_URI, "name": "Omnibus Inspector",
                "description": "Interactive tier-override, Knowledge Graph, Obsidian, and metrics view.",
                "mimeType": APP_MIME_TYPE, "_meta": {"ui": {"prefersBorder": False}},
            }]}}
        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if uri != APP_RESOURCE_URI:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"}}
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [
                {"uri": APP_RESOURCE_URI, "mimeType": APP_MIME_TYPE, "text": load_app_html()},
            ]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio(
    *, data_dir: Path | str | None = None, stdin_buf: BinaryIO | None = None,
    stdout_buf: BinaryIO | None = None, max_bytes: int = MAX_MCP_MESSAGE_BYTES,
) -> int:
    """Run the stdio MCP JSON-RPC loop until EOF, emitting structured JSON-RPC errors on bad frames."""
    server = OmnibusMCPServer(data_dir=data_dir)
    in_stream = stdin_buf if stdin_buf is not None else sys.stdin.buffer
    out_stream = stdout_buf if stdout_buf is not None else sys.stdout.buffer
    while True:
        try:
            msg, framing = _read_message(in_stream, max_bytes=max_bytes)
        except MCPProtocolError as exc:
            _write_message(out_stream, {"jsonrpc": "2.0", "id": None, "error": {"code": exc.code, "message": str(exc)}}, exc.framing)
            if exc.fatal:
                return 0
            continue
        if msg is None:
            return 0
        resp = server.handle_request(msg)
        if resp is not None:
            _write_message(out_stream, resp, framing)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omnibus-mcp", description="Omnibus portable stdio MCP server.")
    parser.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    return serve_stdio(data_dir=parser.parse_args(argv).data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
