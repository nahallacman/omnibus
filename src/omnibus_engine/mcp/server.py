# SPDX-License-Identifier: Apache-2.0
"""Zero-extra-dependency portable stdio MCP server for Omnibus (open MCP + SEP-1865 UI)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, BinaryIO

from omnibus_engine import __version__
from omnibus_engine.harvesters.obsidian import DEFAULT_OBSIDIAN_EXCLUDE_DIRS, harvest_obsidian_vault
from omnibus_engine.harvesters.vault_browser import browse_vault_directory, preview_vault_markdown, remember_obsidian_vault
from omnibus_engine.kg.curator import (
    add_curated_edge, curator_status, merge_obsidian_harvest, query_unified_knowledge,
    record_jev_observation, traverse_relations, upsert_curated_node,
)
from omnibus_engine.mcp.app_ui import APP_MIME_TYPE, APP_RESOURCE_URI, load_app_html
from omnibus_engine.mcp.metrics import MetricsLedger, resolve_metrics_path
from omnibus_engine.platform.tier_storage import resolve_tier_kg_file, resolve_workstation_tier_dirs
from omnibus_engine.skills.sync import TIER_PRECEDENCE, discover_all_sources, resolve_precedence
from omnibus_engine.store.factory import write_json_atomic

MCP_PROTOCOL_VERSION = "2025-03-26"

# Standard SEP-1865 MCP App UI URI + optional progressive host entrypoint hints (ignored by other hosts).
_INSPECTOR_META: dict[str, Any] = {
    "ui": {"resourceUri": APP_RESOURCE_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [{"type": "aux_pane", "title": "Omnibus"}, {"type": "global", "title": "Omnibus"}],
    },
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "omnibus_open_inspector",
        "title": "Omnibus Inspector",
        "description": (
            "Open the Omnibus Inspector across tiers, overrides, Obsidian notes, and empirical metrics. "
            "Renders an interactive SEP-1865 MCP App in GUI hosts and concise structured Markdown in CLI hosts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Optional workspace path to inspect .ai/ overrides."},
                "tab": {
                    "type": "string",
                    "enum": ["overrides", "graph", "obsidian", "metrics"],
                    "description": "Initial inspector view tab.",
                },
            },
        },
        "_meta": _INSPECTOR_META,
    },
    {
        "name": "omnibus_status",
        "title": "Omnibus Status",
        "description": "Show Omnibus Knowledge Graph tier counts, graph revisions, and storage status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "omnibus_query",
        "title": "Query Knowledge Graph",
        "description": "Run a bounded search across company, group, and personal Omnibus Knowledge Graphs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 8},
                "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL for deep links."},
            },
        },
    },
    {
        "name": "omnibus_relations",
        "title": "Delve Into KG Relations",
        "description": (
            "Traverse N-hop inbound/outbound Knowledge Graph relations around a node across all tiers "
            "and return clickable OpsCryer deep links for visual multi-hop exploration."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["node"],
            "properties": {
                "node": {"type": "string", "description": "Node ID or search label to delve into."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 4, "default": 2},
                "direction": {"type": "string", "enum": ["both", "inbound", "outbound"], "default": "both"},
                "relation": {"type": "string", "description": "Optional edge relation filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
                "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL override."},
            },
        },
    },
    {
        "name": "omnibus_resolve_overrides",
        "title": "Resolve Precedence Overrides",
        "description": (
            "Compile company < group < personal < project .ai/ < project_local skill precedence, "
            "showing winning local overrides and any non_overridable baseline locks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Optional repository root containing .ai/skills."},
                "tier_dirs": {
                    "type": "object",
                    "description": "Optional explicit map of tier -> directory path.",
                },
            },
        },
    },
    {
        "name": "omnibus_add_node",
        "title": "Upsert KG Node",
        "description": "Add or update a node in a Knowledge Graph tier (defaults to local personal tier).",
        "inputSchema": {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "string"},
                "label": {"type": "string"},
                "kind": {"type": "string", "default": "service"},
                "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
                "summary": {"type": "string", "default": ""},
            },
        },
    },
    {
        "name": "omnibus_add_edge",
        "title": "Add KG Edge",
        "description": "Add a directed dependency/relationship edge between two Knowledge Graph nodes.",
        "inputSchema": {
            "type": "object",
            "required": ["source", "target"],
            "properties": {
                "source": {"type": "string"},
                "target": {"type": "string"},
                "relation": {"type": "string", "default": "depends_on"},
                "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
            },
        },
    },
    {
        "name": "omnibus_observe",
        "title": "Record Operational Observation",
        "description": "Record a structured operational symptom and resolution into a Knowledge Graph tier.",
        "inputSchema": {
            "type": "object",
            "required": ["subject", "symptom", "resolution"],
            "properties": {
                "subject": {"type": "string"},
                "symptom": {"type": "string"},
                "resolution": {"type": "string"},
                "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
            },
        },
    },
    {
        "name": "omnibus_harvest_obsidian",
        "title": "Harvest Obsidian Vault",
        "description": (
            "Deterministically harvest a local Obsidian Markdown vault into your personal Omnibus tier "
            "(YAML frontmatter, wikilinks, tags, MLS labels, automatic secret redaction)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["vault"],
            "properties": {
                "vault": {"type": "string", "description": "Path to local Obsidian vault directory."},
                "output": {"type": "string", "description": "Optional JSON output path."},
                "exclude": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "omnibus_browse_vault",
        "title": "Browse Obsidian Vault & Folders",
        "description": (
            "Auto-discover local Obsidian vaults, browse directories and .md notes inside your home/vaults "
            "(sandboxed read-only, excludes binaries/keys), or preview a secret-redacted Markdown note."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["browse", "preview"], "default": "browse"},
                "path": {"type": "string", "description": "Directory path (browse) or .md file path (preview)."},
                "vault_root": {"type": "string", "description": "Optional vault root for preview deep links."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 300, "default": 120},
            },
        },
    },
    {
        "name": "omnibus_metrics",
        "title": "Empirical Proof Scorecard",
        "description": (
            "Return live empirical metrics proving Omnibus value: MCP latency, context bytes/tokens saved "
            "vs. raw KG reads, hook guardrails enforced, overrides resolved, and Obsidian notes indexed."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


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
        mcp = payload["mcp"]
        hooks = payload["hooks"]
        ctx = payload["context_efficiency"]
        gov = payload["governance"]
        obs = payload["obsidian"]
        return (
            "## Omnibus Empirical Proof Scorecard\n"
            f"- **MCP Calls:** {mcp['calls']} (errors: {mcp['errors']}, p50: {mcp['p50_latency_ms']}ms, p95: {mcp['p95_latency_ms']}ms)\n"
            f"- **Hooks:** {hooks['sessions_started']} sessions, {hooks['pre_tool_checks']} PreToolUse checks, "
            f"**{hooks['violations_blocked']} violations blocked** (p50: {hooks['p50_latency_ms']}ms)\n"
            f"- **Context Saved:** {ctx['context_bytes_saved']} bytes (~{ctx['estimated_tokens_saved']} tokens, "
            f"{ctx['context_reduction_pct']}% reduction vs raw KG reads)\n"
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
    if tool_name == "omnibus_query":
        matches = payload.get("matched_nodes") or payload.get("matches") or []
        lines = [f"Found {len(matches)} match(es) for `{payload.get('query', '')}`:"]
        for m in matches[:10]:
            link = f" ([OpsCryer]({m['opscryer_url']}))" if m.get("opscryer_url") else ""
            lines.append(f"- `{m.get('id')}` [{m.get('tier', 'personal')}/{m.get('kind', 'node')}]: {m.get('label', '')}{link} — {m.get('summary', '')}")
        return "\n".join(lines)
    if tool_name == "omnibus_relations":
        if not payload.get("found"):
            return f"No KG node matched `{payload.get('query', '')}`. [Search in OpsCryer]({payload.get('opscryer_url', '')})"
        focus = payload.get("focus") or {}
        lines = [
            f"## Relations for `{focus.get('label') or focus.get('id')}` (depth={payload.get('depth', 2)}, {payload.get('total_related_nodes', 0)} neighbors)",
            f"- **Delve in OpsCryer:** [Multi-Hop Links]({payload.get('opscryer_url', '')}) | [2D Map]({payload.get('opscryer_map_url', '')})",
        ]
        for hop_key, items in sorted((payload.get("hops") or {}).items()):
            lines.append(f"### Hop {hop_key} ({len(items)})")
            for item in items[:12]:
                rels = ", ".join(item.get("relations") or [])
                lines.append(f"- `{item['id']}` ({rels}): {item.get('label', '')} ([OpsCryer]({item.get('opscryer_url', '')}))")
        return "\n".join(lines)
    if tool_name == "omnibus_browse_vault":
        if payload.get("excerpt") is not None:
            return (
                f"## {payload.get('label', 'Note')} (`{payload.get('relative_path', '')}`)\n"
                f"- **Meta:** kind=`{payload.get('kind')}`, domain=`{payload.get('domain')}`, "
                f"rank=`{(payload.get('security_label') or {}).get('rank', 0)}`\n\n"
                f"{payload.get('excerpt', '')[:400]}"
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

    def __init__(self, *, data_dir: Path | str | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.ledger = MetricsLedger(resolve_metrics_path(self.data_dir))

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        started = time.perf_counter()
        raw_bytes = 0
        extra_metrics: dict[str, Any] = {}
        ok = True
        try:
            if name == "omnibus_open_inspector":
                ws = arguments.get("workspace") or os.environ.get("OMNIBUS_WORKSPACE") or ""
                status = curator_status()
                overrides = resolve_tier_overrides(workspace=ws or None)
                metrics = self.ledger.summarize()
                try:
                    vb = browse_vault_directory()
                except Exception:
                    vb = None
                payload: dict[str, Any] = {
                    "tab": str(arguments.get("tab") or "overrides"),
                    "status": status,
                    "overrides": overrides,
                    "metrics": metrics,
                    "recent_matches": query_unified_knowledge("", limit=20).get("matched_nodes", []),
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
                q = str(arguments.get("query") or "")
                limit = max(1, min(50, int(arguments.get("limit") or 8)))
                payload = query_unified_knowledge(q, limit=limit, opscryer_base_url=arguments.get("opscryer_url"))
            elif name == "omnibus_relations":
                raw_bytes = _estimate_raw_kg_bytes()
                payload = traverse_relations(
                    str(arguments.get("node") or ""),
                    depth=int(arguments.get("depth") or 2),
                    direction=str(arguments.get("direction") or "both"),
                    relation=str(arguments.get("relation") or ""),
                    limit=max(1, min(100, int(arguments.get("limit") or 30))),
                    opscryer_base_url=arguments.get("opscryer_url"),
                )
            elif name == "omnibus_resolve_overrides":
                payload = resolve_tier_overrides(
                    workspace=arguments.get("workspace"),
                    explicit_tier_dirs=arguments.get("tier_dirs"),
                )
                extra_metrics = {
                    "overrides_count": payload["overrides_count"],
                    "locks_count": payload["locks_count"],
                }
            elif name == "omnibus_add_node":
                tier = str(arguments.get("tier") or "personal")
                node = {
                    "id": str(arguments["id"]),
                    "label": str(arguments.get("label") or arguments["id"]),
                    "kind": str(arguments.get("kind") or "service"),
                    "summary": str(arguments.get("summary") or ""),
                }
                payload = upsert_curated_node(node, tier=tier)
            elif name == "omnibus_add_edge":
                payload = add_curated_edge(
                    str(arguments["source"]),
                    str(arguments["target"]),
                    str(arguments.get("relation") or "depends_on"),
                    tier=str(arguments.get("tier") or "personal"),
                )
            elif name == "omnibus_observe":
                payload = record_jev_observation(
                    subject_id=str(arguments["subject"]),
                    symptom=str(arguments["symptom"]),
                    resolution=str(arguments["resolution"]),
                    tier=str(arguments.get("tier") or "personal"),
                )
            elif name == "omnibus_harvest_obsidian":
                vault_path = Path(str(arguments["vault"]))
                excludes = set(DEFAULT_OBSIDIAN_EXCLUDE_DIRS)
                for ex in arguments.get("exclude") or []:
                    if str(ex).strip():
                        excludes.add(str(ex).strip())
                harvested = harvest_obsidian_vault(vault_path, exclude_dirs=excludes)
                persisted_to: str | None = None
                personal_rev: str | None = None
                if arguments.get("output"):
                    out_path = Path(str(arguments["output"]))
                    write_json_atomic(out_path, harvested)
                    persisted_to = str(out_path)
                elif arguments.get("persist", True):
                    saved = merge_obsidian_harvest(harvested)
                    remember_obsidian_vault(vault_path)
                    persisted_to = saved["path"]
                    personal_rev = saved["graph_revision"]
                all_nodes = harvested.get("nodes", [])
                note_nodes = [n for n in all_nodes if str(n.get("id") or "").startswith("obsidian-note:")]
                vault_hash = hashlib.sha256(str(vault_path.resolve()).encode("utf-8")).hexdigest()[:12]
                redacted = sum(
                    1
                    for n in note_nodes
                    if "[REDACTED" in str(n.get("summary") or "")
                )
                self.ledger.record(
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
                    "warnings": harvested.get("warnings", []),
                    "sample_nodes": note_nodes[:15],
                }
            elif name == "omnibus_browse_vault":
                action = str(arguments.get("action") or "browse").strip().lower()
                if action == "preview":
                    payload = preview_vault_markdown(
                        str(arguments.get("path") or ""),
                        vault_root=arguments.get("vault_root"),
                    )
                else:
                    payload = browse_vault_directory(
                        arguments.get("path"),
                        limit=max(1, min(300, int(arguments.get("limit") or 120))),
                    )
            elif name == "omnibus_metrics":
                payload = self.ledger.summarize()
            else:
                raise KeyError(f"Unknown tool: {name}")
        except Exception as exc:
            ok = False
            payload = {"ok": False, "error": str(exc)}

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        text = _format_cli_markdown(name, payload)
        payload_bytes = len(text.encode("utf-8"))
        if name != "omnibus_metrics":
            self.ledger.record(
                "mcp_call",
                tool=name,
                ok=ok,
                latency_ms=elapsed_ms,
                raw_bytes=raw_bytes,
                payload_bytes=payload_bytes,
                bytes_avoided=max(0, raw_bytes - payload_bytes) if raw_bytes > 0 else 0,
                **extra_metrics,
            )
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": payload,
            "isError": not ok,
        }

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") if isinstance(request.get("params"), dict) else {}

        if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": str(params.get("protocolVersion") or MCP_PROTOCOL_VERSION),
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "omnibus-engine", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            return {"jsonrpc": "2.0", "id": req_id, "result": self._call_tool(tool_name, tool_args)}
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
                            "_meta": {"ui": {"prefersBorder": False}},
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
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {
                            "uri": APP_RESOURCE_URI,
                            "mimeType": APP_MIME_TYPE,
                            "text": load_app_html(),
                        }
                    ]
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read either a newline-delimited or Content-Length framed JSON-RPC message."""
    while True:
        first = stream.readline()
        if not first:
            return None, "jsonl"
        stripped = first.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            return json.loads(stripped.decode("utf-8")), "jsonl"
        # Content-Length header framing.
        headers: dict[str, str] = {}
        line = first
        while line and line.strip():
            decoded = line.decode("ascii", errors="replace")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            line = stream.readline()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            return None, "lsp"
        body = stream.read(length)
        if not body:
            return None, "lsp"
        return json.loads(body.decode("utf-8")), "lsp"


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(*, data_dir: Path | str | None = None) -> int:
    """Run the stdio MCP JSON-RPC loop until EOF."""
    server = OmnibusMCPServer(data_dir=data_dir)
    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer
    while True:
        msg, framing = _read_message(stdin_buf)
        if msg is None:
            return 0
        resp = server.handle_request(msg)
        if resp is not None:
            _write_message(stdout_buf, resp, framing)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omnibus-mcp", description="Omnibus portable stdio MCP server.")
    parser.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    args = parser.parse_args(argv)
    return serve_stdio(data_dir=args.data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
