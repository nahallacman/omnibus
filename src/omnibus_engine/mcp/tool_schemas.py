# SPDX-License-Identifier: Apache-2.0
"""MCP tool schema catalog and annotations for Omnibus (open MCP + SEP-1865 UI)."""

from __future__ import annotations

from typing import Any

from omnibus_engine.mcp.app_ui import APP_RESOURCE_URI
from omnibus_engine.mcp.ask_tools import ASK_TOOL_DEFINITION
from omnibus_engine.mcp.decide_tools import DECIDE_TOOL_DEFINITION
from omnibus_engine.mcp.ingest_tools import INGEST_TOOL_DEFINITION
from omnibus_engine.mcp.queue_tools import QUEUE_TOOL_DEFINITION
from omnibus_engine.mcp.route_tools import ROUTE_TOOL_DEFINITION
from omnibus_engine.mcp.source_tools import SOURCES_TOOL_DEFINITION
from omnibus_engine.mcp.standup_tools import STANDUP_TOOL_DEFINITION

# Standard SEP-1865 MCP App UI URI + optional progressive host entrypoint hints (ignored by other hosts).
INSPECTOR_META: dict[str, Any] = {
    "ui": {"resourceUri": APP_RESOURCE_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [{"type": "aux_pane", "title": "Omnibus"}, {"type": "global", "title": "Omnibus"}],
    },
}

_READ_ONLY_LOCAL_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

_IDEMPOTENT_LOCAL_WRITE_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

_APPEND_LOCAL_WRITE_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": False,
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
                    "enum": ["overrides", "graph", "sources", "obsidian", "metrics"],
                    "description": "Initial inspector view tab.",
                },
            },
        },
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
        "_meta": INSPECTOR_META,
    },
    {
        "name": "omnibus_status",
        "title": "Omnibus Status",
        "description": "Show Omnibus Knowledge Graph tier counts, graph revisions, and storage status.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
    },
    {
        "name": "omnibus_query",
        "title": "Query Knowledge Graph",
        "description": (
            "Run a bounded keyword or natural-language search across company, group, and personal "
            "Omnibus Knowledge Graphs using System-1 ranked matching."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords or natural-language question."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 8},
                "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL for deep links."},
            },
        },
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
    },
    ASK_TOOL_DEFINITION,
    {
        "name": "omnibus_relations",
        "title": "Explore Knowledge Graph Relations",
        "description": (
            "Traverse N-hop inbound/outbound Knowledge Graph relations around a node across all tiers "
            "and return optional deep links for visual multi-hop exploration."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["node"],
            "properties": {
                "node": {"type": "string", "description": "Node ID or search label to explore."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 4, "default": 2},
                "direction": {"type": "string", "enum": ["both", "inbound", "outbound"], "default": "both"},
                "relation": {"type": "string", "description": "Optional edge relation filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30},
                "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL override."},
            },
        },
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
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
                "tier_dirs": {"type": "object", "description": "Optional explicit map of tier -> directory path."},
            },
        },
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
    },
    {
        "name": "omnibus_add_node",
        "title": "Upsert Knowledge Graph Node",
        "description": "Add or update a node in a Knowledge Graph tier (defaults to local personal tier).",
        "inputSchema": {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "string"},
                "label": {"type": "string"},
                "kind": {"type": "string", "default": "service"},
                "tier": {"type": "string", "enum": ["personal", "group", "company"], "default": "personal"},
                "domain": {"type": "string"},
                "summary": {"type": "string", "default": ""},
                "primary_url": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "control_plane_urls": {"type": "array", "items": {"type": "object"}},
            },
        },
        "annotations": {**_IDEMPOTENT_LOCAL_WRITE_ANNOTATIONS, "destructiveHint": True},
    },
    {
        "name": "omnibus_add_edge",
        "title": "Add Knowledge Graph Edge",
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
        "annotations": dict(_IDEMPOTENT_LOCAL_WRITE_ANNOTATIONS),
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
        "annotations": dict(_APPEND_LOCAL_WRITE_ANNOTATIONS),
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
                "persist": {
                    "type": "boolean",
                    "default": True,
                    "description": "Persist harvested notes into the personal tier (ignored when output is set).",
                },
            },
        },
        "annotations": {**_IDEMPOTENT_LOCAL_WRITE_ANNOTATIONS, "destructiveHint": True},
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
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
    },
    SOURCES_TOOL_DEFINITION,
    QUEUE_TOOL_DEFINITION,
    INGEST_TOOL_DEFINITION,
    ROUTE_TOOL_DEFINITION,
    DECIDE_TOOL_DEFINITION,
    STANDUP_TOOL_DEFINITION,
    {
        "name": "omnibus_metrics",
        "title": "Empirical Proof Scorecard",
        "description": (
            "Return live empirical metrics proving Omnibus value: MCP latency, context bytes/tokens saved "
            "vs. raw KG reads, hook guardrails enforced, overrides resolved, and Obsidian notes indexed."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": dict(_READ_ONLY_LOCAL_ANNOTATIONS),
    },
]
