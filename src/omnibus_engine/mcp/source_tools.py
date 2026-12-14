# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions and handlers for extensible multi-source harvesting."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from omnibus_engine.harvesters.obsidian import _sanitize_primary_url
from omnibus_engine.harvesters.sources import (
    list_harvester_types,
    load_sources_registry,
    register_source,
    remove_source,
    summarize_indexed_corpus,
    sync_sources,
)

_VALID_SOURCE_ACTIONS = frozenset({"list", "types", "add", "remove", "sync"})

SOURCES_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_sources",
    "title": "Manage & Sync Multi-Source Harvesters",
    "description": (
        "List extensible harvester plugins (4-layer Git repos, Obsidian, Markdown docs, Backstage, "
        "K8s, GitLab, and third-party entry points), register/remove data sources, or run Zero-AI sync "
        "into external KG tiers with raw-corpus byte tracking for token-savings metrics."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["list", "types", "add", "remove", "sync"],
                "default": "list",
                "description": "Operation to perform on the extensible source registry.",
            },
            "id": {"type": "string", "description": "Source slug (for add, remove, or targeted sync)."},
            "type": {"type": "string", "description": "Harvester plugin ID (e.g. git_layers, obsidian_vault, git_repo, kubernetes_live, gitlab_direct)."},
            "tier": {"type": "string", "enum": ["company", "group", "personal"], "description": "Target KG tier."},
            "config": {"type": "object", "description": "Source configuration object (paths, URLs, token_env — never raw secrets)."},
            "enabled": {"type": "boolean", "default": True},
        },
    },
}


def estimate_corpus_bytes() -> int:
    """Return total raw source bytes indexed across all registered enabled sources."""
    try:
        return int(summarize_indexed_corpus().get("corpus_bytes_indexed", 0) or 0)
    except OSError:
        return 0


def build_inspector_sources_snapshot() -> dict[str, Any]:
    """Build a compact snapshot of registered sources, corpus totals, and plugin types for the UI."""
    reg = load_sources_registry()
    return {
        "sources": reg["sources"],
        "sources_file": reg["path"],
        "corpus": summarize_indexed_corpus(),
        "types": list_harvester_types(),
    }


def _reject_nul_strings(obj: Any) -> None:
    if isinstance(obj, str) and "\x00" in obj:
        raise ValueError("Source parameters must not contain embedded NUL bytes.")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _reject_nul_strings(k)
            _reject_nul_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            _reject_nul_strings(item)


def handle_omnibus_sources(
    arguments: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Dispatch an ``omnibus_sources`` MCP tool call safely."""
    _reject_nul_strings(arguments)
    action = str(arguments.get("action") or "list").strip().lower()
    if action not in _VALID_SOURCE_ACTIONS:
        raise ValueError(f"Unsupported sources action '{action}'. Choose from {sorted(_VALID_SOURCE_ACTIONS)}.")

    if action == "types":
        types = list_harvester_types()
        return {"ok": True, "action": "types", "count": len(types), "types": types}

    if action == "list":
        snap = build_inspector_sources_snapshot()
        return {"ok": True, "action": "list", **snap}

    if action == "add":
        sid = str(arguments.get("id") or "").strip()
        stype = str(arguments.get("type") or "").strip()
        if not sid or not stype:
            raise ValueError("Action 'add' requires non-empty 'id' and 'type'.")
        raw_cfg = arguments.get("config")
        if raw_cfg is not None and not isinstance(raw_cfg, dict):
            raise ValueError("Parameter 'config' must be a JSON object.")
        res = register_source(
            source_id=sid,
            source_type=stype,
            config=raw_cfg or {},
            tier=str(arguments["tier"]).strip() if arguments.get("tier") else None,
            enabled=bool(arguments.get("enabled", True)),
        )
        return {**res, "action": "add", "corpus": summarize_indexed_corpus()}

    if action == "remove":
        sid = str(arguments.get("id") or "").strip()
        if not sid:
            raise ValueError("Action 'remove' requires non-empty 'id'.")
        res = remove_source(sid)
        return {**res, "action": "remove", "corpus": summarize_indexed_corpus()}

    # action == "sync"
    sid = str(arguments.get("id") or "").strip() or None
    res = sync_sources(source_id=sid, data_dir=data_dir)
    return {**res, "action": "sync"}


def build_curated_node_payload(arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate and construct a curated node dict from ``omnibus_add_node`` arguments."""
    node: dict[str, Any] = {
        "id": str(arguments["id"]),
        "label": str(arguments.get("label") or arguments["id"]),
        "kind": str(arguments.get("kind") or "service"),
        "summary": str(arguments.get("summary") or ""),
    }
    if arguments.get("domain"):
        node["domain"] = str(arguments["domain"]).strip()
    if arguments.get("primary_url"):
        clean_url, warn = _sanitize_primary_url(arguments["primary_url"])
        if warn or not clean_url:
            raise ValueError(f"Invalid primary_url: {warn or 'must be http(s)'}")
        node["primary_url"] = clean_url
    if isinstance(arguments.get("tags"), list):
        node["tags"] = sorted({str(t).strip().lower() for t in arguments["tags"] if str(t).strip()})
    if isinstance(arguments.get("control_plane_urls"), list):
        cp_links: list[dict[str, str]] = []
        for item in arguments["control_plane_urls"]:
            if isinstance(item, dict) and item.get("url"):
                u_clean, u_warn = _sanitize_primary_url(item["url"])
                if u_warn or not u_clean:
                    raise ValueError(f"Invalid control_plane_url: {u_warn or 'must be http(s)'}")
                cp_links.append({
                    "label": str(item.get("label") or u_clean).strip(),
                    "url": u_clean,
                    "system": str(item.get("system") or "web").strip(),
                })
        if cp_links:
            node["control_plane_urls"] = cp_links
    return node


def format_sources_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown output for ``omnibus_sources`` MCP results."""
    action = str(payload.get("action") or "list")
    if action == "types":
        lines = [f"## Extensible Harvester Plugins ({payload.get('count', 0)})"]
        for item in payload.get("types") or []:
            tag = f"{item.get('stage', 'core')}, {'auth' if item.get('requires_auth') else 'zero-auth'}"
            lines.append(f"- `{item.get('plugin_id')}` [{tag}, tier=`{item.get('default_tier')}`]: {item.get('description', '')}")
        return "\n".join(lines)

    if action == "sync":
        corpus = payload.get("corpus") or {}
        lines = [
            f"## Multi-Source Sync Complete ({payload.get('synced_count', 0)} source(s) in {payload.get('elapsed_ms', 0)}ms)",
            f"- **Indexed Corpus:** {corpus.get('files_indexed', 0)} files / {corpus.get('corpus_bytes_indexed', 0)} raw bytes (~{corpus.get('estimated_corpus_tokens', 0)} tokens)",
        ]
        for item in payload.get("results") or []:
            st = item.get("stats") or {}
            lines.append(
                f"- `{item.get('id')}` (`{item.get('type')}` -> `{item.get('tier')}`): **{item.get('status')}** "
                f"({st.get('nodes', 0)} nodes, {st.get('edges', 0)} edges, {st.get('files_scanned', 0)} files, {st.get('source_bytes_scanned', 0)} B)"
            )
        return "\n".join(lines)

    corpus = payload.get("corpus") or {}
    sources = payload.get("sources") or []
    lines = [
        f"## Omnibus Registered Sources ({len(sources)} registered, {corpus.get('sources_synced', 0)} synced)",
        f"- **Raw Corpus Indexed:** {corpus.get('files_indexed', 0)} files / {corpus.get('corpus_bytes_indexed', 0)} B (~{corpus.get('estimated_corpus_tokens', 0)} tokens)",
    ]
    for src in sources:
        st = src.get("last_stats") or {}
        lines.append(
            f"- `{src.get('id')}` (`{src.get('type')}` / `{src.get('tier')}`): status=`{src.get('last_status', 'pending')}`, "
            f"{st.get('nodes', 0)} nodes, {st.get('source_bytes_scanned', 0)} B"
        )
    return "\n".join(lines)
