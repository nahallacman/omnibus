# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions and handlers for extensible multi-source harvesting."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from omnibus_engine.harvesters.obsidian import _sanitize_primary_url
from omnibus_engine.harvesters.sources import (
    _validate_source_config_no_secrets,
    list_harvester_types,
    load_sources_registry,
    register_source,
    remove_source,
    summarize_indexed_corpus,
    sync_sources,
)
from omnibus_engine.mcp.framing import _validate_bool_arg
from omnibus_engine.security.path_and_dlp_guards import sanitize_untrusted_text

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
            "if_changed": {"type": "boolean", "default": False, "description": "Only sync sources whose fingerprint changed since last run (action='sync')."},
        },
    },
    "annotations": {
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": True,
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
        _validate_source_config_no_secrets(raw_cfg or {})
        enabled = _validate_bool_arg(arguments.get("enabled"), True, name="enabled")
        res = register_source(
            source_id=sid,
            source_type=stype,
            config=raw_cfg or {},
            tier=str(arguments["tier"]).strip() if arguments.get("tier") else None,
            enabled=enabled,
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
    if_changed = _validate_bool_arg(arguments.get("if_changed"), False, name="if_changed")
    if if_changed:
        from omnibus_engine.harvesters.continuous_sync import sync_sources_if_changed

        res = sync_sources_if_changed(source_id=sid, data_dir=data_dir)
    else:
        res = sync_sources(source_id=sid, data_dir=data_dir)
    return {**res, "action": "sync"}


def build_curated_node_payload(arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate and construct a curated node dict from ``omnibus_add_node`` arguments."""
    node: dict[str, Any] = {
        "id": str(arguments["id"]),
        "label": sanitize_untrusted_text(arguments.get("label") or arguments["id"], max_len=160) or str(arguments["id"]),
        "kind": str(arguments.get("kind") or "service"),
        "summary": sanitize_untrusted_text(arguments.get("summary") or "", max_len=240),
    }
    if arguments.get("domain"):
        node["domain"] = str(arguments["domain"]).strip()
    if arguments.get("primary_url"):
        clean_url, warn = _sanitize_primary_url(arguments["primary_url"])
        if warn or not clean_url:
            raise ValueError(f"Invalid primary_url: {warn or 'must be http(s)'}")
        node["primary_url"] = clean_url
    if isinstance(arguments.get("tags"), list):
        node["tags"] = sorted({
            cleaned
            for t in arguments["tags"]
            if (cleaned := sanitize_untrusted_text(str(t).lower(), max_len=64))
        })[:32]
    if isinstance(arguments.get("control_plane_urls"), list):
        cp_links: list[dict[str, str]] = []
        for item in arguments["control_plane_urls"]:
            if isinstance(item, dict) and item.get("url"):
                u_clean, u_warn = _sanitize_primary_url(item["url"])
                if u_warn or not u_clean:
                    raise ValueError(f"Invalid control_plane_url: {u_warn or 'must be http(s)'}")
                cp_links.append({
                    "label": sanitize_untrusted_text(item.get("label") or u_clean, max_len=160) or u_clean,
                    "url": u_clean,
                    "system": sanitize_untrusted_text(item.get("system") or "web", max_len=64) or "web",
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
        if "skipped_count" in payload:
            lines = [
                f"## Multi-Source Sync Complete ({payload.get('synced_count', 0)} synced, {payload.get('skipped_count', 0)} unchanged in {payload.get('elapsed_ms', 0)}ms)",
            ]
        else:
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
