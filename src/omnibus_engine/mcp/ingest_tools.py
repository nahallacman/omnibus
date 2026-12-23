# SPDX-License-Identifier: Apache-2.0
"""MCP tool definition, strict validator, handler, and receipt formatter for ``omnibus_ingest``."""

from __future__ import annotations

from typing import Any

from omnibus_engine.kg.writer_adapters import (
    VALID_LEVELS,
    WriteRequest,
    ingest_knowledge,
)
from omnibus_engine.mcp.framing import _reject_nul_in_value, _validate_bool_arg, _validate_bounded_str, _validate_int_arg
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import sanitize_untrusted_text

_VALID_INGEST_LEVELS = ["auto", *VALID_LEVELS]
_VALID_INGEST_ADAPTERS = ["auto", "curated_kg", "obsidian_vault", "project_ai", "markdown_docs", "write_queue"]

INGEST_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_ingest",
    "title": "Organize & Ingest Knowledge",
    "description": (
        "Deterministically classify, auto-link, secret-redact, and persist knowledge into the right "
        "tier (personal, group, company, project, project_local) and adapter (curated_kg, obsidian_vault, "
        "project_ai, markdown_docs, write_queue) with automatic write-through sync. Shared company/group "
        "writes safely route through the review queue by default."
    ),
    "inputSchema": {
        "type": "object",
        "required": [],
        "properties": {
            "title": {"type": "string", "default": "", "description": "Short title or entity label (optional when raw_text is provided)."},
            "raw_text": {"type": "string", "default": "", "description": "Unstructured natural-language text for zero-schema or local-model ingestion."},
            "content": {"type": "string", "default": "", "description": "Full Markdown body for notes/runbooks/ADRs."},
            "summary": {"type": "string", "default": "", "description": "Concise 1-2 line summary."},
            "level": {"type": "string", "enum": _VALID_INGEST_LEVELS, "default": "auto"},
            "adapter": {"type": "string", "enum": _VALID_INGEST_ADAPTERS, "default": "auto"},
            "kind": {"type": "string", "default": "note"},
            "domain": {"type": "string", "default": ""},
            "id": {"type": "string", "default": ""},
            "tags": {"type": "array", "items": {"type": "string"}},
            "links": {"type": "array", "items": {"type": "string"}},
            "primary_url": {"type": "string", "default": ""},
            "control_plane_urls": {"type": "array", "items": {"type": "object"}},
            "symptom": {"type": "string", "default": ""},
            "resolution": {"type": "string", "default": ""},
            "workspace": {"type": "string", "default": ""},
            "vault": {"type": "string", "default": ""},
            "docs_path": {"type": "string", "default": ""},
            "source_id": {"type": "string", "default": ""},
            "subfolder": {"type": "string", "default": ""},
            "mls_rank": {"type": "integer", "minimum": 0, "maximum": 100, "default": 0},
            "compartments": {"type": "array", "items": {"type": "string"}},
            "rationale": {"type": "string", "default": ""},
            "proposed_by": {"type": "string", "default": ""},
            "local_llm_url": {"type": "string", "default": "", "description": "Optional loopback or allowlisted private HTTPS/cluster-local LLM endpoint (or 'auto' for OMNIBUS_LOCAL_LLM_URL)."},
            "local_llm_model": {"type": "string", "default": "", "description": "Optional local model name (default: phi4-mini:3.8b)."},
            "auto_sync": {"type": "boolean", "default": True},
            "auto_link": {"type": "boolean", "default": True},
            "dry_run": {"type": "boolean", "default": False},
        },
    },
    "annotations": {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
}


def _opt_str_list(arguments: dict[str, Any], name: str) -> tuple[str, ...]:
    raw = arguments.get(name)
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"Parameter '{name}' must be an array of strings.")
    return tuple(str(item).strip() for item in raw if isinstance(item, str) and str(item).strip())


def handle_omnibus_ingest(
    arguments: dict[str, Any],
    *,
    clearance: SecurityLabel | None = None,
    security_mode: str | None = None,
) -> dict[str, Any]:
    """Validate arguments and dispatch a multi-level knowledge write via ``ingest_knowledge``."""
    _reject_nul_in_value(arguments, field="arguments")
    raw_text = _validate_bounded_str(arguments.get("raw_text"), name="raw_text", max_len=65536, required=False, default="")
    title = _validate_bounded_str(arguments.get("title"), name="title", max_len=160, required=False, default="")
    if not raw_text and not title:
        raise ValueError("Either 'title' or 'raw_text' must be a non-empty string.")
    if raw_text:
        from omnibus_engine.workflows.local_kg_ingest import ingest_from_text

        local_llm_url = _validate_bounded_str(arguments.get("local_llm_url"), name="local_llm_url", max_len=512, required=False, default="")
        local_llm_model = _validate_bounded_str(arguments.get("local_llm_model"), name="local_llm_model", max_len=120, required=False, default="")
        return ingest_from_text(
            raw_text,
            title=title,
            content=_validate_bounded_str(arguments.get("content"), name="content", max_len=65536, required=False, default=""),
            summary=_validate_bounded_str(arguments.get("summary"), name="summary", max_len=500, required=False, default=""),
            level=_validate_bounded_str(arguments.get("level"), name="level", max_len=32, required=False, default="auto"),
            adapter=_validate_bounded_str(arguments.get("adapter"), name="adapter", max_len=64, required=False, default="auto"),
            kind=_validate_bounded_str(arguments.get("kind"), name="kind", max_len=64, required=False, default=""),
            domain=_validate_bounded_str(arguments.get("domain"), name="domain", max_len=64, required=False, default=""),
            tags=_opt_str_list(arguments, "tags"),
            links=_opt_str_list(arguments, "links"),
            primary_url=_validate_bounded_str(arguments.get("primary_url"), name="primary_url", max_len=512, required=False, default=""),
            symptom=_validate_bounded_str(arguments.get("symptom"), name="symptom", max_len=500, required=False, default=""),
            resolution=_validate_bounded_str(arguments.get("resolution"), name="resolution", max_len=1000, required=False, default=""),
            workspace=_validate_bounded_str(arguments.get("workspace"), name="workspace", max_len=512, required=False, default=""),
            vault=_validate_bounded_str(arguments.get("vault"), name="vault", max_len=512, required=False, default=""),
            docs_path=_validate_bounded_str(arguments.get("docs_path"), name="docs_path", max_len=512, required=False, default=""),
            source_id=_validate_bounded_str(arguments.get("source_id"), name="source_id", max_len=64, required=False, default=""),
            subfolder=_validate_bounded_str(arguments.get("subfolder"), name="subfolder", max_len=160, required=False, default=""),
            mls_rank=_validate_int_arg(arguments.get("mls_rank"), 0, min_val=0, max_val=100, name="mls_rank"),
            compartments=_opt_str_list(arguments, "compartments"),
            rationale=_validate_bounded_str(arguments.get("rationale"), name="rationale", max_len=300, required=False, default=""),
            proposed_by=_validate_bounded_str(arguments.get("proposed_by"), name="proposed_by", max_len=80, required=False, default=""),
            auto_sync=_validate_bool_arg(arguments.get("auto_sync"), True, name="auto_sync"),
            auto_link=_validate_bool_arg(arguments.get("auto_link"), True, name="auto_link"),
            dry_run=_validate_bool_arg(arguments.get("dry_run"), False, name="dry_run"),
            local_llm_url=local_llm_url or None,
            local_llm_model=local_llm_model or None,
            clearance=clearance,
            security_mode=security_mode,
        )
    raw_cp = arguments.get("control_plane_urls")
    cp_urls: tuple[dict[str, str], ...] = ()
    if raw_cp is not None:
        if not isinstance(raw_cp, list):
            raise ValueError("Parameter 'control_plane_urls' must be an array of objects.")
        cp_urls = tuple(item for item in raw_cp if isinstance(item, dict))
    req = WriteRequest(
        title=title,
        content=_validate_bounded_str(arguments.get("content"), name="content", max_len=65536, required=False, default=""),
        summary=_validate_bounded_str(arguments.get("summary"), name="summary", max_len=500, required=False, default=""),
        level=_validate_bounded_str(arguments.get("level"), name="level", max_len=32, required=False, default="auto"),
        adapter=_validate_bounded_str(arguments.get("adapter"), name="adapter", max_len=64, required=False, default="auto"),
        kind=_validate_bounded_str(arguments.get("kind"), name="kind", max_len=64, required=False, default="note"),
        domain=_validate_bounded_str(arguments.get("domain"), name="domain", max_len=64, required=False, default=""),
        id=_validate_bounded_str(arguments.get("id"), name="id", max_len=160, required=False, default=""),
        tags=_opt_str_list(arguments, "tags"),
        links=_opt_str_list(arguments, "links"),
        primary_url=_validate_bounded_str(arguments.get("primary_url"), name="primary_url", max_len=512, required=False, default=""),
        control_plane_urls=cp_urls,
        symptom=_validate_bounded_str(arguments.get("symptom"), name="symptom", max_len=500, required=False, default=""),
        resolution=_validate_bounded_str(arguments.get("resolution"), name="resolution", max_len=1000, required=False, default=""),
        workspace=_validate_bounded_str(arguments.get("workspace"), name="workspace", max_len=512, required=False, default=""),
        vault=_validate_bounded_str(arguments.get("vault"), name="vault", max_len=512, required=False, default=""),
        docs_path=_validate_bounded_str(arguments.get("docs_path"), name="docs_path", max_len=512, required=False, default=""),
        source_id=_validate_bounded_str(arguments.get("source_id"), name="source_id", max_len=64, required=False, default=""),
        subfolder=_validate_bounded_str(arguments.get("subfolder"), name="subfolder", max_len=160, required=False, default=""),
        mls_rank=_validate_int_arg(arguments.get("mls_rank"), 0, min_val=0, max_val=100, name="mls_rank"),
        compartments=_opt_str_list(arguments, "compartments"),
        rationale=_validate_bounded_str(arguments.get("rationale"), name="rationale", max_len=300, required=False, default=""),
        proposed_by=_validate_bounded_str(arguments.get("proposed_by"), name="proposed_by", max_len=80, required=False, default=""),
        auto_sync=_validate_bool_arg(arguments.get("auto_sync"), True, name="auto_sync"),
        auto_link=_validate_bool_arg(arguments.get("auto_link"), True, name="auto_link"),
        dry_run=_validate_bool_arg(arguments.get("dry_run"), False, name="dry_run"),
    )
    return ingest_knowledge(req, clearance=clearance, security_mode=security_mode)


def format_ingest_markdown(payload: dict[str, Any]) -> str:
    """Render a compact <= 8-line receipt for ``omnibus_ingest``."""
    ids = ", ".join(sanitize_untrusted_text(i, max_len=96) for i in (payload.get("ids") or [])[:5]) or "n/a"
    linked = ", ".join(sanitize_untrusted_text(i, max_len=80) for i in (payload.get("linked_nodes") or [])[:3]) or "none"
    qid = sanitize_untrusted_text(payload.get("queue_id") or "", max_len=64)
    rev = sanitize_untrusted_text(payload.get("graph_revision") or "n/a", max_len=32)
    extra = f" (queue_id=`{qid}`)" if qid else ""
    dry = " [dry_run]" if payload.get("dry_run") else ""
    return "\n".join([
        f"- `level`: `{payload.get('level', 'personal')}` / `adapter`: `{payload.get('adapter', 'curated_kg')}`{dry}",
        f"- `action`: `{payload.get('action', 'write')}`{extra} (`synced={bool(payload.get('synced'))}`)",
        f"- `location`: `{payload.get('location', 'kg')}` {sanitize_untrusted_text(payload.get('path') or '', max_len=160)}".rstrip(),
        f"- `ids`: {ids}",
        f"- `linked`: {linked}",
        f"- `graph_revision`: `{rev}`",
        f"- `validation`: `{payload.get('validation', 'ok')}`",
    ])


__all__ = ["INGEST_TOOL_DEFINITION", "format_ingest_markdown", "handle_omnibus_ingest"]
