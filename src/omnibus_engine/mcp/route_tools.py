# SPDX-License-Identifier: Apache-2.0
"""MCP tool definition, dispatch handler, and Markdown formatter for ``omnibus_route_local``."""

from __future__ import annotations

from typing import Any

from omnibus_engine.mcp.framing import _validate_bool_arg
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import frame_untrusted_excerpt, sanitize_untrusted_text
from omnibus_engine.workflows.local_action_executors import _MAX_LOG_TAIL_BYTES
from omnibus_engine.workflows.local_action_router import (
    ALLOWED_ACTION_IDS,
    route_local_action,
)

ROUTE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_route_local",
    "title": "Air-Gapped System-1 Local Action Router",
    "description": (
        "Route routine engineering checks (git status, fast-forward git pull, recent commits, "
        "CI pipeline status, failed CI job log summary, Omnibus KG Q&A, or Omnibus KG ingestion (allow_mutating=True)) through the "
        "deterministic Stage-0 decision tree (0 LLM tokens) and optional strictly-loopback "
        "local small LLM (127.0.0.1 Ollama / llama-server) using a hardcoded parameterized "
        "allowlist. Fails closed and escalates to System-2 for complex or unsafe requests."
    ),
    "inputSchema": {
        "type": "object",
        "required": ["request"],
        "properties": {
            "request": {
                "type": "string",
                "description": "Natural-language routine task (e.g. 'check git status', 'did pipeline finish?', 'pull latest').",
            },
            "repo_path": {
                "type": "string",
                "description": (
                    "Optional repository path (must sit inside operator-configured "
                    "OMNIBUS_ROUTER_ALLOWED_REPOS, or the current working directory by default)."
                ),
            },
            "allow_mutating": {
                "type": "boolean",
                "default": False,
                "description": "Explicit opt-in required before executing mutating allowlisted actions such as git_pull_ff.",
            },
            "dry_run": {
                "type": "boolean",
                "default": False,
                "description": "Preview routed action without executing.",
            },
            "local_llm_url": {
                "type": "string",
                "description": "Optional strictly-loopback local LLM endpoint (http://127.0.0.1:11434 or http://127.0.0.1:8081/v1).",
            },
            "local_llm_model": {
                "type": "string",
                "description": "Optional local model name (default: phi4-mini:3.8b).",
            },
            "project_id": {"type": "string", "description": "Optional CI project slug/ID."},
            "branch": {"type": "string", "description": "Optional CI branch/ref name."},
            "log_text": {"type": "string", "description": "Optional failed CI job log tail for local DLP-safe compression."},
        },
    },
    "annotations": {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": True,
    },
}


def handle_omnibus_route_local(
    arguments: dict[str, Any],
    *,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """Validate MCP arguments and execute ``route_local_action`` cleanly."""
    raw_req = arguments.get("request")
    if not isinstance(raw_req, str) or not raw_req.strip():
        raise ValueError("Parameter 'request' must be a non-empty string.")
    raw_repo = arguments.get("repo_path")
    if raw_repo is not None and not isinstance(raw_repo, str):
        raise ValueError("Parameter 'repo_path' must be a string directory path.")
    allow_mutating = _validate_bool_arg(arguments.get("allow_mutating"), False, name="allow_mutating")
    dry_run = _validate_bool_arg(arguments.get("dry_run"), False, name="dry_run")
    raw_log = arguments.get("log_text")
    capped_log: str | None = None
    if raw_log is not None:
        if not isinstance(raw_log, str):
            raise ValueError("Parameter 'log_text' must be a string.")
        log_bytes = raw_log.encode("utf-8", errors="replace")
        if len(log_bytes) > _MAX_LOG_TAIL_BYTES:
            capped_log = log_bytes[-_MAX_LOG_TAIL_BYTES:].decode("utf-8", errors="replace")
        elif raw_log:
            capped_log = raw_log
    # Never accept caller-supplied allowed_repos over MCP; enforce operator OMNIBUS_ROUTER_ALLOWED_REPOS or cwd only.
    return route_local_action(
        raw_req,
        repo_path=raw_repo.strip() if isinstance(raw_repo, str) and raw_repo.strip() else None,
        allowed_repos=None,
        allow_mutating=allow_mutating,
        dry_run=dry_run,
        local_llm_url=str(arguments.get("local_llm_url")).strip() if arguments.get("local_llm_url") else None,
        local_llm_model=str(arguments.get("local_llm_model")).strip() if arguments.get("local_llm_model") else None,
        project_id=str(arguments.get("project_id")).strip() if arguments.get("project_id") else None,
        branch=str(arguments.get("branch")).strip() if arguments.get("branch") else None,
        log_text=capped_log,
        clearance=clearance,
    )


def build_route_metric_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract structured System-1 router fields for ``omnibus_metrics.jsonl`` telemetry."""
    raw_saved = payload.get("estimated_cloud_tokens_saved")
    if raw_saved is None:
        raw_saved = payload.get("cloud_tokens_saved", 0)
    return {
        "action_id": sanitize_untrusted_text(payload.get("action_id") or "", max_len=64),
        "stage_used": sanitize_untrusted_text(payload.get("stage_used") or "unknown", max_len=40) or "unknown",
        "blocked": bool(payload.get("blocked", False)),
        "escalate_to_system2": bool(payload.get("escalate_to_system2", False)),
        "llm_tokens_local": max(0, int(payload.get("llm_tokens_local", 0) or 0)),
        "cloud_tokens_saved": max(0, int(raw_saved or 0)),
    }


def format_route_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown verdict for ``omnibus_route_local``."""
    stage = sanitize_untrusted_text(payload.get("stage_used", "escalate"), max_len=40) or "escalate"
    action = sanitize_untrusted_text(payload.get("action_id") or "escalate_to_system2", max_len=64) or "escalate_to_system2"
    conf_pct = round(float(payload.get("confidence", 0.0) or 0.0) * 100.0)
    saved = max(0, int(payload.get("estimated_cloud_tokens_saved", 0) or 0))
    local_tokens = max(0, int(payload.get("llm_tokens_local", 0) or 0))
    blocked_tag = " [BLOCKED]" if payload.get("blocked") else ""
    local_tag = f" | local_tokens={local_tokens}" if local_tokens > 0 else ""
    header = (
        f"## Local System-1 Route{blocked_tag} "
        f"[`{action}` | stage=`{stage}` | {conf_pct}% conf | cloud_tokens=0{local_tag} | saved~{saved} tok]"
    )
    safe_summary = sanitize_untrusted_text(payload.get("summary") or "", max_len=600)
    lines = [header, frame_untrusted_excerpt(safe_summary) if safe_summary else ""]
    if payload.get("escalate_to_system2"):
        safe_reason = sanitize_untrusted_text(payload.get("escalation_reason", "escalated"), max_len=120) or "escalated"
        lines.append(f"- **System-2 Escalation:** `{safe_reason}`")
    return "\n".join(lines)


__all__ = [
    "ALLOWED_ACTION_IDS",
    "ROUTE_TOOL_DEFINITION",
    "build_route_metric_fields",
    "format_route_markdown",
    "handle_omnibus_route_local",
]
