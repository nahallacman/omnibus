# SPDX-License-Identifier: Apache-2.0
"""MCP tool definition, dispatch handler, and Markdown formatter for ``omnibus_route_local``."""

from __future__ import annotations

from typing import Any

from omnibus_engine.workflows.local_action_router import (
    ALLOWED_ACTION_IDS,
    route_local_action,
)

ROUTE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_route_local",
    "title": "Air-Gapped System-1 Local Action Router",
    "description": (
        "Route routine engineering checks (git status, fast-forward git pull, recent commits, "
        "CI pipeline status, failed CI job log summary, or Omnibus KG Q&A) through the "
        "deterministic Stage-0 Jev decision tree (0 LLM tokens) and optional strictly-loopback "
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
                "description": "Optional repository path (must sit inside allowed_repos if configured).",
            },
            "allowed_repos": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional allowlist of repository root directories.",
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
                "description": "Optional local model name (default: qwen2.5-coder:1.5b).",
            },
            "project_id": {"type": "string", "description": "Optional CI project slug/ID."},
            "branch": {"type": "string", "description": "Optional CI branch/ref name."},
            "log_text": {"type": "string", "description": "Optional failed CI job log tail for local DLP-safe compression."},
        },
    },
}


def handle_omnibus_route_local(arguments: dict[str, Any]) -> dict[str, Any]:
    """Validate MCP arguments and execute ``route_local_action`` cleanly."""
    raw_req = arguments.get("request")
    if not isinstance(raw_req, str) or not raw_req.strip():
        raise ValueError("Parameter 'request' must be a non-empty string.")
    raw_allowed = arguments.get("allowed_repos")
    if raw_allowed is not None and not isinstance(raw_allowed, list):
        raise ValueError("Parameter 'allowed_repos' must be an array of directory paths.")
    return route_local_action(
        raw_req,
        repo_path=arguments.get("repo_path"),
        allowed_repos=[str(p) for p in raw_allowed] if raw_allowed is not None else None,
        allow_mutating=bool(arguments.get("allow_mutating", False)),
        dry_run=bool(arguments.get("dry_run", False)),
        local_llm_url=str(arguments.get("local_llm_url")).strip() if arguments.get("local_llm_url") else None,
        local_llm_model=str(arguments.get("local_llm_model")).strip() if arguments.get("local_llm_model") else None,
        project_id=str(arguments.get("project_id")).strip() if arguments.get("project_id") else None,
        branch=str(arguments.get("branch")).strip() if arguments.get("branch") else None,
        log_text=str(arguments.get("log_text")) if arguments.get("log_text") else None,
    )


def format_route_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown verdict for ``omnibus_route_local``."""
    stage = payload.get("stage_used", "escalate")
    action = payload.get("action_id") or "escalate_to_system2"
    conf_pct = round(float(payload.get("confidence", 0.0)) * 100.0)
    saved = int(payload.get("estimated_cloud_tokens_saved", 0) or 0)
    header = f"## Local System-1 Route [`{action}` | stage=`{stage}` | {conf_pct}% conf | cloud_tokens=0 | saved~{saved} tok]"
    lines = [header, str(payload.get("summary") or "")]
    if payload.get("escalate_to_system2"):
        lines.append(f"- **System-2 Escalation:** `{payload.get('escalation_reason', 'escalated')}`")
    return "\n".join(lines)


__all__ = [
    "ALLOWED_ACTION_IDS",
    "ROUTE_TOOL_DEFINITION",
    "format_route_markdown",
    "handle_omnibus_route_local",
]
