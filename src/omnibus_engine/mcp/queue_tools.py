# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions and handlers for Omnibus asymmetric KG write queue governance."""

from __future__ import annotations

from typing import Any

from omnibus_engine.kg.write_queue import (
    enqueue_kg_write,
    list_queued_writes,
)

_MCP_ALLOWED_QUEUE_ACTIONS = frozenset({"list", "enqueue"})
_CLI_ONLY_QUEUE_ACTIONS = frozenset({"approve", "reject", "clear"})

QUEUE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_queue",
    "title": "KG Write Queue (Asymmetric Proposal Queue)",
    "description": (
        "Inspect ('list') and submit ('enqueue') candidate Knowledge Graph edits with cross-tier "
        "conflict checks. Over MCP, callers may only list and enqueue proposals; human reviewers "
        "approve, reject, or clear queued items out-of-band via the local CLI "
        "(`omnibus kg queue approve|reject|clear`)."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["list", "enqueue"],
                "default": "list",
            },
            "status": {"type": "string", "enum": ["pending", "applied", "rejected", "all"], "default": "pending"},
            "tier": {"type": "string", "enum": ["all", "personal", "group", "company", "graphify"], "default": "all"},
            "operation": {"type": "string", "enum": ["add-node", "upsert-node", "add-edge", "remove-node", "observe"]},
            "payload": {"type": "object", "description": "Candidate mutation payload for action='enqueue'."},
            "rationale": {"type": "string", "default": ""},
            "proposed_by": {"type": "string", "default": ""},
        },
    },
}


def handle_omnibus_queue(arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch an ``omnibus_queue`` MCP tool call safely (list and enqueue only)."""
    if "direct" in arguments:
        raise PermissionError(
            "MCP_DIRECT_WRITE_DENIED: Direct queue approval is disabled over MCP. "
            "Use the local CLI (`omnibus kg queue approve <id>`) for human review."
        )

    action = str(arguments.get("action") or "list").strip().lower()
    if action in _CLI_ONLY_QUEUE_ACTIONS:
        raise PermissionError(
            f"MCP_QUEUE_ACTION_DENIED: Action '{action}' requires out-of-band human CLI review. "
            f"Run `omnibus kg queue {action}` from your terminal."
        )
    if action not in _MCP_ALLOWED_QUEUE_ACTIONS:
        raise ValueError(f"Unsupported queue action '{action}'. Choose from {sorted(_MCP_ALLOWED_QUEUE_ACTIONS)}.")

    if action == "list":
        res = list_queued_writes(
            status=str(arguments.get("status") or "pending"),
            tier=str(arguments.get("tier") or "all"),
        )
        return {"ok": True, "action": "list", **res}

    op = str(arguments.get("operation") or "").strip()
    raw_payload = arguments.get("payload")
    if not op or not isinstance(raw_payload, dict):
        raise ValueError("Action 'enqueue' requires 'operation' and object 'payload'.")
    res = enqueue_kg_write(
        op,
        raw_payload,
        rationale=str(arguments.get("rationale") or ""),
        proposed_by=str(arguments.get("proposed_by") or ""),
    )
    return {"ok": True, "action": "enqueue", **res}


def format_queue_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown output for ``omnibus_queue`` MCP calls."""
    action = str(payload.get("action") or "list")
    if action == "list":
        items = payload.get("items") or []
        lines = [f"## Omnibus KG Write Queue ({payload.get('pending_count', 0)} pending / {payload.get('total_count', 0)} total)"]
        for it in items[:15]:
            conflicts = len(it.get("existing_conflicts") or [])
            lines.append(
                f"- `{it.get('queue_id')}` [{it.get('status')}/{it.get('tier')}] `{it.get('operation')}` "
                f"(conflicts={conflicts}, by=`{it.get('proposed_by') or 'agent'}`): {it.get('rationale') or ''}"
            )
        return "\n".join(lines)
    if action == "enqueue":
        return (
            f"Queued `{payload.get('queue_id')}` ({payload.get('operation')} -> `{payload.get('tier')}`, "
            f"conflicts={len(payload.get('existing_conflicts') or [])}, pending={payload.get('pending_count', 0)})."
        )
    if action == "approve":
        return f"Approved and applied `{payload.get('queue_id')}` (`{payload.get('operation')}` -> `{payload.get('tier')}`, pending={payload.get('pending_count', 0)})."
    if action == "reject":
        return f"Rejected `{payload.get('queue_id')}` (pending={payload.get('pending_count', 0)}): {payload.get('reason', '')}"
    return f"Cleared {payload.get('removed_count', 0)} queue item(s) ({payload.get('remaining_count', 0)} remaining)."


__all__ = ["QUEUE_TOOL_DEFINITION", "format_queue_markdown", "handle_omnibus_queue"]
