# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions and handlers for Omnibus asymmetric KG write queue governance."""

from __future__ import annotations

from typing import Any

from omnibus_engine.kg.write_queue import (
    apply_queued_write,
    clear_resolved_queued_writes,
    enqueue_kg_write,
    list_queued_writes,
    reject_queued_write,
)

_VALID_QUEUE_ACTIONS = frozenset({"list", "enqueue", "approve", "reject", "clear"})

QUEUE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_queue",
    "title": "KG Write Queue (Asymmetric Model Review)",
    "description": (
        "Manage the asymmetric Knowledge Graph write review queue: fast/lower-tier models enqueue "
        "candidate KG edits ('enqueue') with cross-tier conflict checks, and stronger models or "
        "humans inspect ('list') and batch-apply ('approve') or reject ('reject') them safely."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": ["list", "enqueue", "approve", "reject", "clear"],
                "default": "list",
            },
            "status": {"type": "string", "enum": ["pending", "applied", "rejected", "all"], "default": "pending"},
            "tier": {"type": "string", "enum": ["all", "personal", "group", "company", "graphify"], "default": "all"},
            "operation": {"type": "string", "enum": ["add-node", "upsert-node", "add-edge", "remove-node", "observe", "jev-record"]},
            "payload": {"type": "object", "description": "Candidate mutation payload for action='enqueue'."},
            "rationale": {"type": "string", "default": ""},
            "proposed_by": {"type": "string", "default": ""},
            "queue_id": {"type": "string", "description": "Queue ID for approve or reject."},
            "reviewed_by": {"type": "string", "default": "high-tier"},
            "note": {"type": "string", "default": ""},
            "stage_mr": {"type": "boolean"},
            "direct": {"type": "boolean"},
            "include_pending": {"type": "boolean", "default": False},
        },
    },
}


def handle_omnibus_queue(arguments: dict[str, Any]) -> dict[str, Any]:
    """Dispatch an ``omnibus_queue`` MCP tool call safely."""
    action = str(arguments.get("action") or "list").strip().lower()
    if action not in _VALID_QUEUE_ACTIONS:
        raise ValueError(f"Unsupported queue action '{action}'. Choose from {sorted(_VALID_QUEUE_ACTIONS)}.")

    if action == "list":
        res = list_queued_writes(
            status=str(arguments.get("status") or "pending"),
            tier=str(arguments.get("tier") or "all"),
        )
        return {"ok": True, "action": "list", **res}

    if action == "enqueue":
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

    if action == "approve":
        qid = str(arguments.get("queue_id") or "").strip()
        if not qid:
            raise ValueError("Action 'approve' requires non-empty 'queue_id'.")
        stage_mr = arguments.get("stage_mr")
        direct = arguments.get("direct")
        res = apply_queued_write(
            qid,
            reviewed_by=str(arguments.get("reviewed_by") or "high-tier"),
            review_note=str(arguments.get("note") or ""),
            stage_mr=bool(stage_mr) if stage_mr is not None else None,
            direct=bool(direct) if direct is not None else None,
        )
        return {"ok": True, "action": "approve", **res}

    if action == "reject":
        qid = str(arguments.get("queue_id") or "").strip()
        if not qid:
            raise ValueError("Action 'reject' requires non-empty 'queue_id'.")
        res = reject_queued_write(
            qid,
            reason=str(arguments.get("note") or ""),
            reviewed_by=str(arguments.get("reviewed_by") or "high-tier"),
        )
        return {"ok": True, "action": "reject", **res}

    res = clear_resolved_queued_writes(include_pending=bool(arguments.get("include_pending", False)))
    return {"ok": True, "action": "clear", **res}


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
