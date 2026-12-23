# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions and handlers for Omnibus asymmetric KG write queue governance."""

from __future__ import annotations

import os
from typing import Any

from omnibus_engine.kg.write_queue import (
    apply_queued_write,
    clear_resolved_queued_writes,
    enqueue_kg_write,
    list_queued_writes,
    reject_queued_write,
)
from omnibus_engine.mcp.framing import _validate_bool_arg, _validate_optional_bool_arg
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import sanitize_untrusted_text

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
            "tier": {"type": "string", "enum": ["all", "personal", "group", "company"], "default": "all"},
            "operation": {"type": "string", "enum": ["add-node", "upsert-node", "add-edge", "remove-node", "observe"]},
            "payload": {"type": "object", "description": "Candidate mutation payload for action='enqueue'."},
            "rationale": {"type": "string", "default": ""},
            "proposed_by": {"type": "string", "default": ""},
            "queue_id": {"type": "string", "description": "Queue ID for approve or reject."},
            "reviewed_by": {"type": "string", "default": "high-tier"},
            "note": {"type": "string", "default": ""},
            "stage_mr": {"type": "boolean"},
            "direct": {"type": "boolean"},
            "open_mr": {"type": "boolean", "default": False, "description": "Optional passive rolling MR auto-open flag on approve."},
            "include_pending": {"type": "boolean", "default": False},
        },
    },
    "annotations": {
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": False,
    },
}


def handle_omnibus_queue(
    arguments: dict[str, Any],
    *,
    clearance: SecurityLabel | None = None,
    security_mode: str | None = None,
) -> dict[str, Any]:
    """Dispatch an ``omnibus_queue`` MCP tool call safely."""
    action = str(arguments.get("action") or "list").strip().lower()
    if action not in _VALID_QUEUE_ACTIONS:
        raise ValueError(f"Unsupported queue action '{action}'. Choose from {sorted(_VALID_QUEUE_ACTIONS)}.")

    if action == "list":
        res = list_queued_writes(
            status=str(arguments.get("status") or "pending"),
            tier=str(arguments.get("tier") or "all"),
            clearance=clearance,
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
            clearance=clearance,
        )
        return {"ok": True, "action": "enqueue", **res}

    if action == "approve":
        qid = str(arguments.get("queue_id") or "").strip()
        if not qid:
            raise ValueError("Action 'approve' requires non-empty 'queue_id'.")
        stage_mr = _validate_optional_bool_arg(arguments.get("stage_mr"), name="stage_mr")
        direct = _validate_optional_bool_arg(arguments.get("direct"), name="direct")
        open_mr = _validate_bool_arg(arguments.get("open_mr"), False, name="open_mr")
        allow_direct_shared = os.environ.get("OMNIBUS_ALLOW_MCP_DIRECT_SHARED_WRITE", "").strip() == "1"
        existing = next(
            (it for it in list_queued_writes(status="all").get("items", []) if it.get("queue_id") == qid),
            None,
        )
        item_tier = str((existing or {}).get("tier") or "").strip().lower()
        is_shared = item_tier in {"company", "group"}
        # Block direct=True OR stage_mr=False approval on shared company/group tiers over MCP unless operator opts in.
        if is_shared and (direct is True or stage_mr is False) and not allow_direct_shared:
            raise PermissionError(
                f"MCP_DIRECT_SHARED_WRITE_BLOCKED: Refusing direct/non-staged approval on shared '{item_tier}' tier "
                "over MCP; stage an MR instead or set OMNIBUS_ALLOW_MCP_DIRECT_SHARED_WRITE=1."
            )
        # Keep shared-tier approvals on auto-stage (stage_mr=None) unless explicitly opted in or stage_mr=True.
        eff_stage_mr = stage_mr if (allow_direct_shared or not is_shared or stage_mr is True) else None
        eff_direct = direct if (allow_direct_shared or not is_shared) else None
        res = apply_queued_write(
            qid,
            reviewed_by=str(arguments.get("reviewed_by") or "high-tier"),
            review_note=str(arguments.get("note") or ""),
            stage_mr=eff_stage_mr,
            direct=eff_direct,
            open_mr=open_mr,
            clearance=clearance,
            security_mode=security_mode,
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

    include_pending = _validate_bool_arg(arguments.get("include_pending"), False, name="include_pending")
    res = clear_resolved_queued_writes(include_pending=include_pending)
    return {"ok": True, "action": "clear", **res}


def format_queue_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown output for ``omnibus_queue`` MCP calls."""
    action = str(payload.get("action") or "list")
    if action == "list":
        items = payload.get("items") or []
        lines = [f"## Omnibus KG Write Queue ({payload.get('pending_count', 0)} pending / {payload.get('total_count', 0)} total)"]
        for it in items[:15]:
            conflicts = len(it.get("existing_conflicts") or [])
            safe_qid = sanitize_untrusted_text(it.get("queue_id", ""), max_len=64)
            safe_status = sanitize_untrusted_text(it.get("status", ""), max_len=32)
            safe_tier = sanitize_untrusted_text(it.get("tier", ""), max_len=32)
            safe_op = sanitize_untrusted_text(it.get("operation", ""), max_len=32)
            safe_by = sanitize_untrusted_text(it.get("proposed_by") or "agent", max_len=80) or "agent"
            safe_rat = sanitize_untrusted_text(it.get("rationale") or "", max_len=240)
            lines.append(
                f"- `{safe_qid}` [{safe_status}/{safe_tier}] `{safe_op}` "
                f"(conflicts={conflicts}, by=`{safe_by}`): {safe_rat}"
            )
        return "\n".join(lines)
    if action == "enqueue":
        safe_qid = sanitize_untrusted_text(payload.get("queue_id", ""), max_len=64)
        safe_op = sanitize_untrusted_text(payload.get("operation", ""), max_len=32)
        safe_tier = sanitize_untrusted_text(payload.get("tier", ""), max_len=32)
        return (
            f"Queued `{safe_qid}` ({safe_op} -> `{safe_tier}`, "
            f"conflicts={len(payload.get('existing_conflicts') or [])}, pending={payload.get('pending_count', 0)})."
        )
    if action == "approve":
        safe_qid = sanitize_untrusted_text(payload.get("queue_id", ""), max_len=64)
        safe_op = sanitize_untrusted_text(payload.get("operation", ""), max_len=32)
        safe_tier = sanitize_untrusted_text(payload.get("tier", ""), max_len=32)
        return f"Approved and applied `{safe_qid}` (`{safe_op}` -> `{safe_tier}`, pending={payload.get('pending_count', 0)})."
    if action == "reject":
        safe_qid = sanitize_untrusted_text(payload.get("queue_id", ""), max_len=64)
        safe_reason = sanitize_untrusted_text(payload.get("reason", ""), max_len=240)
        return f"Rejected `{safe_qid}` (pending={payload.get('pending_count', 0)}): {safe_reason}"
    return f"Cleared {payload.get('removed_count', 0)} queue item(s) ({payload.get('remaining_count', 0)} remaining)."


__all__ = ["QUEUE_TOOL_DEFINITION", "format_queue_markdown", "handle_omnibus_queue"]
