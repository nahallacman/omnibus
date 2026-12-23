# SPDX-License-Identifier: Apache-2.0
"""MCP tool wrapper for the multi-layer Tier-0 decision cascade (``omnibus_decide``)."""

from __future__ import annotations

from typing import Any

from omnibus_engine.mcp.framing import _validate_bool_arg, _validate_int_arg
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import frame_untrusted_excerpt, sanitize_untrusted_text
from omnibus_engine.workflows.decision_cascade import QueryFn, decide_task_route

DECIDE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_decide",
    "title": "Tier-0 Fast Decision Cascade",
    "description": (
        "Classify a task across Omnibus's multi-layer Tier-0 cascade (0A governance/MLS clamp -> "
        "0B calibrated predicates & KG grounding -> 0C local semantic exemplar cache -> optional "
        "0D strictly-loopback local classifier) and return a typed DecisionReceipt."
    ),
    "inputSchema": {
        "type": "object",
        "required": ["request"],
        "additionalProperties": False,
        "properties": {
            "request": {
                "type": "string",
                "description": "Natural-language task or operational request to classify and route.",
            },
            "mls_rank": {
                "type": "integer",
                "minimum": 0,
                "maximum": 100,
                "description": "Task data sensitivity rank (0=public/standard, >=30 clamps strictly to local tiers).",
            },
            "harness_pref": {
                "type": "string",
                "enum": ["auto", "awl", "omp", "agy"],
                "default": "auto",
                "description": "Preferred execution harness when routing beyond Tier-0.",
            },
            "enable_cache": {
                "type": "boolean",
                "default": True,
                "description": "Enable Layer 0C deterministic semantic exemplar cache lookup.",
            },
            "local_llm_url": {
                "type": "string",
                "description": "Optional strictly-loopback local classifier endpoint (http://127.0.0.1:11434).",
            },
            "local_llm_model": {
                "type": "string",
                "description": "Optional local small classifier model name (default: phi4-mini:3.8b).",
            },
        },
    },
    "annotations": {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
}


def handle_omnibus_decide(
    arguments: dict[str, Any],
    *,
    clearance: SecurityLabel | None = None,
    query_fn: QueryFn | None = None,
) -> dict[str, Any]:
    """Validate MCP arguments and execute ``decide_task_route``."""
    raw_req = arguments.get("request")
    if not isinstance(raw_req, str) or not raw_req.strip():
        raise ValueError("Parameter 'request' must be a non-empty string.")
    raw_rank = arguments.get("mls_rank")
    if raw_rank is not None:
        eff_rank: int | None = _validate_int_arg(raw_rank, 0, min_val=0, max_val=100, name="mls_rank")
    elif clearance is not None and clearance.rank >= 30:
        eff_rank = int(clearance.rank)
    else:
        # Default MCP clearance rank (29) represents a cloud-safe ceiling, not confidential task data.
        eff_rank = 0
    harness_pref = str(arguments.get("harness_pref") or "auto").strip().lower()
    if harness_pref not in {"auto", "awl", "omp", "agy"}:
        raise ValueError(f"Unsupported harness_pref '{harness_pref}'.")
    enable_cache = _validate_bool_arg(arguments.get("enable_cache"), True, name="enable_cache")
    raw_url = arguments.get("local_llm_url")
    raw_model = arguments.get("local_llm_model")
    if raw_url is not None and not isinstance(raw_url, str):
        raise ValueError("Parameter 'local_llm_url' must be a string URL.")
    if raw_model is not None and not isinstance(raw_model, str):
        raise ValueError("Parameter 'local_llm_model' must be a string model name.")
    return decide_task_route(
        raw_req,
        clearance=clearance,
        mls_rank=eff_rank,
        harness_pref=harness_pref,
        query_fn=query_fn,
        enable_cache=enable_cache,
        local_llm_url=raw_url.strip() if isinstance(raw_url, str) and raw_url.strip() else None,
        local_llm_model=raw_model.strip() if isinstance(raw_model, str) and raw_model.strip() else None,
    )


def format_decide_markdown(receipt: dict[str, Any]) -> str:
    """Render sanitized concise Markdown summary for ``omnibus_decide``."""
    tier = sanitize_untrusted_text(receipt.get("target_tier", "tier_2_frontier_fast"), max_len=40) or "tier_2_frontier_fast"
    layer = sanitize_untrusted_text(receipt.get("layer_resolved", "0B_fallback_heuristic"), max_len=40) or "0B_fallback_heuristic"
    harness = sanitize_untrusted_text(receipt.get("recommended_harness", "agy"), max_len=32) or "agy"
    conf_pct = round(float(receipt.get("confidence", 0.0) or 0.0) * 100.0)
    saved = int(receipt.get("estimated_cloud_tokens_saved", 0) or 0)
    clamp_tag = " | MLS_CLAMPED" if receipt.get("mls_clamped") else ""
    block_tag = " | BLOCKED" if receipt.get("blocked") else ""
    header = (
        f"## Tier-0 Decision [`{tier}` -> `{harness}` | layer=`{layer}` | "
        f"{conf_pct}% conf | saved~{saved} tok{clamp_tag}{block_tag}]"
    )
    safe_rat = sanitize_untrusted_text(receipt.get("rationale") or "", max_len=400)
    lines = [header]
    if safe_rat:
        lines.append(frame_untrusted_excerpt(safe_rat))
    if receipt.get("action_id"):
        safe_aid = sanitize_untrusted_text(receipt["action_id"], max_len=64)
        lines.append(f"- **Action:** `{safe_aid}`")
    if receipt.get("block_reason"):
        safe_br = sanitize_untrusted_text(receipt["block_reason"], max_len=64)
        lines.append(f"- **Block Reason:** `{safe_br}`")
    return "\n".join(lines)


def build_decide_metric_fields(receipt: dict[str, Any]) -> dict[str, Any]:
    """Extract structured Tier-0 decision fields for ``omnibus_metrics.jsonl`` telemetry."""
    return {
        "layer_resolved": str(receipt.get("layer_resolved") or "unknown"),
        "target_tier": str(receipt.get("target_tier") or "unknown"),
        "mls_clamped": bool(receipt.get("mls_clamped", False)),
        "blocked": bool(receipt.get("blocked", False)),
        "llm_tokens_local": int(receipt.get("llm_tokens_local", 0) or 0),
        "cloud_tokens_saved": int(receipt.get("estimated_cloud_tokens_saved", 0) or 0),
    }


__all__ = [
    "DECIDE_TOOL_DEFINITION",
    "build_decide_metric_fields",
    "format_decide_markdown",
    "handle_omnibus_decide",
]
