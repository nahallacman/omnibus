# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions, dispatch handler, and Markdown formatters for System-1 NL Ask & Query."""

from __future__ import annotations

from typing import Any, Callable

from omnibus_engine.kg.curator import ask_unified_knowledge
from omnibus_engine.mcp.framing import _validate_bool_arg, _validate_int_arg, _validate_opscryer_url
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import (
    UNSAFE_URL_CHARS_RE,
    reject_unc_or_device_path,
    sanitize_untrusted_text,
)

ASK_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_ask",
    "title": "Ask Knowledge Graph (System-1 NL)",
    "description": (
        "Interpret a natural-language operational or architectural question across all harvested "
        "company, group, personal, Git, and Obsidian sources using the calibrated System-1 Decision "
        "Tree (0 LLM tokens by default). Classifies intent (blast radius, incident triage, runbook "
        "how-to, ownership, governance overrides), returns ranked nodes, matched observations, "
        "1-2 hop neighbors, clickable deep links, confidence/entropy, and explicit System-2 escalation hints."
    ),
    "inputSchema": {
        "type": "object",
        "required": ["question"],
        "properties": {
            "question": {
                "type": "string",
                "description": "Natural-language question (e.g. 'What breaks if payments-api restarts?' or 'How do we rotate TLS certs?').",
            },
            "limit": {"type": "integer", "minimum": 1, "maximum": 30, "default": 6},
            "workspace": {"type": "string", "description": "Optional workspace path for live .ai/skills override resolution."},
            "include_overrides": {"type": "boolean", "default": False, "description": "Always include live skill precedence & lock summary."},
            "opscryer_url": {"type": "string", "description": "Optional OpsCryer cockpit URL for deep links."},
        },
    },
    "annotations": {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    },
}


def handle_omnibus_ask(
    arguments: dict[str, Any],
    *,
    resolve_overrides_fn: Callable[..., dict[str, Any]] | None = None,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """Execute a System-1 calibrated natural-language Q&A call across all merged KG tiers."""
    raw_q = arguments.get("question")
    if not isinstance(raw_q, str) or not raw_q.strip() or "\x00" in raw_q:
        raise ValueError("Parameter 'question' must be a non-empty natural-language string.")
    question = raw_q.strip()
    limit = _validate_int_arg(arguments.get("limit"), 6, min_val=1, max_val=30, name="limit")
    safe_url = _validate_opscryer_url(arguments.get("opscryer_url"))
    workspace = str(arguments.get("workspace") or "").strip() or None
    if workspace is not None:
        reject_unc_or_device_path(workspace)
    include_overrides = _validate_bool_arg(arguments.get("include_overrides"), False, name="include_overrides")

    overrides_summary: dict[str, Any] | None = None
    if resolve_overrides_fn is not None:
        # Resolve tier overrides eagerly when requested or when governance/policy terms appear in the question.
        q_low = question.lower()
        needs_ov = include_overrides or any(
            kw in q_low for kw in ("override", "precedence", "locked", "non_overridable", "skill", "rule wins", "security floor")
        )
        if needs_ov:
            try:
                overrides_summary = resolve_overrides_fn(workspace=workspace)
            except Exception:
                overrides_summary = None

    return ask_unified_knowledge(
        question,
        limit=limit,
        opscryer_base_url=safe_url,
        overrides_summary=overrides_summary,
        clearance=clearance,
    )


def _safe_md_url(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text or UNSAFE_URL_CHARS_RE.search(text):
        return ""
    return text if text.lower().startswith(("http://", "https://")) else ""


def format_query_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown output for ``omnibus_query`` with System-1 interpretation context."""
    matches = payload.get("matched_nodes") or payload.get("matches") or []
    interp = payload.get("interpretation") if isinstance(payload.get("interpretation"), dict) else None
    header = f"Found {len(matches)} match(es) for `{sanitize_untrusted_text(payload.get('query', ''), max_len=160)}`"
    if interp and interp.get("intent"):
        intent_id = interp["intent"].get("id", "topology_lookup")
        conf_pct = round(float(interp.get("confidence", 0.0)) * 100.0)
        header += f" (System-1: `{intent_id}`, {conf_pct}% conf)"
    lines = [f"{header}:"]
    for m in matches[:10]:
        links: list[str] = []
        if p_url := _safe_md_url(m.get("primary_url")):
            links.append(f"[Link]({p_url})")
        if o_url := _safe_md_url(m.get("opscryer_url")):
            links.append(f"[OpsCryer]({o_url})")
        link_str = f" ({' | '.join(links)})" if links else ""
        safe_id = sanitize_untrusted_text(m.get("id", ""), max_len=160)
        safe_tier = sanitize_untrusted_text(m.get("tier", "personal"), max_len=32) or "personal"
        safe_kind = sanitize_untrusted_text(m.get("kind", "node"), max_len=48) or "node"
        safe_label = sanitize_untrusted_text(m.get("label", ""), max_len=160)
        safe_summary = sanitize_untrusted_text(m.get("summary", ""), max_len=240)
        lines.append(
            f"- `{safe_id}` [{safe_tier}/{safe_kind}]: "
            f"{safe_label}{link_str} — {safe_summary}"
        )
    obs = payload.get("matched_observations") or []
    if obs:
        safe_subj = sanitize_untrusted_text(obs[0].get("subject_id", ""), max_len=160)
        safe_res = sanitize_untrusted_text(obs[0].get("resolution", ""), max_len=200)
        lines.append(f"- **Observations ({len(obs)}):** `{safe_subj}` — {safe_res}")
    return "\n".join(lines)


def format_ask_markdown(payload: dict[str, Any]) -> str:
    """Render concise, grounded Markdown output for ``omnibus_ask`` System-1 responses."""
    intent = payload.get("intent") or {}
    conf_pct = round(float(payload.get("confidence", 0.0)) * 100.0)
    entropy = payload.get("entropy_bits", 0.0)
    status_tag = "Escalate to System-2" if payload.get("escalate_to_system2") else "System-1 Resolved (0 LLM tokens)"
    lines = [
        f"## System-1 Answer [{intent.get('label', 'Discovery')} | {conf_pct}% conf | H={entropy} | {status_tag}]",
        str(payload.get("answer") or ""),
    ]
    matches = payload.get("matched_nodes") or []
    if matches:
        lines.append("### Grounded Nodes")
        for m in matches[:8]:
            links: list[str] = []
            if p_url := _safe_md_url(m.get("primary_url")):
                links.append(f"[Source]({p_url})")
            if o_url := _safe_md_url(m.get("opscryer_url")):
                links.append(f"[OpsCryer]({o_url})")
            link_str = f" ({' | '.join(links)})" if links else ""
            safe_id = sanitize_untrusted_text(m.get("id", ""), max_len=160)
            safe_tier = sanitize_untrusted_text(m.get("tier", "personal"), max_len=32) or "personal"
            safe_kind = sanitize_untrusted_text(m.get("kind", "node"), max_len=48) or "node"
            safe_label = sanitize_untrusted_text(m.get("label", ""), max_len=160)
            safe_summary = sanitize_untrusted_text(m.get("summary", ""), max_len=240)
            lines.append(
                f"- `{safe_id}` [{safe_tier}/{safe_kind}, score={m.get('match_score', 0)}]: "
                f"{safe_label}{link_str} — {safe_summary}"
            )
    obs = payload.get("matched_observations") or []
    if obs:
        lines.append("### Matched Operational Observations")
        for item in obs[:4]:
            safe_obs_id = sanitize_untrusted_text(item.get("id", "obs"), max_len=80) or "obs"
            safe_subj = sanitize_untrusted_text(item.get("subject_id", ""), max_len=160)
            safe_sym = sanitize_untrusted_text(item.get("symptom", ""), max_len=180)
            safe_res = sanitize_untrusted_text(item.get("resolution", ""), max_len=200)
            lines.append(f"- `{safe_obs_id}` on `{safe_subj}`: {safe_sym} -> **{safe_res}**")
    neighbors = payload.get("neighbors") or []
    if neighbors:
        rel_preview = ", ".join(
            f"`{sanitize_untrusted_text(n.get('label') or n.get('id'), max_len=120)}` (hop {n.get('hop', 1)})"
            for n in neighbors[:8]
        )
        lines.append(f"- **Related Neighbors ({len(neighbors)}):** {rel_preview}")
    if payload.get("meshworks_triage"):
        mt = payload["meshworks_triage"]
        safe_pb = sanitize_untrusted_text(mt.get("playbook", ""), max_len=120)
        lines.append(
            f"- **Meshworks Triage:** playbook=`{safe_pb}` — "
            f"{sanitize_untrusted_text(mt.get('summary', ''), max_len=200)}"
        )
    if payload.get("escalate_to_system2"):
        safe_reason = sanitize_untrusted_text(payload.get("escalation_reason") or "escalated", max_len=120) or "escalated"
        lines.append(f"- **System-2 Escalation:** `{safe_reason}`")
    ov = payload.get("overrides_summary")
    if isinstance(ov, dict):
        ov_count = max(0, int(ov.get("overrides_count", 0) or 0))
        lk_count = max(0, int(ov.get("locks_count", 0) or 0))
        lines.append(f"- **Overrides Summary:** {ov_count} overrides, {lk_count} locks")
    return "\n".join(lines)


__all__ = [
    "ASK_TOOL_DEFINITION",
    "format_ask_markdown",
    "format_query_markdown",
    "handle_omnibus_ask",
]
