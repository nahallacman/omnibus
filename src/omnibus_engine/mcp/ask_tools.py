# SPDX-License-Identifier: Apache-2.0
"""MCP tool definitions, dispatch handler, and Markdown formatters for deterministic Ask & Query."""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import urlparse

from omnibus_engine.kg.curator import ask_unified_knowledge
from omnibus_engine.mcp.framing import _UNSAFE_URL_CHARS_RE, _validate_int_arg, _validate_opscryer_url
from omnibus_engine.security.capsules import SessionTaintTracker
from omnibus_engine.security.mls_lattice import SecurityLabel

_CLOSING_UNTRUSTED_TAG_RE = re.compile(r"</\s*omnibus_untrusted_content\s*>", re.IGNORECASE)

ASK_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_ask",
    "title": "Ask Knowledge Graph (Deterministic Router)",
    "description": (
        "Route a natural-language operational or architectural question across harvested "
        "company, group, personal, Git, and Obsidian sources using a deterministic zero-LLM "
        "keyword + graph router. Classifies intent (blast radius, incident triage, runbook "
        "how-to, ownership, governance overrides), returns MLS-filtered ranked nodes, matched "
        "observations, 1-2 hop neighbors, deep links, confidence score, and escalation hints."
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
}


def _safe_md_url(raw: Any) -> str:
    """Return a Markdown-safe http(s) URL, or empty string if unsafe or malformed."""
    if raw is None:
        return ""
    url = str(raw).strip()
    if not url or _UNSAFE_URL_CHARS_RE.search(url):
        return ""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    return url


def _wrap_untrusted(text: Any) -> str:
    """Delimit untrusted harvested content so prompt injections cannot break out of boundary tags."""
    clean = _CLOSING_UNTRUSTED_TAG_RE.sub("&lt;/omnibus_untrusted_content&gt;", str(text or ""))
    return f"<omnibus_untrusted_content>{clean}</omnibus_untrusted_content>"


def handle_omnibus_ask(
    arguments: dict[str, Any],
    *,
    resolve_overrides_fn: Callable[..., dict[str, Any]] | None = None,
    clearance: SecurityLabel | None = None,
    taint_tracker: SessionTaintTracker | None = None,
    is_cloud_host: bool = True,
) -> dict[str, Any]:
    """Execute a deterministic zero-LLM natural-language Q&A call across all merged KG tiers."""
    raw_q = arguments.get("question")
    if not isinstance(raw_q, str) or not raw_q.strip() or "\x00" in raw_q:
        raise ValueError("Parameter 'question' must be a non-empty natural-language string.")
    question = raw_q.strip()
    limit = _validate_int_arg(arguments.get("limit"), 6, min_val=1, max_val=30, name="limit")
    safe_url = _validate_opscryer_url(arguments.get("opscryer_url"))
    workspace = str(arguments.get("workspace") or "").strip() or None
    include_overrides = bool(arguments.get("include_overrides", False))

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
        taint_tracker=taint_tracker,
        is_cloud_host=is_cloud_host,
    )


def format_query_markdown(payload: dict[str, Any]) -> str:
    """Render concise Markdown output for ``omnibus_query`` with untrusted content delimiting."""
    matches = payload.get("matched_nodes") or payload.get("matches") or []
    interp = payload.get("interpretation") if isinstance(payload.get("interpretation"), dict) else None
    header = f"Found {len(matches)} match(es) for `{payload.get('query', '')}`"
    if interp and interp.get("intent"):
        intent_id = interp["intent"].get("id", "topology_lookup")
        conf_pct = round(float(interp.get("confidence", 0.0)) * 100.0)
        header += f" (router: `{intent_id}`, {conf_pct}% conf)"
    lines = [f"{header}:"]
    for m in matches[:10]:
        links: list[str] = []
        primary_url = _safe_md_url(m.get("primary_url"))
        opscryer_url = _safe_md_url(m.get("opscryer_url"))
        if primary_url:
            links.append(f"[Link]({primary_url})")
        if opscryer_url:
            links.append(f"[OpsCryer]({opscryer_url})")
        link_str = f" ({' | '.join(links)})" if links else ""
        body = _wrap_untrusted(f"{m.get('label', '')} — {m.get('summary', '')}")
        lines.append(
            f"- `{m.get('id')}` [{m.get('tier', 'personal')}/{m.get('kind', 'node')}]: "
            f"{body}{link_str}"
        )
    obs = payload.get("matched_observations") or []
    if obs:
        obs_body = _wrap_untrusted(obs[0].get("resolution", ""))
        lines.append(f"- **Observations ({len(obs)}):** `{obs[0].get('subject_id', '')}` — {obs_body}")
    return "\n".join(lines)


def format_ask_markdown(payload: dict[str, Any]) -> str:
    """Render concise, grounded Markdown output for ``omnibus_ask`` with untrusted content delimiting."""
    intent = payload.get("intent") or {}
    conf_pct = round(float(payload.get("confidence", 0.0)) * 100.0)
    entropy = payload.get("entropy_bits", 0.0)
    status_tag = "Escalate to System-2" if payload.get("escalate_to_system2") else "Deterministic Router (0 LLM tokens)"
    answer_text = str(payload.get("answer") or "")
    lines = [
        f"## System-1 Answer (Deterministic Router) [{intent.get('label', 'Discovery')} | {conf_pct}% conf | H={entropy} | {status_tag}]",
        _wrap_untrusted(answer_text) if answer_text else "",
    ]
    matches = payload.get("matched_nodes") or []
    if matches:
        lines.append("### Grounded Nodes")
        for m in matches[:8]:
            links: list[str] = []
            primary_url = _safe_md_url(m.get("primary_url"))
            opscryer_url = _safe_md_url(m.get("opscryer_url"))
            if primary_url:
                links.append(f"[Source]({primary_url})")
            if opscryer_url:
                links.append(f"[OpsCryer]({opscryer_url})")
            link_str = f" ({' | '.join(links)})" if links else ""
            body = _wrap_untrusted(f"{m.get('label', '')} — {m.get('summary', '')}")
            lines.append(
                f"- `{m.get('id')}` [{m.get('tier', 'personal')}/{m.get('kind', 'node')}, score={m.get('match_score', 0)}]: "
                f"{body}{link_str}"
            )
    obs = payload.get("matched_observations") or []
    if obs:
        lines.append("### Matched Operational Observations")
        for item in obs[:4]:
            obs_body = _wrap_untrusted(f"{item.get('symptom', '')} -> {item.get('resolution', '')}")
            lines.append(f"- `{item.get('id', 'obs')}` on `{item.get('subject_id', '')}`: {obs_body}")
    neighbors = payload.get("neighbors") or []
    if neighbors:
        rel_preview = _wrap_untrusted(
            ", ".join(f"{n.get('label') or n.get('id')} (hop {n.get('hop', 1)})" for n in neighbors[:8])
        )
        lines.append(f"- **Related Neighbors ({len(neighbors)}):** {rel_preview}")
    if payload.get("meshworks_triage"):
        mt = payload["meshworks_triage"]
        mt_summary = _wrap_untrusted(mt.get("summary", ""))
        lines.append(f"- **Meshworks Triage:** playbook=`{mt.get('playbook')}` — {mt_summary}")
    return "\n".join(lines)


__all__ = [
    "ASK_TOOL_DEFINITION",
    "_safe_md_url",
    "_wrap_untrusted",
    "format_ask_markdown",
    "format_query_markdown",
    "handle_omnibus_ask",
]
