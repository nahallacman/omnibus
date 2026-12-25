# SPDX-License-Identifier: Apache-2.0
"""Prometheus text exposition formatter for Omnibus v2 API telemetry."""

from __future__ import annotations

import math
from typing import Any, Mapping

from omnibus_engine.security.path_and_dlp_guards import redact_sensitive_text, sanitize_untrusted_text


def _escape_label_value(value: Any, *, max_len: int = 80) -> str:
    """Redact secrets, strip unsafe control bytes, and escape Prometheus label characters."""
    raw = str(value if value is not None else "")
    redacted, _ = redact_sensitive_text(raw)
    cleaned = sanitize_untrusted_text(redacted, max_len=max_len, preserve_newlines=True)
    return (
        cleaned.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r\n", "\\n")
        .replace("\r", "\\n")
        .replace("\n", "\\n")
    )


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed >= 0 else 0


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(parsed) or parsed < 0.0:
        return default
    return round(parsed, 4)


def _append_metric(
    lines: list[str],
    name: str,
    mtype: str,
    help_text: str,
    samples: list[tuple[str, int | float | str]],
) -> None:
    lines.append(f"# HELP {name} {help_text}")
    lines.append(f"# TYPE {name} {mtype}")
    for labels_str, val in samples:
        if labels_str:
            lines.append(f"{name}{{{labels_str}}} {val}")
        else:
            lines.append(f"{name} {val}")


def render_prometheus_metrics(
    service_status: Mapping[str, Any],
    tier_counts: Mapping[str, int],
    live_summary: Mapping[str, Any] | None = None,
    metrics_summary: Mapping[str, Any] | None = None,
) -> str:
    """Render zero-PII Omnibus metrics in Prometheus text exposition format (0.0.4)."""
    status_map = service_status if isinstance(service_status, Mapping) else {}
    counts = status_map.get("counts") if isinstance(status_map.get("counts"), Mapping) else {}
    live = live_summary if isinstance(live_summary, Mapping) else {}
    ledger = metrics_summary if isinstance(metrics_summary, Mapping) else {}
    dec = ledger.get("decision_cascade") if isinstance(ledger.get("decision_cascade"), Mapping) else {}
    ctx = ledger.get("context_efficiency") if isinstance(ledger.get("context_efficiency"), Mapping) else {}

    version = _escape_label_value(status_map.get("version") or "unknown") or "unknown"
    backend = _escape_label_value(status_map.get("backend") or "unknown") or "unknown"

    normalized_tiers: dict[str, int] = {}
    if isinstance(tier_counts, Mapping):
        for raw_tier, raw_cnt in tier_counts.items():
            tier_key = _escape_label_value(str(raw_tier or "").strip().lower() or "unknown", max_len=32) or "unknown"
            normalized_tiers[tier_key] = normalized_tiers.get(tier_key, 0) + _safe_int(raw_cnt)

    tier_samples = [(f'tier="{tier}"', normalized_tiers[tier]) for tier in sorted(normalized_tiers)]

    live_gpu = _safe_int(live.get("gpu_hosts_measured"))
    live_alerts = _safe_int(live.get("firing_alerts_count", live.get("firing_alerts", 0)))
    live_mrs = _safe_int(live.get("open_mrs_count", live.get("open_mrs", 0)))

    dec_total = _safe_int(dec.get("decisions_total", ledger.get("decisions_total", 0)))
    tokens_saved = _safe_int(ctx.get("estimated_tokens_saved", ledger.get("tokens_saved_total", 0)))
    usd_saved = _safe_float(ctx.get("estimated_usd_saved", ledger.get("estimated_usd_saved", 0.0)))

    lines: list[str] = []
    _append_metric(lines, "omnibus_up", "gauge", "Whether the Omnibus API service is up (1 = up).", [("", 1)])
    _append_metric(
        lines,
        "omnibus_info",
        "gauge",
        "Static Omnibus API build and backend metadata.",
        [(f'version="{version}",backend="{backend}"', 1)],
    )
    _append_metric(
        lines,
        "omnibus_kg_nodes_total",
        "gauge",
        "Knowledge Graph nodes stored in Omnibus by tier.",
        tier_samples,
    )
    _append_metric(
        lines,
        "omnibus_kg_edges_total",
        "gauge",
        "Knowledge Graph edges stored in Omnibus.",
        [("", _safe_int(counts.get("kg_edges")))],
    )
    _append_metric(
        lines,
        "omnibus_tasks_total",
        "gauge",
        "Tracked tasks stored in Omnibus.",
        [("", _safe_int(counts.get("tasks")))],
    )
    _append_metric(
        lines,
        "omnibus_mrs_total",
        "gauge",
        "Tracked merge requests stored in Omnibus.",
        [("", _safe_int(counts.get("mrs")))],
    )
    _append_metric(
        lines,
        "omnibus_scopes_total",
        "gauge",
        "Configured Knowledge Graph scopes in Omnibus.",
        [("", _safe_int(counts.get("scopes")))],
    )
    _append_metric(
        lines,
        "omnibus_store_sequence",
        "gauge",
        "Current monotonic Omnibus state store sequence number.",
        [("", _safe_int(status_map.get("sequence")))],
    )
    _append_metric(
        lines,
        "omnibus_live_gpu_hosts_measured",
        "gauge",
        "GPU hosts measured in the cached live cluster telemetry snapshot.",
        [("", live_gpu)],
    )
    _append_metric(
        lines,
        "omnibus_live_firing_alerts",
        "gauge",
        "Firing alerts observed in the cached live cluster telemetry snapshot.",
        [("", live_alerts)],
    )
    _append_metric(
        lines,
        "omnibus_live_open_mrs",
        "gauge",
        "Open merge requests observed in the cached live cluster telemetry snapshot.",
        [("", live_mrs)],
    )
    _append_metric(
        lines,
        "omnibus_decision_cascade_total",
        "counter",
        "Total Tier-0 decision cascade evaluations recorded in the local ledger.",
        [("", dec_total)],
    )
    _append_metric(
        lines,
        "omnibus_tokens_saved_total",
        "counter",
        "Estimated cloud tokens saved by bounded Omnibus lookups and routing.",
        [("", tokens_saved)],
    )
    _append_metric(
        lines,
        "omnibus_estimated_usd_saved",
        "gauge",
        "Estimated cloud USD saved based on recorded token savings.",
        [("", f"{usd_saved:.4f}")],
    )
    return "\n".join(lines) + "\n"


__all__ = ["render_prometheus_metrics"]
