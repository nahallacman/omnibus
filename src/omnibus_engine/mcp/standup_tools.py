# SPDX-License-Identifier: Apache-2.0
"""MCP tool wrapper for the Omnibus daily standup & decision-model cost report (``omnibus_standup``)."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from omnibus_engine.mcp.framing import _validate_bool_arg, _validate_int_arg
from omnibus_engine.store.factory import create_store
from omnibus_engine.workflows.standup import generate_standup_report

STANDUP_TOOL_DEFINITION: dict[str, Any] = {
    "name": "omnibus_standup",
    "title": "Daily Town / Standup Report",
    "description": (
        "Generate the Omnibus daily standup briefing including open tasks/MRs, local zero-cost "
        "tier offload, decision-model breakdown by layer/tier, local tokens used ($0.00), "
        "cloud tokens avoided, and estimated USD saved."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "days": {
                "type": "integer",
                "minimum": 1,
                "maximum": 90,
                "default": 1,
                "description": "Lookback window in days (default: 1).",
            },
            "short": {
                "type": "boolean",
                "default": False,
                "description": "Return compact summary without per-layer lists, activity logs, or git digests.",
            },
            "usd_per_1m_tokens": {
                "type": "number",
                "minimum": 0,
                "maximum": 1000,
                "description": "Optional blended cloud token price in USD per 1M tokens (default: 3.00).",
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


def handle_omnibus_standup(
    arguments: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Validate MCP arguments and generate the Omnibus daily standup & cost report."""
    days = _validate_int_arg(arguments.get("days"), 1, min_val=1, max_val=90, name="days")
    short = _validate_bool_arg(arguments.get("short"), False, name="short")
    raw_rate = arguments.get("usd_per_1m_tokens")
    rate: float | None = None
    if raw_rate is not None:
        if isinstance(raw_rate, bool) or not isinstance(raw_rate, (int, float)):
            raise ValueError("Parameter 'usd_per_1m_tokens' must be a number between 0 and 1000.")
        rate = float(raw_rate)
        if not math.isfinite(rate) or rate < 0.0 or rate > 1000.0:
            raise ValueError("Parameter 'usd_per_1m_tokens' must be finite and between 0 and 1000.")

    eff_data_dir = Path(data_dir) if data_dir is not None else None
    store = create_store(str(eff_data_dir) if eff_data_dir is not None else None)
    try:
        report = generate_standup_report(
            store,
            days=days,
            short=short,
            data_dir=eff_data_dir,
            usd_per_1m_tokens=rate,
        )
    finally:
        store.close()
    return report


def format_standup_markdown(report: dict[str, Any]) -> str:
    """Return the standup briefing Markdown directly."""
    return str(report.get("markdown") or "").rstrip("\n")


__all__ = [
    "STANDUP_TOOL_DEFINITION",
    "format_standup_markdown",
    "handle_omnibus_standup",
]
