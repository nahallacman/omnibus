# SPDX-License-Identifier: Apache-2.0
"""Operational standup dossier generator and v2 tier cost/billing breakdown."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from omnibus_engine.integrations import meshworks_client
from omnibus_engine.store.protocol import OmnibusStateStore


def summarize_tier_billing(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Group recent execution runs by v2 Meshworks tier and billing mode."""
    profiles: dict[str, dict[str, Any]] = {}
    if meshworks_client.has_meshworks():
        profiles = {str(p.get("tier_id") or p.get("tier") or ""): p for p in meshworks_client.list_model_profiles()}
    by_tier: dict[str, dict[str, Any]] = {}
    local_runs = 0
    cloud_runs = 0

    for run in runs:
        tier = str(run.get("tier") or "small_local").strip()
        profile = profiles.get(tier, {"billing_mode": "on_prem_free", "rank": 32})
        billing_mode = str(profile.get("billing_mode") or "on_prem_free")
        bucket = by_tier.setdefault(tier, {"count": 0, "billing_mode": billing_mode})
        bucket["count"] += 1
        if billing_mode in {"on_prem_free", "zero_llm"}:
            local_runs += 1
        else:
            cloud_runs += 1

    total = local_runs + cloud_runs
    local_ratio = round((local_runs / total) * 100.0, 2) if total else 100.0
    return {
        "total_runs": total,
        "local_zero_cost_runs": local_runs,
        "cloud_billed_runs": cloud_runs,
        "local_offload_percent": local_ratio,
        "by_tier": by_tier,
    }


def generate_standup_report(store: OmnibusStateStore, *, recent_runs_limit: int = 50) -> dict[str, Any]:
    """Compile a structured operational standup summary from ``OmnibusStateStore``."""
    tasks = store.list_tasks()
    open_tasks = [t for t in tasks if str(t.get("status", "open")).lower() != "done"]
    done_tasks = [t for t in tasks if str(t.get("status", "")).lower() == "done"]
    open_mrs = store.list_mrs(state="open")
    runs = store.list_runs(limit=recent_runs_limit)
    billing = summarize_tier_billing(runs)

    lines = [
        "# Omnibus Standup Briefing",
        f"- Generated: `{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}`",
        f"- Open tasks: `{len(open_tasks)}` | Completed tasks: `{len(done_tasks)}`",
        f"- Open MRs awaiting human review: `{len(open_mrs)}`",
        f"- Local zero-cost offload: `{billing['local_offload_percent']}%` ({billing['local_zero_cost_runs']}/{billing['total_runs']} runs)",
    ]

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "open_tasks": open_tasks,
        "completed_tasks": done_tasks,
        "open_mrs": open_mrs,
        "billing": billing,
        "markdown": "\n".join(lines) + "\n",
    }
