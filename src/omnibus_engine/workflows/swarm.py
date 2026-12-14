# SPDX-License-Identifier: Apache-2.0
"""Disjoint-scope multi-worker swarm wave planner and run recorder."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Sequence

from omnibus_engine.integrations.task_cast import select_safe_cast_tier
from omnibus_engine.security.harness_invariants import verify_disjoint_scopes
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.protocol import OmnibusStateStore


def plan_swarm_wave(
    *,
    wave_id: str,
    worker_assignments: dict[str, dict[str, Any]],
    security_label: SecurityLabel | None = None,
) -> dict[str, Any]:
    """Validate pairwise-disjoint file scopes and assign safe v2 tiers per worker."""
    scope_map: dict[str, Sequence[str]] = {
        worker: list(cfg.get("scopes") or [])
        for worker, cfg in worker_assignments.items()
    }
    scope_check = verify_disjoint_scopes(scope_map)
    if not scope_check["ok"]:
        raise ValueError(f"SWARM_SCOPE_OVERLAP: {scope_check['conflicts']}")

    planned_workers: list[dict[str, Any]] = []
    for worker_id in sorted(worker_assignments.keys()):
        cfg = worker_assignments[worker_id]
        selection = select_safe_cast_tier(
            requested_tier=cfg.get("tier"),
            security_label=security_label,
        )
        planned_workers.append({
            "worker_id": worker_id,
            "task": str(cfg.get("task") or ""),
            "scopes": list(cfg.get("scopes") or []),
            "tier": selection["tier"],
            "clamped_by_mls": selection["clamped_by_mls"],
        })

    return {
        "wave_id": wave_id,
        "planned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "worker_count": len(planned_workers),
        "workers": planned_workers,
        "disjoint_verified": True,
    }


def record_swarm_wave_run(store: OmnibusStateStore, wave_plan: dict[str, Any], *, status: str = "planned") -> dict[str, Any]:
    """Persist a swarm wave execution record into ``OmnibusStateStore``."""
    return store.record_run({
        "id": f"wave-{wave_plan['wave_id']}",
        "status": status,
        "worker": f"swarm({wave_plan['worker_count']})",
        "tier": ",".join(sorted({str(w["tier"]) for w in wave_plan.get("workers", [])})),
        "summary": f"Swarm wave {wave_plan['wave_id']} with {wave_plan['worker_count']} disjoint workers.",
        "wave": wave_plan,
    })
