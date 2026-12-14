# SPDX-License-Identifier: Apache-2.0
"""MR wave watcher enforcing active pipeline caps and human-review boundaries."""

from __future__ import annotations

from typing import Any

from omnibus_engine.store.protocol import OmnibusStateStore


def evaluate_wave_capacity(
    store: OmnibusStateStore,
    *,
    active_pipelines: int = 0,
    max_active_pipelines: int = 3,
    max_open_mrs: int = 10,
) -> dict[str, Any]:
    """Determine whether a new branch/MR wave can safely start without runner churn."""
    open_mrs = store.list_mrs(state="open")
    pipelines_ok = int(active_pipelines) < int(max_active_pipelines)
    mrs_ok = len(open_mrs) < int(max_open_mrs)
    # Require both runner pipeline capacity and open-MR cap headroom before opening new work.
    can_dispatch = pipelines_ok and mrs_ok
    reasons: list[str] = []
    if not pipelines_ok:
        reasons.append(f"Active pipelines ({active_pipelines}) at or above cap ({max_active_pipelines}).")
    if not mrs_ok:
        reasons.append(f"Open MRs ({len(open_mrs)}) at or above cap ({max_open_mrs}).")

    return {
        "can_dispatch": can_dispatch,
        "active_pipelines": int(active_pipelines),
        "max_active_pipelines": int(max_active_pipelines),
        "open_mr_count": len(open_mrs),
        "max_open_mrs": int(max_open_mrs),
        "auto_merge_allowed": False,
        "reasons": reasons,
    }
