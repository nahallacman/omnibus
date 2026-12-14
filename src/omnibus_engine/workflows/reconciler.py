# SPDX-License-Identifier: Apache-2.0
"""State reconciler syncing tasks, MRs, and projects inside OmnibusStateStore."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from omnibus_engine.store.protocol import OmnibusStateStore


def reconcile_store_state(store: OmnibusStateStore) -> dict[str, Any]:
    """Identify orphaned tasks, stale open MRs, and project counts cleanly."""
    projects = store.list_projects()
    tasks = store.list_tasks()
    mrs = store.list_mrs()

    known_projects = {str(p.get("id")) for p in projects if p.get("id")}
    orphaned_tasks: list[str] = []
    open_tasks = 0
    for task in tasks:
        if str(task.get("status", "open")).lower() in {"open", "in_progress", "blocked"}:
            open_tasks += 1
        pid = str(task.get("project_id") or "")
        if pid and known_projects and pid not in known_projects:
            orphaned_tasks.append(str(task.get("id")))

    open_mrs = [m for m in mrs if str(m.get("state", "open")).lower() in {"open", "opened"}]
    reconciled_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = {
        "reconciled_at": reconciled_at,
        "project_count": len(projects),
        "task_count": len(tasks),
        "open_task_count": open_tasks,
        "mr_count": len(mrs),
        "open_mr_count": len(open_mrs),
        "orphaned_task_ids": sorted(orphaned_tasks),
        "healthy": len(orphaned_tasks) == 0,
    }
    store.set_kv("last_reconciliation", report)
    return report
