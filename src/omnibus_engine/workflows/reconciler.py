# SPDX-License-Identifier: Apache-2.0
"""State and Return-to-Truth task reconciler verifying git diff scopes, tests, and commit signatures."""

from __future__ import annotations

from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path
import shlex
import subprocess
from typing import Any, Sequence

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


def _matches_scope(rel_path: str, scopes: Sequence[str]) -> bool:
    norm = str(rel_path).replace("\\", "/").lstrip("./")
    for pattern in scopes:
        pat = str(pattern).replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/") and norm.startswith(pat):
            return True
        if fnmatch(norm, pat) or norm == pat or norm.startswith(pat.rstrip("*") + "/"):
            return True
    return False


def reconcile_task_against_git(
    store: OmnibusStateStore,
    task_id: str,
    *,
    repo_path: Path | None = None,
    base_ref: str = "HEAD~1",
    run_verification: bool = False,
    require_gpg: bool = False,
) -> dict[str, Any]:
    """Audit a tracked task's actual git diff against its ``locked_scope``, verification command, and optional GPG signature."""
    task = store.get_task(task_id)
    if task is None:
        return {"ok": False, "task_id": task_id, "error": f"Task '{task_id}' not found."}

    repo = Path(repo_path).resolve() if repo_path is not None else Path.cwd().resolve()
    diff_proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only", base_ref],
        capture_output=True, text=True, timeout=20, check=False,
    )
    status_proc = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"],
        capture_output=True, text=True, timeout=20, check=False,
    )
    changed_files: list[str] = []
    if diff_proc.returncode == 0:
        changed_files.extend(l.strip() for l in diff_proc.stdout.splitlines() if l.strip())
    if status_proc.returncode == 0:
        for line in status_proc.stdout.splitlines():
            if len(line) >= 4:
                changed_files.append(line[3:].strip())
    changed_files = sorted(set(changed_files))

    locked_scope = [str(s) for s in (task.get("locked_scope") or []) if str(s).strip()]
    out_of_scope = [f for f in changed_files if locked_scope and not _matches_scope(f, locked_scope)]

    verify_ok: bool | None = None
    verify_cmd = str(task.get("verification_cmd") or "").strip()
    verify_output = ""
    if run_verification and verify_cmd:
        proc = subprocess.run(
            shlex.split(verify_cmd), cwd=str(repo),
            capture_output=True, text=True, timeout=120, check=False,
        )
        verify_ok = proc.returncode == 0
        verify_output = (proc.stdout + "\n" + proc.stderr).strip()[:600]

    gpg_ok: bool | None = None
    if require_gpg:
        gproc = subprocess.run(
            ["git", "-C", str(repo), "verify-commit", "HEAD"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        gpg_ok = gproc.returncode == 0

    all_ok = (
        len(out_of_scope) == 0
        and (verify_ok is not False)
        and (gpg_ok is not False)
    )
    receipt = {
        "ok": all_ok,
        "task_id": task_id,
        "repo_path": str(repo),
        "locked_scope": locked_scope,
        "changed_files": changed_files,
        "out_of_scope_files": out_of_scope,
        "verification_cmd": verify_cmd,
        "verification_passed": verify_ok,
        "verification_output": verify_output,
        "gpg_verified": gpg_ok,
        "reconciled_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    store.set_kv(f"reconcile:{task_id}", receipt)
    return receipt
