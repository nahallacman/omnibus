# SPDX-License-Identifier: Apache-2.0
"""Core CLI commands: status, task, mr, standup, reconcile, export-md."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine import __version__
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.data import get_sample_vault_dir
from omnibus_engine.harvesters.sources import list_harvester_types
from omnibus_engine.integrations.gitlab_client import GitLabClient
from omnibus_engine.integrations.meshworks_client import meshworks_status
from omnibus_engine.kg.curator import curator_status, validate_all_tiers
from omnibus_engine.platform.keystore import key_source, omnibus_home
from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.store.factory import create_store
from omnibus_engine.store.markdown_export import export_all_markdown
from omnibus_engine.workflows.demo import format_pretty_summary, run_demo
from omnibus_engine.workflows.reconciler import reconcile_store_state, reconcile_task_against_git
from omnibus_engine.workflows.standup import generate_standup_report


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_core_commands(subparsers: Any) -> None:
    p_status = subparsers.add_parser("status", help="Show Omnibus store and Knowledge Graph status.")
    p_status.set_defaults(handler=_cmd_status)

    p_version = subparsers.add_parser("version", help="Print installed omnibus-engine version.")
    p_version.set_defaults(handler=_cmd_version)

    p_doctor = subparsers.add_parser("doctor", help="Run read-only environment, keystore, KG, and companion diagnostics.")
    p_doctor.set_defaults(handler=_cmd_doctor)

    p_demo = subparsers.add_parser(
        "demo",
        help="Run the self-contained 60-second multi-source showcase in an isolated temporary directory.",
    )
    p_demo.add_argument(
        "--pretty",
        "--summary",
        dest="pretty",
        action="store_true",
        help="Render a formatted executive terminal summary table instead of raw JSON.",
    )
    p_demo.set_defaults(handler=_cmd_demo)

    p_task = subparsers.add_parser("task", help="Manage tracked tasks in OmnibusStateStore.")
    task_sub = p_task.add_subparsers(dest="task_action", required=True)
    p_tl = task_sub.add_parser("list", help="List tasks.")
    p_tl.add_argument("--status", default=None)
    p_tl.add_argument("--project", default=None)
    p_tl.set_defaults(handler=_cmd_task_list)

    p_ta = task_sub.add_parser("add", help="Create or update a task.")
    p_ta.add_argument("--id", default=None)
    p_ta.add_argument("--title", required=True)
    p_ta.add_argument("--project", default="")
    p_ta.add_argument("--priority", default="medium")
    p_ta.add_argument("--status", default="open")
    p_ta.add_argument("--description", default="")
    p_ta.add_argument("--locked-scope", action="append", default=[])
    p_ta.add_argument("--verification-cmd", default="")
    p_ta.set_defaults(handler=_cmd_task_add)

    p_tu = task_sub.add_parser("update", help="Update fields on an existing task.")
    p_tu.add_argument("task_id")
    p_tu.add_argument("--title", default=None)
    p_tu.add_argument("--status", default=None)
    p_tu.add_argument("--priority", default=None)
    p_tu.add_argument("--project", default=None)
    p_tu.add_argument("--description", default=None)
    p_tu.add_argument("--locked-scope", action="append", default=None)
    p_tu.add_argument("--verification-cmd", default=None)
    p_tu.set_defaults(handler=_cmd_task_update)

    p_ts = task_sub.add_parser("start", help="Mark a task in_progress.")
    p_ts.add_argument("task_id")
    p_ts.set_defaults(handler=_cmd_task_start)

    p_td = task_sub.add_parser("done", help="Mark a task done.")
    p_td.add_argument("task_id")
    p_td.set_defaults(handler=_cmd_task_done)

    p_tdel = task_sub.add_parser("delete", help="Delete a tracked task.")
    p_tdel.add_argument("task_id")
    p_tdel.set_defaults(handler=_cmd_task_delete)

    p_mr = subparsers.add_parser("mr", help="Manage tracked Merge Requests.")
    mr_sub = p_mr.add_subparsers(dest="mr_action", required=True)
    p_ml = mr_sub.add_parser("list", help="List MRs.")
    p_ml.add_argument("--state", default=None)
    p_ml.set_defaults(handler=_cmd_mr_list)

    p_ma = mr_sub.add_parser("add", help="Record an MR.")
    p_ma.add_argument("--id", default=None)
    p_ma.add_argument("--title", required=True)
    p_ma.add_argument("--branch", default="")
    p_ma.add_argument("--project", default="")
    p_ma.add_argument("--url", default="")
    p_ma.add_argument("--state", default="open")
    p_ma.set_defaults(handler=_cmd_mr_add)

    p_mu = mr_sub.add_parser("update", help="Update a tracked MR record.")
    p_mu.add_argument("mr_id")
    p_mu.add_argument("--title", default=None)
    p_mu.add_argument("--state", default=None)
    p_mu.add_argument("--branch", default=None)
    p_mu.add_argument("--project", default=None)
    p_mu.add_argument("--url", default=None)
    p_mu.set_defaults(handler=_cmd_mr_update)

    p_ms = mr_sub.add_parser("sync", help="Sync open MRs from GitLab into OmnibusStateStore.")
    p_ms.add_argument("--project-id", required=True)
    p_ms.add_argument("--gitlab-url", default=None)
    p_ms.add_argument("--state", default="opened")
    p_ms.set_defaults(handler=_cmd_mr_sync)

    p_standup = subparsers.add_parser("standup", help="Generate standup, daily log, git digest, and tier billing briefing.")
    p_standup.add_argument("--days", type=int, default=1)
    p_standup.add_argument("--short", action="store_true")
    p_standup.add_argument("--repo-dir", action="append", default=[])
    p_standup.add_argument("--write-md", default=None)
    p_standup.set_defaults(handler=_cmd_standup)

    p_rec = subparsers.add_parser("reconcile", help="Reconcile store state or verify a single task's git scope/tests/GPG.")
    p_rec.add_argument("task_id", nargs="?", default=None)
    p_rec.add_argument("--repo-path", default=None)
    p_rec.add_argument("--base-ref", default="HEAD~1")
    p_rec.add_argument("--run-verification", action="store_true")
    p_rec.add_argument("--require-gpg", action="store_true")
    p_rec.set_defaults(handler=_cmd_reconcile)

    p_exp = subparsers.add_parser("export-md", help="Export TASKS.md, MRS.md, RUNS.md dossiers.")
    p_exp.add_argument("--output-dir", required=True)
    p_exp.set_defaults(handler=_cmd_export_md)


def _cmd_status(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(OmnibusAPIService(store).status())
    finally:
        store.close()


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"omnibus-engine {__version__}")
    return 0


def _cmd_doctor(_args: argparse.Namespace) -> int:
    home_path = omnibus_home()
    data_dir = resolve_runtime_data_dir()
    sample_vault = get_sample_vault_dir()
    validation = validate_all_tiers()
    kg_st = curator_status()
    report = {
        "ok": bool(validation["ok"]) and sample_vault.is_dir(),
        "version": __version__,
        "omnibus_home": str(home_path),
        "omnibus_home_exists": home_path.is_dir(),
        "data_dir": str(data_dir),
        "key_backend": key_source(),
        "sample_vault_packaged": sample_vault.is_dir(),
        "harvester_types_count": len(list_harvester_types()),
        "meshworks": meshworks_status(),
        "kg_status": kg_st,
        "kg_validation": validation,
    }
    _emit(report)
    return 0 if report["ok"] else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    report = run_demo()
    if getattr(args, "pretty", False):
        print(format_pretty_summary(report))
    else:
        _emit(report)
    return 0 if report.get("ok") else 1


def _cmd_task_list(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        tasks = store.list_tasks(status=args.status, project_id=args.project)
        return _emit({"count": len(tasks), "tasks": tasks})
    finally:
        store.close()


def _cmd_task_add(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        saved = store.save_task({
            "id": args.id,
            "title": args.title,
            "project_id": args.project,
            "priority": args.priority,
            "status": args.status,
            "description": args.description,
            "locked_scope": list(args.locked_scope or []),
            "verification_cmd": args.verification_cmd,
        })
        return _emit(saved)
    finally:
        store.close()


def _cmd_task_update(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        task = store.get_task(args.task_id)
        if task is None:
            _emit({"ok": False, "error": f"Task '{args.task_id}' not found."})
            return 1
        for field_name, attr in (
            ("title", "title"),
            ("status", "status"),
            ("priority", "priority"),
            ("project_id", "project"),
            ("description", "description"),
            ("verification_cmd", "verification_cmd"),
        ):
            val = getattr(args, attr, None)
            if val is not None:
                task[field_name] = val
        if args.locked_scope is not None:
            task["locked_scope"] = list(args.locked_scope)
        return _emit(store.save_task(task))
    finally:
        store.close()


def _cmd_task_start(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        task = store.get_task(args.task_id)
        if task is None:
            _emit({"ok": False, "error": f"Task '{args.task_id}' not found."})
            return 1
        task["status"] = "in_progress"
        return _emit(store.save_task(task))
    finally:
        store.close()


def _cmd_task_done(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        task = store.get_task(args.task_id)
        if task is None:
            _emit({"ok": False, "error": f"Task '{args.task_id}' not found."})
            return 1
        task["status"] = "done"
        return _emit(store.save_task(task))
    finally:
        store.close()


def _cmd_task_delete(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        deleted = store.delete_task(args.task_id)
        _emit({"deleted": deleted, "task_id": args.task_id})
        return 0 if deleted else 1
    finally:
        store.close()


def _cmd_mr_list(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        mrs = store.list_mrs(state=args.state)
        return _emit({"count": len(mrs), "mrs": mrs})
    finally:
        store.close()


def _cmd_mr_add(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        saved = store.save_mr({
            "id": args.id,
            "title": args.title,
            "source_branch": args.branch,
            "project_id": args.project,
            "web_url": args.url,
            "state": args.state,
        })
        return _emit(saved)
    finally:
        store.close()


def _cmd_mr_update(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        mr = store.get_mr(args.mr_id)
        if mr is None:
            _emit({"ok": False, "error": f"MR '{args.mr_id}' not found."})
            return 1
        for field_name, attr in (
            ("title", "title"),
            ("state", "state"),
            ("source_branch", "branch"),
            ("project_id", "project"),
            ("web_url", "url"),
        ):
            val = getattr(args, attr, None)
            if val is not None:
                mr[field_name] = val
        return _emit(store.save_mr(mr))
    finally:
        store.close()


def _cmd_mr_sync(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        client = GitLabClient(base_url=args.gitlab_url)
        remote_mrs = client.list_open_mrs(args.project_id) if args.state == "opened" else []
        synced: list[dict[str, Any]] = []
        for item in remote_mrs:
            if not isinstance(item, dict):
                continue
            saved = store.save_mr({
                "id": f"gl-{args.project_id}-{item.get('iid')}",
                "title": str(item.get("title") or ""),
                "source_branch": str(item.get("source_branch") or ""),
                "project_id": str(args.project_id),
                "web_url": str(item.get("web_url") or ""),
                "state": "open" if str(item.get("state") or "") == "opened" else str(item.get("state") or "open"),
            })
            synced.append(saved)
        return _emit({"project_id": args.project_id, "synced_count": len(synced), "mrs": synced})
    finally:
        store.close()


def _cmd_standup(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(
            generate_standup_report(
                store,
                days=args.days,
                repo_dirs=[Path(p) for p in (args.repo_dir or [])],
                short=bool(args.short),
                write_md_path=Path(args.write_md) if args.write_md else None,
            )
        )
    finally:
        store.close()


def _cmd_reconcile(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        if args.task_id:
            res = reconcile_task_against_git(
                store,
                args.task_id,
                repo_path=Path(args.repo_path) if args.repo_path else None,
                base_ref=args.base_ref,
                run_verification=bool(args.run_verification),
                require_gpg=bool(args.require_gpg),
            )
            _emit(res)
            return 0 if res.get("ok") else 1
        return _emit(reconcile_store_state(store))
    finally:
        store.close()


def _cmd_export_md(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(export_all_markdown(store, Path(args.output_dir)))
    finally:
        store.close()
