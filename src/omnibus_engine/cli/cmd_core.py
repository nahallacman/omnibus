# SPDX-License-Identifier: Apache-2.0
"""Core CLI commands: status, task, mr, standup, reconcile, export-md."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.store.factory import create_store
from omnibus_engine.store.markdown_export import export_all_markdown
from omnibus_engine.workflows.reconciler import reconcile_store_state
from omnibus_engine.workflows.standup import generate_standup_report


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_core_commands(subparsers: Any) -> None:
    p_status = subparsers.add_parser("status", help="Show Omnibus store and Knowledge Graph status.")
    p_status.set_defaults(handler=_cmd_status)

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
    p_ta.set_defaults(handler=_cmd_task_add)

    p_td = task_sub.add_parser("done", help="Mark a task done.")
    p_td.add_argument("task_id")
    p_td.set_defaults(handler=_cmd_task_done)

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
    p_ma.set_defaults(handler=_cmd_mr_add)

    p_standup = subparsers.add_parser("standup", help="Generate standup and tier billing briefing.")
    p_standup.set_defaults(handler=_cmd_standup)

    p_rec = subparsers.add_parser("reconcile", help="Reconcile tasks, projects, and MRs.")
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
            "status": "open",
        })
        return _emit(saved)
    finally:
        store.close()


def _cmd_task_done(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        task = store.get_task(args.task_id)
        if task is None:
            return _emit({"ok": False, "error": f"Task '{args.task_id}' not found."})
        task["status"] = "done"
        return _emit(store.save_task(task))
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
            "state": "open",
        })
        return _emit(saved)
    finally:
        store.close()


def _cmd_standup(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(generate_standup_report(store))
    finally:
        store.close()


def _cmd_reconcile(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(reconcile_store_state(store))
    finally:
        store.close()


def _cmd_export_md(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(export_all_markdown(store, Path(args.output_dir)))
    finally:
        store.close()
