# SPDX-License-Identifier: Apache-2.0
"""Workflow CLI commands: project, swarm, slack, log, and tokens."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.integrations.slack_watcher import (
    evaluate_blocked_tasks_tick,
    ingest_slack_events,
    publish_mr_to_slack,
)
from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.skills.project_layer import OverrideConsentRegistry, compile_project_slot
from omnibus_engine.store.factory import create_store, read_json_safe
from omnibus_engine.workflows.dispatch import build_dispatch_plan
from omnibus_engine.workflows.standup import (
    append_daily_log_entry,
    collect_agent_token_usage,
    read_daily_log_entries,
)
from omnibus_engine.workflows.swarm import plan_swarm_wave, record_swarm_wave_run


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_workflow_commands(subparsers: Any) -> None:
    # -- project -----------------------------------------------------------
    p_proj = subparsers.add_parser("project", help="Manage tracked projects, .ai/ slots, and local override consent.")
    proj_sub = p_proj.add_subparsers(dest="project_action", required=True)

    p_pl = proj_sub.add_parser("list", help="List tracked projects.")
    p_pl.set_defaults(handler=_cmd_project_list)

    p_pa = proj_sub.add_parser("add", help="Register or update a tracked project.")
    p_pa.add_argument("--id", required=True)
    p_pa.add_argument("--name", default="")
    p_pa.add_argument("--repo-path", default="")
    p_pa.add_argument("--classification", default="internal")
    p_pa.set_defaults(handler=_cmd_project_add)

    p_pg = proj_sub.add_parser("get", help="Fetch a tracked project by ID.")
    p_pg.add_argument("project_id")
    p_pg.set_defaults(handler=_cmd_project_get)

    p_pi = proj_sub.add_parser("inspect", help="Compile a repository's .ai/ project slot.")
    p_pi.add_argument("repo_root", nargs="?", default=".")
    p_pi.set_defaults(handler=_cmd_project_inspect)

    p_pcg = proj_sub.add_parser("consent-grant", help="Grant hash-pinned human consent for a project_local override.")
    p_pcg.add_argument("--project-id", required=True)
    p_pcg.add_argument("--skill-id", required=True)
    p_pcg.add_argument("--granted-by", required=True)
    p_pcg.add_argument("--reason", required=True)
    p_pcg.add_argument("--sha256", default=None)
    p_pcg.add_argument("--ledger-path", default=None)
    p_pcg.set_defaults(handler=_cmd_project_consent_grant)

    p_pcr = proj_sub.add_parser("consent-revoke", help="Revoke a project_local override consent grant.")
    p_pcr.add_argument("--project-id", required=True)
    p_pcr.add_argument("--skill-id", required=True)
    p_pcr.add_argument("--ledger-path", default=None)
    p_pcr.set_defaults(handler=_cmd_project_consent_revoke)

    # -- swarm -------------------------------------------------------------
    p_sw = subparsers.add_parser("swarm", help="Plan disjoint-scope multi-worker waves and inspect swarm runs.")
    sw_sub = p_sw.add_subparsers(dest="swarm_action", required=True)

    p_swp = sw_sub.add_parser("plan", help="Validate disjoint worker scopes and plan safe MLS-clamped tiers.")
    p_swp.add_argument("--wave-id", required=True)
    p_swp.add_argument("--spec-file", required=True, help="JSON mapping worker_id -> {task, scopes, tier}.")
    p_swp.add_argument("--rank", type=int, default=0)
    p_swp.add_argument("--record", action="store_true")
    p_swp.set_defaults(handler=_cmd_swarm_plan)

    p_swr = sw_sub.add_parser("runs", help="List recent swarm/execution runs.")
    p_swr.add_argument("--limit", type=int, default=20)
    p_swr.set_defaults(handler=_cmd_swarm_runs)

    # -- slack -------------------------------------------------------------
    p_sl = subparsers.add_parser("slack", help="Ingest Slack alerts, watch blocked tasks, or publish MR notifications.")
    sl_sub = p_sl.add_subparsers(dest="slack_action", required=True)

    p_sli = sl_sub.add_parser("ingest", help="Ingest a JSON list of Slack message events into tasks.")
    p_sli.add_argument("--events-file", required=True)
    p_sli.set_defaults(handler=_cmd_slack_ingest)

    p_slw = sl_sub.add_parser("watch-blocked", help="Run one blocked-task Slack alert evaluation tick.")
    p_slw.add_argument("--grace-sec", type=int, default=300)
    p_slw.add_argument("--followup-sec", type=int, default=3600)
    p_slw.add_argument("--webhook-url", default=None)
    p_slw.add_argument("--state-path", default=None)
    p_slw.add_argument("--dry-run", action="store_true")
    p_slw.set_defaults(handler=_cmd_slack_watch_blocked)

    p_slp = sl_sub.add_parser("publish-mr", help="Publish a Merge Request review link to Slack.")
    p_slp.add_argument("--title", required=True)
    p_slp.add_argument("--url", required=True)
    p_slp.add_argument("--summary", default="")
    p_slp.add_argument("--webhook-url", default=None)
    p_slp.add_argument("--dry-run", action="store_true")
    p_slp.set_defaults(handler=_cmd_slack_publish_mr)

    # -- log ---------------------------------------------------------------
    p_log = subparsers.add_parser("log", help="Append or inspect timestamped daily engineering log entries.")
    log_sub = p_log.add_subparsers(dest="log_action", required=True)

    p_la = log_sub.add_parser("add", help="Append a daily log entry.")
    p_la.add_argument("message")
    p_la.add_argument("--project", default="")
    p_la.add_argument("--tag", action="append", default=[])
    p_la.add_argument("--log-path", default=None)
    p_la.set_defaults(handler=_cmd_log_add)

    p_ll = log_sub.add_parser("list", help="List recent daily log entries.")
    p_ll.add_argument("--days", type=int, default=7)
    p_ll.add_argument("--log-path", default=None)
    p_ll.set_defaults(handler=_cmd_log_list)

    # -- tokens ------------------------------------------------------------
    p_tok = subparsers.add_parser("tokens", help="Summarize Omnibus MCP context & corpus token savings telemetry.")
    p_tok.add_argument("--data-dir", default=None)
    p_tok.set_defaults(handler=_cmd_tokens)

    # -- dispatch ----------------------------------------------------------
    p_disp = subparsers.add_parser("dispatch", help="Select tier, isolate env/mounts, and dispatch a task worker.")
    p_disp.add_argument("task_id", help="Task ID to dispatch.")
    p_disp.add_argument("--tier", default=None, help="Explicit dispatch tier (T0, T1, T2, or gated T3).")
    p_disp.add_argument("--profile", default=None, help="Workspace mount profile (worker_code, worker_review, worker_kg, orchestrator).")
    p_disp.add_argument("--escalate", default=None, help="Explicit escalation reason unlocking gated T3 dispatch.")
    p_disp.add_argument("--worktree", nargs="?", const=True, default=False, help="Create or target a git worktree path for worker isolation.")
    p_disp.add_argument("--dry-run", action="store_true", help="Emit dispatch plan without creating worktree or launching Herdr.")
    p_disp.add_argument("--no-focus", action="store_true", help="Launch worker pane without stealing focus.")
    p_disp.add_argument("--config", default=None, help="Optional explicit dispatch-tiers.json path.")
    p_disp.add_argument("--workspace-dir", default=None, help="Repository root directory for worktree/mount resolution.")
    p_disp.add_argument("--title", default="", help="Optional task title override when task is not in the state store.")
    p_disp.add_argument("--priority", default="", help="Optional task priority override (e.g. P0, P1).")
    p_disp.add_argument("--scope", action="append", default=[], help="Optional locked scope path (repeatable).")
    p_disp.set_defaults(handler=_cmd_dispatch)


def _consent_path(explicit: str | None) -> Path:
    return Path(explicit) if explicit else (resolve_runtime_data_dir() / "override_consent.json")


def _cmd_project_list(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        projects = store.list_projects()
        return _emit({"count": len(projects), "projects": projects})
    finally:
        store.close()


def _cmd_project_add(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        saved = store.upsert_project({
            "id": args.id,
            "name": args.name or args.id,
            "repo_path": args.repo_path,
            "classification": args.classification,
        })
        return _emit(saved)
    finally:
        store.close()


def _cmd_project_get(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        proj = store.get_project(args.project_id)
        if proj is None:
            _emit({"ok": False, "error": f"Project '{args.project_id}' not found."})
            return 1
        return _emit(proj)
    finally:
        store.close()


def _cmd_project_inspect(args: argparse.Namespace) -> int:
    return _emit(compile_project_slot(Path(args.repo_root)).to_dict())


def _cmd_project_consent_grant(args: argparse.Namespace) -> int:
    reg = OverrideConsentRegistry(_consent_path(args.ledger_path))
    rec = reg.grant(
        project_id=args.project_id,
        skill_id=args.skill_id,
        granted_by=args.granted_by,
        reason=args.reason,
        override_sha256=args.sha256,
    )
    return _emit(rec)


def _cmd_project_consent_revoke(args: argparse.Namespace) -> int:
    reg = OverrideConsentRegistry(_consent_path(args.ledger_path))
    revoked = reg.revoke(args.project_id, args.skill_id)
    _emit({"revoked": revoked, "project_id": args.project_id, "skill_id": args.skill_id})
    return 0 if revoked else 1


def _cmd_swarm_plan(args: argparse.Namespace) -> int:
    spec = read_json_safe(Path(args.spec_file), None)
    if not isinstance(spec, dict):
        _emit({"ok": False, "error": f"Invalid swarm spec JSON: {args.spec_file}"})
        return 1
    plan = plan_swarm_wave(
        wave_id=args.wave_id,
        worker_assignments=spec,
        security_label=SecurityLabel(args.rank),
    )
    if args.record:
        store = create_store(args.dsn)
        try:
            record_swarm_wave_run(store, plan)
        finally:
            store.close()
    return _emit(plan)


def _cmd_swarm_runs(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        runs = store.list_runs(limit=args.limit)
        return _emit({"count": len(runs), "runs": runs})
    finally:
        store.close()


def _cmd_slack_ingest(args: argparse.Namespace) -> int:
    raw = read_json_safe(Path(args.events_file), None)
    events = raw if isinstance(raw, list) else []
    store = create_store(args.dsn)
    try:
        saved = ingest_slack_events(store, events)
        return _emit({"ingested_count": len(saved), "tasks": saved})
    finally:
        store.close()


def _cmd_slack_watch_blocked(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        res = evaluate_blocked_tasks_tick(
            store,
            grace_sec=args.grace_sec,
            followup_sec=args.followup_sec,
            state_path=Path(args.state_path) if args.state_path else None,
            webhook_url=args.webhook_url,
            dry_run=bool(args.dry_run),
        )
        return _emit(res)
    finally:
        store.close()


def _cmd_slack_publish_mr(args: argparse.Namespace) -> int:
    res = publish_mr_to_slack(
        title=args.title,
        mr_url=args.url,
        summary=args.summary,
        webhook_url=args.webhook_url,
        dry_run=bool(args.dry_run),
    )
    _emit(res)
    return 0 if res.get("ok") else 1


def _cmd_log_add(args: argparse.Namespace) -> int:
    res = append_daily_log_entry(
        args.message,
        project=args.project,
        tags=args.tag,
        log_path=Path(args.log_path) if args.log_path else None,
    )
    return _emit(res)


def _cmd_log_list(args: argparse.Namespace) -> int:
    entries = read_daily_log_entries(
        days=args.days,
        log_path=Path(args.log_path) if args.log_path else None,
    )
    return _emit({"count": len(entries), "entries": entries})


def _cmd_tokens(args: argparse.Namespace) -> int:
    return _emit(collect_agent_token_usage(data_dir=Path(args.data_dir) if args.data_dir else None))


def _cmd_dispatch(args: argparse.Namespace) -> int:
    store = None
    try:
        store = create_store(args.dsn)
    except OSError:
        if not args.dry_run:
            raise
    try:
        plan = build_dispatch_plan(
            args.task_id,
            store=store,
            requested_tier=args.tier,
            profile=args.profile,
            escalate=args.escalate,
            worktree=args.worktree,
            dry_run=bool(args.dry_run),
            focus=not bool(args.no_focus),
            scope_paths=args.scope,
            priority=args.priority,
            title=args.title,
            config_path=args.config,
            workspace_dir=args.workspace_dir,
        )
        _emit(plan)
        return 0 if plan.get("ok") else 1
    except ValueError as exc:
        _emit({"ok": False, "task_id": args.task_id, "error": str(exc)})
        return 1
    finally:
        if store is not None:
            store.close()
