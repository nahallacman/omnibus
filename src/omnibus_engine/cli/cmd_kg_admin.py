# SPDX-License-Identifier: Apache-2.0
"""Admin CLI subcommands for KG write queue, staged MR previews, external tier init/binding, profiling, and graphify."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.kg.graphify_bridge import record_graphify_observation
from omnibus_engine.kg.mr_stager import clear_staged_preview_proposals, list_staged_proposals
from omnibus_engine.kg.profiler import run_curator_profile_suite
from omnibus_engine.kg.write_queue import (
    apply_queued_write,
    clear_resolved_queued_writes,
    list_queued_writes,
    reject_queued_write,
)
from omnibus_engine.platform.tier_storage import bind_external_tier_repo, provision_external_tiers


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def add_write_governance_flags(parser: argparse.ArgumentParser) -> None:
    """Attach shared --queue / --stage-mr / --open-mr flags to KG mutation subcommands."""
    parser.add_argument("--queue", action="store_true", help="Enqueue candidate write for higher-tier model/human review.")
    parser.add_argument("--rationale", default="", help="Reason for queued candidate edit.")
    parser.add_argument("--proposed-by", default="", help="Proposing model or agent identifier.")
    parser.add_argument("--queue-file", default=None, help="Explicit kg_write_queue.json override path.")
    parser.add_argument("--stage-mr", action="store_true", help="Stage mutation on an isolated git worktree branch.")
    parser.add_argument("--direct", action="store_true", help="Write directly to tier file (bypassing MR staging).")
    parser.add_argument("--slug", default=None, help="Custom branch slug for staged MR.")
    parser.add_argument("--push", action="store_true", help="Push staged branch to origin remote.")
    parser.add_argument("--open-mr", action="store_true", help="Open or reuse one rolling passive MR (never auto-merged).")
    parser.add_argument("--cooldown-seconds", type=int, default=120)
    parser.add_argument("--max-active-pipelines", type=int, default=3)
    parser.add_argument("--max-open-passive-mrs", type=int, default=2)


def extract_mr_kwargs(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "direct": True if getattr(args, "direct", False) else None,
        "stage_mr": True if getattr(args, "stage_mr", False) else None,
        "slug": getattr(args, "slug", None),
        "push": bool(getattr(args, "push", False)),
        "open_mr": bool(getattr(args, "open_mr", False)),
        "cooldown_seconds": int(getattr(args, "cooldown_seconds", 120)),
        "max_active_pipelines": int(getattr(args, "max_active_pipelines", 3)),
        "max_open_passive_mrs": int(getattr(args, "max_open_passive_mrs", 2)),
    }


def register_kg_admin_commands(kg_sub: Any) -> None:
    """Register queue, staged-MR, external tier provisioning, profiler, and graphify commands under ``omnibus kg``."""
    p_q = kg_sub.add_parser("queue", help="Inspect, approve, reject, or clear queued KG candidate writes.")
    q_sub = p_q.add_subparsers(dest="queue_action", required=True)

    p_ql = q_sub.add_parser("list", help="List queued KG candidate writes.")
    p_ql.add_argument("--status", default="pending", choices=("pending", "applied", "rejected", "all"))
    p_ql.add_argument("--tier", default="all", choices=("all", "personal", "group", "company", "graphify", "jev"))
    p_ql.add_argument("--queue-file", default=None)
    p_ql.set_defaults(handler=_cmd_queue_list)

    p_qa = q_sub.add_parser("approve", help="Approve and apply one or more pending queued writes.")
    p_qa.add_argument("queue_ids", nargs="*", help="Queue IDs to approve (or pass --all).")
    p_qa.add_argument("--all", action="store_true", help="Approve all pending items.")
    p_qa.add_argument("--reviewed-by", default="high-tier")
    p_qa.add_argument("--note", default="")
    p_qa.add_argument("--queue-file", default=None)
    p_qa.add_argument("--stage-mr", action="store_true")
    p_qa.add_argument("--direct", action="store_true")
    p_qa.add_argument("--slug", default=None)
    p_qa.add_argument("--push", action="store_true")
    p_qa.add_argument("--open-mr", action="store_true")
    p_qa.add_argument("--cooldown-seconds", type=int, default=120)
    p_qa.add_argument("--max-active-pipelines", type=int, default=3)
    p_qa.add_argument("--max-open-passive-mrs", type=int, default=2)
    p_qa.set_defaults(handler=_cmd_queue_approve)

    p_qr = q_sub.add_parser("reject", help="Reject a pending queued write without mutating any KG tier.")
    p_qr.add_argument("queue_id")
    p_qr.add_argument("--reason", default="")
    p_qr.add_argument("--reviewed-by", default="high-tier")
    p_qr.add_argument("--queue-file", default=None)
    p_qr.set_defaults(handler=_cmd_queue_reject)

    p_qc = q_sub.add_parser("clear", help="Clear resolved (or all) queued writes.")
    p_qc.add_argument("--include-pending", action="store_true")
    p_qc.add_argument("--queue-file", default=None)
    p_qc.set_defaults(handler=_cmd_queue_clear)

    p_ls = kg_sub.add_parser("list-staged", help="List locally staged KG MR proposals.")
    p_ls.set_defaults(handler=_cmd_list_staged)

    p_cp = kg_sub.add_parser("clear-preview", help="Clear one or all local staged KG preview overlays.")
    p_cp.add_argument("--proposal", default=None, help="Specific proposal ID to clear (omit to clear all).")
    p_cp.set_defaults(handler=_cmd_clear_preview)

    p_it = kg_sub.add_parser("init-tiers", help="Provision isolated external company/group/personal KG tier directories.")
    p_it.add_argument("--tiers-dir", default=None, help="Explicit tiers root directory.")
    p_it.set_defaults(handler=_cmd_init_tiers)

    p_br = kg_sub.add_parser("bind-repo", help="Bind an existing local Git repository to a shared KG tier.")
    p_br.add_argument("--tier", required=True, choices=("company", "group", "personal"))
    p_br.add_argument("--repo", required=True, help="Path to local Git repository.")
    p_br.set_defaults(handler=_cmd_bind_repo)

    p_pr = kg_sub.add_parser("profile", help="Run the KG curator performance profiling suite.")
    p_pr.add_argument("--nodes", type=int, default=150)
    p_pr.set_defaults(handler=_cmd_profile)

    for alias in ("graphify-record", "jev-record"):
        sub_kwargs: dict[str, Any] = (
            {"help": "Record an observation into .ai/graphify/ and optionally mirror to KG."}
            if alias == "graphify-record"
            else {}
        )
        p_gr = kg_sub.add_parser(alias, **sub_kwargs)
        p_gr.add_argument("--id", required=True, help="Observation ID.")
        p_gr.add_argument("--service", required=True, help="Implicated service or component.")
        p_gr.add_argument("--summary", required=True, help="Concise observation summary.")
        p_gr.add_argument("--symptom", default="")
        p_gr.add_argument("--root-cause", default="")
        p_gr.add_argument("--mirror-tier", default="personal", choices=("personal", "group", "company", "none"))
        p_gr.add_argument("--workspace", "--jev-workspace", dest="workspace", default=None)
        p_gr.set_defaults(handler=_cmd_graphify_record)


def _cmd_queue_list(args: argparse.Namespace) -> int:
    qfile = Path(args.queue_file) if args.queue_file else None
    return _emit(list_queued_writes(status=args.status, tier=args.tier, queue_path=qfile))


def _cmd_queue_approve(args: argparse.Namespace) -> int:
    qfile = Path(args.queue_file) if args.queue_file else None
    ids = list(args.queue_ids or [])
    if args.all:
        ids = [it["queue_id"] for it in list_queued_writes(status="pending", queue_path=qfile)["items"]]
    if not ids:
        return _emit({"ok": False, "error": "Provide one or more queue_ids or pass --all."})
    mr_kw = extract_mr_kwargs(args)
    results = [
        apply_queued_write(qid, reviewed_by=args.reviewed_by, review_note=args.note, queue_path=qfile, **mr_kw)
        for qid in ids
    ]
    return _emit({"status": "applied_batch", "applied_count": len(results), "results": results})


def _cmd_queue_reject(args: argparse.Namespace) -> int:
    qfile = Path(args.queue_file) if args.queue_file else None
    return _emit(reject_queued_write(args.queue_id, reason=args.reason, reviewed_by=args.reviewed_by, queue_path=qfile))


def _cmd_queue_clear(args: argparse.Namespace) -> int:
    qfile = Path(args.queue_file) if args.queue_file else None
    return _emit(clear_resolved_queued_writes(include_pending=bool(args.include_pending), queue_path=qfile))


def _cmd_list_staged(_args: argparse.Namespace) -> int:
    return _emit(list_staged_proposals())


def _cmd_clear_preview(args: argparse.Namespace) -> int:
    return _emit(clear_staged_preview_proposals(proposal_id=args.proposal))


def _cmd_init_tiers(args: argparse.Namespace) -> int:
    tdir = Path(args.tiers_dir) if args.tiers_dir else None
    return _emit(provision_external_tiers(tiers_dir=tdir))


def _cmd_bind_repo(args: argparse.Namespace) -> int:
    return _emit(bind_external_tier_repo(args.tier, Path(args.repo)))


def _cmd_profile(args: argparse.Namespace) -> int:
    return _emit(run_curator_profile_suite(node_count=max(10, int(args.nodes))))


def _cmd_graphify_record(args: argparse.Namespace) -> int:
    return _emit(
        record_graphify_observation(
            obs_id=args.id,
            service=args.service,
            summary=args.summary,
            symptom=args.symptom,
            root_cause=args.root_cause,
            workspace=args.workspace,
            mirror_tier=None if args.mirror_tier == "none" else args.mirror_tier,
        )
    )
