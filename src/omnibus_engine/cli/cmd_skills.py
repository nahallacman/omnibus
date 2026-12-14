# SPDX-License-Identifier: Apache-2.0
"""Skills CLI commands: sync, diff, drift, watch, scan, predump, classify, propose-mr, review, compare-scopes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.skills.diff import build_review_summary, diff_skill
from omnibus_engine.skills.predump import compile_predumped_skills_bundle
from omnibus_engine.skills.project_layer import compile_project_slot
from omnibus_engine.skills.promotion import SkillReviewEngine, classify_skill_tier, propose_skill_mr
from omnibus_engine.skills.security_scanner import SkillScanPolicy, scan_skills_with_skillspector
from omnibus_engine.skills.sync import apply_sync, detect_drift, discover_all_sources, resolve_precedence
from omnibus_engine.skills.watch import (
    ack_watch_alert,
    list_watch_alerts,
    load_config,
    resolve_sync_sources,
    run_watch_loop,
    run_watch_tick,
)
from omnibus_engine.store.factory import create_store


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _collect_tier_dirs(args: argparse.Namespace) -> dict[str, Path]:
    tier_dirs: dict[str, Path] = {}
    for tier, attr in (
        ("company", "company_dir"),
        ("group", "group_dir"),
        ("personal", "personal_dir"),
        ("project", "project_dir"),
        ("project_local", "project_local_dir"),
    ):
        val = getattr(args, attr, None)
        if val:
            tier_dirs[tier] = Path(val)
    return tier_dirs


def _add_tier_dir_args(parser: argparse.ArgumentParser, *, include_local: bool = False) -> None:
    parser.add_argument("--company-dir", default=None)
    parser.add_argument("--group-dir", default=None)
    parser.add_argument("--personal-dir", default=None)
    parser.add_argument("--project-dir", default=None)
    if include_local:
        parser.add_argument("--project-local-dir", default=None)


def register_skills_commands(subparsers: Any) -> None:
    p_sk = subparsers.add_parser("skills", help="Sync, diff, drift, watch, scan, review, and pre-dump governed AI skills.")
    sk_sub = p_sk.add_subparsers(dest="skills_action", required=True)

    p_sync = sk_sub.add_parser("sync", help="Resolve and sync skills into a target directory.")
    _add_tier_dir_args(p_sync)
    p_sync.add_argument("--target", required=True)
    p_sync.add_argument("--dry-run", action="store_true")
    p_sync.set_defaults(handler=_cmd_skills_sync)

    p_diff = sk_sub.add_parser("diff", help="Compute semantic diff between two SKILL.md files.")
    p_diff.add_argument("before_file")
    p_diff.add_argument("after_file")
    p_diff.add_argument("--skill-id", default="skill")
    p_diff.set_defaults(handler=_cmd_skills_diff)

    p_drift = sk_sub.add_parser("drift", help="Detect drift between resolved skill tiers and installed target directory.")
    _add_tier_dir_args(p_drift)
    p_drift.add_argument("--target", required=True)
    p_drift.set_defaults(handler=_cmd_skills_drift)

    p_watch = sk_sub.add_parser("watch", help="Watch skill tiers for changes, sync KG, or manage watch alerts.")
    _add_tier_dir_args(p_watch)
    p_watch.add_argument("--config", default=None)
    p_watch.add_argument("--target", default=None)
    p_watch.add_argument("--once", action="store_true")
    p_watch.add_argument("--interval", type=float, default=5.0)
    p_watch.add_argument("--max-iterations", type=int, default=1)
    p_watch.add_argument("--list-alerts", action="store_true")
    p_watch.add_argument("--ack-alert", default=None)
    p_watch.set_defaults(handler=_cmd_skills_watch)

    p_scan = sk_sub.add_parser("scan", help="Run MLS-clamped SkillSpector SARIF & local DLP security checks.")
    p_scan.add_argument("target_path")
    p_scan.add_argument("--receipt", default=None)
    p_scan.add_argument("--osv-db-path", default="")
    p_scan.add_argument("--max-risk-score", type=int, default=None)
    p_scan.add_argument("--quarantine-dir", default="")
    p_scan.add_argument("--allow-remote", action="store_true")
    p_scan.add_argument("--no-cli", action="store_true")
    p_scan.set_defaults(handler=_cmd_skills_scan)

    p_pre = sk_sub.add_parser("predump", help="Compile an MLS-filtered offline pre-dumped skills bundle.")
    p_pre.add_argument("--source-dir", default=None)
    _add_tier_dir_args(p_pre)
    p_pre.add_argument("--output-dir", required=True)
    p_pre.add_argument("--project-repo", default=None)
    p_pre.add_argument("--graphify-workspace", default=None)
    p_pre.add_argument("--clearance-rank", type=int, default=None)
    p_pre.add_argument("--compartments", default="")
    p_pre.add_argument("--skill", action="append", default=[])
    p_pre.set_defaults(handler=_cmd_skills_predump)

    p_proj = sk_sub.add_parser("project-inspect", help="Compile a repository's .ai/ project slot.")
    p_proj.add_argument("repo_root", nargs="?", default=".")
    p_proj.set_defaults(handler=_cmd_skills_project_inspect)

    p_cls = sk_sub.add_parser("classify", help="Infer target governance tier from a SKILL.md file.")
    p_cls.add_argument("skill_file")
    p_cls.add_argument("--default-tier", default="group")
    p_cls.set_defaults(handler=_cmd_skills_classify)

    p_pmr = sk_sub.add_parser("propose-mr", help="Validate DLP and prepare a human-review skill promotion MR proposal.")
    p_pmr.add_argument("--skill-id", required=True)
    p_pmr.add_argument("--before-file", required=True)
    p_pmr.add_argument("--after-file", required=True)
    p_pmr.add_argument("--target-tier", default="group")
    p_pmr.set_defaults(handler=_cmd_skills_propose_mr)

    p_rev = sk_sub.add_parser("review", help="Compute required human quorum and render a skill review summary.")
    p_rev.add_argument("--before-file", required=True)
    p_rev.add_argument("--after-file", required=True)
    p_rev.add_argument("--skill-id", default="skill")
    p_rev.add_argument("--target-tier", default="group")
    p_rev.add_argument("--approve-as", default=None)
    p_rev.set_defaults(handler=_cmd_skills_review)

    p_cmp = sk_sub.add_parser("compare-scopes", help="Compare precedence winners and blocked overrides across skill scopes.")
    _add_tier_dir_args(p_cmp, include_local=True)
    p_cmp.set_defaults(handler=_cmd_skills_compare_scopes)


def _cmd_skills_sync(args: argparse.Namespace) -> int:
    result = apply_sync(_collect_tier_dirs(args), Path(args.target), dry_run=bool(args.dry_run))
    return _emit(result)


def _cmd_skills_diff(args: argparse.Namespace) -> int:
    before = Path(args.before_file).read_text(encoding="utf-8", errors="replace")
    after = Path(args.after_file).read_text(encoding="utf-8", errors="replace")
    return _emit(diff_skill(before, after, skill_id=args.skill_id))


def _cmd_skills_drift(args: argparse.Namespace) -> int:
    candidates = discover_all_sources(_collect_tier_dirs(args))
    resolution = resolve_precedence(candidates)
    drift = detect_drift(resolution["resolved"], Path(args.target))
    _emit({"drift": drift, "blocked_overrides": resolution["blocked_overrides"]})
    return 1 if drift["has_drift"] else 0


def _cmd_skills_watch(args: argparse.Namespace) -> int:
    if args.list_alerts:
        return _emit(list_watch_alerts())
    if args.ack_alert:
        return _emit(ack_watch_alert(args.ack_alert))
    tier_dirs = _collect_tier_dirs(args)
    if args.config:
        cfg = load_config(Path(args.config))
        cfg_dirs = resolve_sync_sources(cfg, base_dir=Path(args.config).parent)
        cfg_dirs.update(tier_dirs)
        tier_dirs = cfg_dirs
    if not args.target:
        _emit({"ok": False, "error": "--target is required for watch sync ticks."})
        return 2
    store = create_store(args.dsn)
    try:
        if args.once:
            return _emit(run_watch_tick(tier_dirs=tier_dirs, target_dir=Path(args.target), store=store))
        return _emit(
            run_watch_loop(
                tier_dirs=tier_dirs,
                target_dir=Path(args.target),
                interval_seconds=args.interval,
                max_iterations=args.max_iterations,
                store=store,
            )
        )
    finally:
        store.close()


def _cmd_skills_scan(args: argparse.Namespace) -> int:
    receipt_path = Path(args.receipt) if args.receipt else None
    policy = SkillScanPolicy(
        allow_remote_scanner=bool(args.allow_remote),
        osv_db_path=str(args.osv_db_path or ""),
        max_risk_score=args.max_risk_score,
        quarantine_dir=str(args.quarantine_dir or ""),
    )
    result = scan_skills_with_skillspector(
        Path(args.target_path),
        policy=policy,
        receipt_path=receipt_path,
        use_external_cli=not bool(args.no_cli),
    )
    _emit(result)
    return 0 if result["ok"] else 1


def _cmd_skills_predump(args: argparse.Namespace) -> int:
    tier_dirs = _collect_tier_dirs(args)
    if args.source_dir and "project" not in tier_dirs:
        tier_dirs["project"] = Path(args.source_dir)
    comps = [c.strip() for c in str(args.compartments or "").split(",") if c.strip()]
    result = compile_predumped_skills_bundle(
        tier_dirs=tier_dirs,
        output_dir=Path(args.output_dir),
        clearance_rank=args.clearance_rank,
        clearance_compartments=comps or None,
        project_repo=Path(args.project_repo) if args.project_repo else None,
        graphify_workspace=Path(args.graphify_workspace) if args.graphify_workspace else None,
        skill_filter=args.skill or None,
    )
    return _emit(result)


def _cmd_skills_project_inspect(args: argparse.Namespace) -> int:
    slot = compile_project_slot(Path(args.repo_root))
    return _emit(slot.to_dict())


def _cmd_skills_classify(args: argparse.Namespace) -> int:
    text = Path(args.skill_file).read_text(encoding="utf-8", errors="replace")
    tier = classify_skill_tier(text, default_tier=args.default_tier)
    return _emit({"skill_file": args.skill_file, "target_tier": tier})


def _cmd_skills_propose_mr(args: argparse.Namespace) -> int:
    before = Path(args.before_file).read_text(encoding="utf-8", errors="replace")
    after = Path(args.after_file).read_text(encoding="utf-8", errors="replace")
    return _emit(
        propose_skill_mr(
            skill_id=args.skill_id,
            before_markdown=before,
            after_markdown=after,
            target_tier=args.target_tier,
        )
    )


def _cmd_skills_review(args: argparse.Namespace) -> int:
    before = Path(args.before_file).read_text(encoding="utf-8", errors="replace")
    after = Path(args.after_file).read_text(encoding="utf-8", errors="replace")
    report = diff_skill(before, after, skill_id=args.skill_id)
    engine = SkillReviewEngine()
    required = engine.required_approvals(
        target_tier=args.target_tier,
        impact=report["impact"],
        breaking=report["breaking"],
    )
    approval = (
        engine.record_human_approval(args.skill_id, args.approve_as, is_human=True)
        if args.approve_as
        else None
    )
    return _emit({
        "skill_id": args.skill_id,
        "target_tier": args.target_tier,
        "required_human_approvals": required,
        "approval": approval,
        "diff": report,
        "summary_markdown": build_review_summary(report),
    })


def _cmd_skills_compare_scopes(args: argparse.Namespace) -> int:
    candidates = discover_all_sources(_collect_tier_dirs(args))
    resolution = resolve_precedence(candidates)
    winners = {
        sid: {
            "tier": item.get("tier"),
            "version": item.get("version"),
            "non_overridable": bool(item.get("non_overridable", False)),
            "sha256": item.get("sha256"),
        }
        for sid, item in sorted(resolution["resolved"].items())
    }
    return _emit({
        "candidate_count": len(candidates),
        "resolved_count": len(winners),
        "winners": winners,
        "blocked_overrides": resolution["blocked_overrides"],
    })
