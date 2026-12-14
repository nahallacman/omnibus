# SPDX-License-Identifier: Apache-2.0
"""Skills CLI commands: sync, diff, scan, predump, project-inspect."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.skills.diff import diff_skill
from omnibus_engine.skills.predump import compile_predumped_skills_bundle
from omnibus_engine.skills.project_layer import compile_project_slot
from omnibus_engine.skills.security_scanner import scan_skills_with_skillspector
from omnibus_engine.skills.sync import apply_sync


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_skills_commands(subparsers: Any) -> None:
    p_sk = subparsers.add_parser("skills", help="Sync, diff, scan, and pre-dump governed AI skills.")
    sk_sub = p_sk.add_subparsers(dest="skills_action", required=True)

    p_sync = sk_sub.add_parser("sync", help="Resolve and sync skills into a target directory.")
    p_sync.add_argument("--company-dir", default=None)
    p_sync.add_argument("--group-dir", default=None)
    p_sync.add_argument("--personal-dir", default=None)
    p_sync.add_argument("--project-dir", default=None)
    p_sync.add_argument("--target", required=True)
    p_sync.add_argument("--dry-run", action="store_true")
    p_sync.set_defaults(handler=_cmd_skills_sync)

    p_diff = sk_sub.add_parser("diff", help="Compute semantic diff between two SKILL.md files.")
    p_diff.add_argument("before_file")
    p_diff.add_argument("after_file")
    p_diff.add_argument("--skill-id", default="skill")
    p_diff.set_defaults(handler=_cmd_skills_diff)

    p_scan = sk_sub.add_parser("scan", help="Run MLS-clamped SkillSpector security checks.")
    p_scan.add_argument("target_path")
    p_scan.add_argument("--receipt", default=None)
    p_scan.set_defaults(handler=_cmd_skills_scan)

    p_pre = sk_sub.add_parser("predump", help="Compile an offline pre-dumped skills bundle.")
    p_pre.add_argument("--source-dir", required=True)
    p_pre.add_argument("--output-dir", required=True)
    p_pre.set_defaults(handler=_cmd_skills_predump)

    p_proj = sk_sub.add_parser("project-inspect", help="Compile a repository's .ai/ project slot.")
    p_proj.add_argument("repo_root", nargs="?", default=".")
    p_proj.set_defaults(handler=_cmd_skills_project_inspect)


def _cmd_skills_sync(args: argparse.Namespace) -> int:
    tier_dirs: dict[str, Path] = {}
    for tier, attr in (
        ("company", "company_dir"),
        ("group", "group_dir"),
        ("personal", "personal_dir"),
        ("project", "project_dir"),
    ):
        val = getattr(args, attr, None)
        if val:
            tier_dirs[tier] = Path(val)
    result = apply_sync(tier_dirs, Path(args.target), dry_run=bool(args.dry_run))
    return _emit(result)


def _cmd_skills_diff(args: argparse.Namespace) -> int:
    before = Path(args.before_file).read_text(encoding="utf-8", errors="replace")
    after = Path(args.after_file).read_text(encoding="utf-8", errors="replace")
    return _emit(diff_skill(before, after, skill_id=args.skill_id))


def _cmd_skills_scan(args: argparse.Namespace) -> int:
    receipt_path = Path(args.receipt) if args.receipt else None
    result = scan_skills_with_skillspector(Path(args.target_path), receipt_path=receipt_path)
    _emit(result)
    return 0 if result["ok"] else 1


def _cmd_skills_predump(args: argparse.Namespace) -> int:
    result = compile_predumped_skills_bundle(
        tier_dirs={"project": Path(args.source_dir)},
        output_dir=Path(args.output_dir),
    )
    return _emit(result)


def _cmd_skills_project_inspect(args: argparse.Namespace) -> int:
    slot = compile_project_slot(Path(args.repo_root))
    return _emit(slot.to_dict())
