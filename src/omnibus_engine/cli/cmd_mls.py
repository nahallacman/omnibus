# SPDX-License-Identifier: Apache-2.0
"""MLS & boundary-linting CLI commands."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.security.boundary_linter import lint_file
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_mls_commands(subparsers: Any) -> None:
    p_mls = subparsers.add_parser("mls", help="MLS lattice dominance checks and boundary linting.")
    mls_sub = p_mls.add_subparsers(dest="mls_action", required=True)

    p_chk = mls_sub.add_parser("check", help="Check whether subject clearance dominates object label.")
    p_chk.add_argument("--subject", required=True, help="Clearance label, e.g. restricted:finance or 30:ops")
    p_chk.add_argument("--object", required=True, help="Object label, e.g. confidential:finance or 20")
    p_chk.set_defaults(handler=_cmd_mls_check)

    p_lint = mls_sub.add_parser("lint", help="Lint a JSON KG file for boundary, DLP, and credential leaks.")
    p_lint.add_argument("file_path")
    p_lint.add_argument("--tier", default="company")
    p_lint.set_defaults(handler=_cmd_mls_lint)


def _cmd_mls_check(args: argparse.Namespace) -> int:
    reg = ClassificationPolicyRegistry()
    subj = reg.resolve_label(args.subject)
    obj = reg.resolve_label(args.object)
    dominates = subj.dominates(obj)
    _emit({
        "subject": subj.to_dict(),
        "object": obj.to_dict(),
        "dominates": dominates,
        "object_storage_mode": reg.storage_mode_for(obj),
        "allows_external_cloud": reg.allows_external_cloud(obj),
    })
    return 0 if dominates else 1


def _cmd_mls_lint(args: argparse.Namespace) -> int:
    report = lint_file(Path(args.file_path), target_tier=args.tier)
    _emit(report)
    return 0 if report["ok"] else 1
