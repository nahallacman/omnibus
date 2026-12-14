# SPDX-License-Identifier: Apache-2.0
"""Workstation initialization and project onboarding CLI commands."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.store.factory import create_store
from omnibus_engine.workflows.bootstrap import bootstrap_workstation
from omnibus_engine.workflows.onboarding import onboard_project


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_onboard_commands(subparsers: Any) -> None:
    p_init = subparsers.add_parser("init", help="Bootstrap private OMNIBUS_HOME, keystore, and external KG tiers.")
    p_init.add_argument(
        "--mode",
        choices=("local", "central", "remote"),
        default=None,
        help="Workstation operating mode: local standalone (default) or remote/central API sync.",
    )
    p_init.add_argument("--url", default=None, help="Optional central Omnibus API base URL (triggers remote OIDC sync).")
    p_init.add_argument("--opscryer-url", default=None, help="Optional OpsCryer UI base URL for KG deep links.")
    p_init.add_argument("--home", default=None)
    p_init.add_argument("--tiers-dir", default=None)
    p_init.add_argument("--ca-file", default="")
    p_init.add_argument("--allow-insecure-http", action="store_true")
    p_init.add_argument("--login-hint", default="")
    p_init.add_argument("--no-browser", action="store_true")
    p_init.set_defaults(handler=_cmd_init)

    p_onboard = subparsers.add_parser("onboard", help="Scaffold .ai/project.json and register a project.")
    p_onboard.add_argument("repo_root", nargs="?", default=".")
    p_onboard.add_argument("--project-id", default=None)
    p_onboard.add_argument("--rank", type=int, default=0)
    p_onboard.set_defaults(handler=_cmd_onboard)


def _cmd_init(args: argparse.Namespace) -> int:
    home = Path(args.home) if args.home else None
    tiers = Path(args.tiers_dir) if args.tiers_dir else None
    return _emit(
        bootstrap_workstation(
            home=home,
            tiers_dir=tiers,
            mode=args.mode,
            central_url=args.url,
            opscryer_url=args.opscryer_url,
            ca_file=args.ca_file,
            allow_insecure_http=bool(args.allow_insecure_http),
            login_hint=args.login_hint,
            open_browser=not bool(args.no_browser),
        )
    )


def _cmd_onboard(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(
            onboard_project(
                store,
                Path(args.repo_root),
                project_id=args.project_id,
                rank=args.rank,
            )
        )
    finally:
        store.close()
