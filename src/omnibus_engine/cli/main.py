# SPDX-License-Identifier: Apache-2.0
"""Unified Omnibus v2 CLI entrypoint (``omnibus = omnibus_engine.cli.main:main``)."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from omnibus_engine import __version__
from omnibus_engine.cli.cmd_auth import register_auth_commands
from omnibus_engine.cli.cmd_central import register_central_commands
from omnibus_engine.cli.cmd_core import register_core_commands
from omnibus_engine.cli.cmd_integrations import register_integration_commands
from omnibus_engine.cli.cmd_kg import register_kg_commands
from omnibus_engine.cli.cmd_mls import register_mls_commands
from omnibus_engine.cli.cmd_onboard import register_onboard_commands
from omnibus_engine.cli.cmd_ops import register_ops_commands
from omnibus_engine.cli.cmd_skills import register_skills_commands
from omnibus_engine.cli.cmd_sources import register_sources_commands
from omnibus_engine.cli.cmd_usage import register_usage_commands
from omnibus_engine.cli.cmd_workflows import register_workflow_commands


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="omnibus",
        description="Omnibus v2 — Knowledge Graph, MLS Security, Skill Governance & Operations CLI.",
    )
    parser.add_argument("--version", action="version", version=f"omnibus-engine {__version__}")
    parser.add_argument(
        "--dsn",
        default=None,
        help="State store DSN (postgresql://...) or local SQLite directory/file path.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    register_core_commands(subparsers)
    register_kg_commands(subparsers)
    register_skills_commands(subparsers)
    register_mls_commands(subparsers)
    register_central_commands(subparsers)
    register_ops_commands(subparsers)
    register_onboard_commands(subparsers)
    register_integration_commands(subparsers)
    register_sources_commands(subparsers)
    register_usage_commands(subparsers)
    register_workflow_commands(subparsers)
    register_auth_commands(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 2
    return int(handler(args))


if __name__ == "__main__":
    sys.exit(main())
