# SPDX-License-Identifier: Apache-2.0
"""Self-contained 60-second Omnibus work showcase: delegates to ``omnibus_engine.workflows.demo``."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SAMPLE_VAULT_DIR = REPO_ROOT / "examples" / "sample-vault"


def _bootstrap_import_paths() -> None:
    """Resolve local ``src/`` (and optional ``meshworks`` if present) before editable install."""
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))
    try:
        import meshworks  # noqa: F401
    except ImportError:
        candidates: list[Path | None] = [
            Path(os.environ["OMNIBUS_MESHWORKS_SRC"]) if os.environ.get("OMNIBUS_MESHWORKS_SRC") else None,
            REPO_ROOT.parent / "meshworks" / "src",
            REPO_ROOT.parent.parent / "meshworks" / "src",
            REPO_ROOT.parent.parent.parent / "meshworks" / "src",
        ]
        sibling_wt = REPO_ROOT.parent.parent / "meshworks"
        if sibling_wt.is_dir():
            candidates.extend(sorted(sibling_wt.glob("*/src")))
        for cand in candidates:
            if cand is not None and (cand / "meshworks" / "__init__.py").is_file():
                sys.path.insert(0, str(cand))
                break


def run_demo() -> dict[str, Any]:
    """Execute the full Omnibus multi-source local showcase inside an isolated temporary OMNIBUS_HOME."""
    _bootstrap_import_paths()
    from omnibus_engine.workflows.demo import run_demo as _workflow_run_demo

    vault_dir = SAMPLE_VAULT_DIR if SAMPLE_VAULT_DIR.is_dir() else None
    return _workflow_run_demo(vault_dir=vault_dir)


def format_pretty_summary(report: dict[str, Any]) -> str:
    """Format the demo report as a crisp, executive ASCII terminal summary for live colleague demos."""
    _bootstrap_import_paths()
    from omnibus_engine.workflows.demo import format_pretty_summary as _workflow_format_pretty_summary

    return _workflow_format_pretty_summary(report)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="demo_quickstart.py",
        description="Run the self-contained 60-second Omnibus v2.0 work showcase.",
    )
    parser.add_argument(
        "--pretty",
        "--summary",
        dest="pretty",
        action="store_true",
        help="Render a formatted executive terminal summary table instead of raw JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    report = run_demo()
    if args.pretty:
        print(format_pretty_summary(report))
    else:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
