# SPDX-License-Identifier: Apache-2.0
"""Standalone zero-dependency CLI wrapper for Omnibus public clean-room hygiene checks.

Works directly from a repository checkout without ``pip install -e .`` or third-party
dependencies so Git hooks (``pre-commit``, ``commit-msg``, ``pre-push``) stay fast
and portable across Linux, macOS, and Windows.

Enforces generic built-in hygiene patterns alongside optional strictly local-only
custom rules loaded via ``--rules-file``, ``OMNIBUS_HYGIENE_RULES_FILE``,
``.omnibus-hygiene.local.json``, or ``~/.omnibus/hygiene-rules.local.json``.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
PUBLIC_HYGIENE_PATH = SRC_DIR / "omnibus_engine" / "security" / "public_hygiene.py"


def _load_public_hygiene() -> Any:
    """Import ``omnibus_engine.security.public_hygiene`` with a zero-dependency direct fallback."""
    src_str = str(SRC_DIR)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        from omnibus_engine.security import public_hygiene as mod

        return mod
    except ImportError:
        spec = importlib.util.spec_from_file_location("omnibus_public_hygiene_standalone", PUBLIC_HYGIENE_PATH)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load public hygiene module at {PUBLIC_HYGIENE_PATH}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def main(argv: Sequence[str] | None = None) -> int:
    mod = _load_public_hygiene()
    return int(mod.run_hygiene_cli(argv, prog="lint_public_hygiene.py"))


if __name__ == "__main__":
    raise SystemExit(main())
