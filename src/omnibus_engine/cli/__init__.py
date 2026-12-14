# SPDX-License-Identifier: Apache-2.0
"""Omnibus v2 CLI package (lazy re-exports to prevent runpy RuntimeWarning)."""

from __future__ import annotations

from typing import Any

__all__ = ["build_parser", "main"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from omnibus_engine.cli import main as _main_mod

        return getattr(_main_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
