# SPDX-License-Identifier: Apache-2.0
"""Packaged synthetic sample data assets shipped inside ``omnibus-engine`` wheels."""

from __future__ import annotations

from pathlib import Path


def get_sample_vault_dir() -> Path:
    """Return the packaged synthetic sample Obsidian vault directory inside ``omnibus_engine.data``."""
    return Path(__file__).resolve().parent / "sample_vault"


__all__ = ["get_sample_vault_dir"]
