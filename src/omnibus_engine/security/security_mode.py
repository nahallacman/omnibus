# SPDX-License-Identifier: Apache-2.0
"""Operator-configurable standard vs. secure (zero-oracle) MLS security mode helpers."""

from __future__ import annotations

import os
from typing import Any, NoReturn

SECURITY_MODE_ENV = "OMNIBUS_SECURITY_MODE"
STANDARD_SECURITY_MODE = "standard"
SECURE_SECURITY_MODE = "secure"
VALID_SECURITY_MODES: frozenset[str] = frozenset({
    STANDARD_SECURITY_MODE,
    SECURE_SECURITY_MODE,
})


def resolve_security_mode(explicit: str | None = None) -> str:
    """Resolve and validate ``OMNIBUS_SECURITY_MODE`` (defaults to ``'standard'``, fails closed on unknown values)."""
    raw = explicit if explicit is not None else os.environ.get(SECURITY_MODE_ENV, "")
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {SECURITY_MODE_ENV} value: expected string, got {type(raw).__name__}.")
    norm = raw.strip().lower()
    if not norm:
        return STANDARD_SECURITY_MODE
    if norm not in VALID_SECURITY_MODES:
        raise ValueError(
            f"Unsupported {SECURITY_MODE_ENV} '{raw}'. Expected one of {sorted(VALID_SECURITY_MODES)}."
        )
    return norm


def is_secure_mode(explicit: str | None = None) -> bool:
    """Return True when the effective security mode is ``'secure'``."""
    return resolve_security_mode(explicit) == SECURE_SECURITY_MODE


def raise_clearance_write_denied(action: str, node_id: str, *, security_mode: str | None = None) -> NoReturn:
    """Raise an opaque error in ``'secure'`` mode or a descriptive MLS denial in ``'standard'`` mode."""
    if is_secure_mode(security_mode):
        raise PermissionError("WRITE_REJECTED: Unable to persist mutation under current security policy.")
    raise PermissionError(f"MLS_CLEARANCE_DENIED: Cannot {action} node '{node_id}' above caller clearance.")


def format_upsert_action(replaced: bool, *, security_mode: str | None = None) -> str:
    """Return ``'upserted'`` in ``'secure'`` mode to avoid a create-vs-update existence oracle."""
    if is_secure_mode(security_mode):
        return "upserted"
    return "updated" if replaced else "created"


def format_remove_result(removed: bool, *, security_mode: str | None = None) -> dict[str, Any]:
    """Hide the node-existence boolean in ``'secure'`` mode while preserving ``removed`` in ``'standard'`` mode."""
    if is_secure_mode(security_mode):
        return {"removed": None, "status_detail": "processed"}
    return {"removed": removed}


__all__ = [
    "SECURE_SECURITY_MODE",
    "SECURITY_MODE_ENV",
    "STANDARD_SECURITY_MODE",
    "VALID_SECURITY_MODES",
    "format_remove_result",
    "format_upsert_action",
    "is_secure_mode",
    "raise_clearance_write_denied",
    "resolve_security_mode",
]
