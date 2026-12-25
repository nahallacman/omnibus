# SPDX-License-Identifier: Apache-2.0
"""Omnibus task casting orchestrator delegating model routing and execution to Meshworks v2."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from omnibus_engine.integrations import meshworks_client
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.skills.predump import DEFAULT_CAST_MODELS_PATH


def select_safe_cast_tier(
    *,
    requested_tier: str | None = None,
    security_label: SecurityLabel | None = None,
    config_path: Path | None = None,
    env_zone: str | None = None,
) -> dict[str, Any]:
    """Resolve a v2 cast profile via ``meshworks.models`` with native MLS rank >= 30 clamping."""
    cfg = config_path if config_path is not None else (
        DEFAULT_CAST_MODELS_PATH if DEFAULT_CAST_MODELS_PATH.is_file() else None
    )
    if meshworks_client.has_meshworks_submodule("mw_task_cast"):
        return meshworks_client.select_safe_cast_tier(
            requested_tier=requested_tier,
            security_label=security_label,
            config_path=cfg,
            env_zone=env_zone,
        )
    rank = security_label.rank if security_label is not None else 0
    resolved = meshworks_client.resolve_model_profile(
        requested_tier,
        config_path=cfg,
        classification_rank=rank,
        env_zone=env_zone,
    )
    selected_tier = str(resolved.get("tier") or resolved.get("tier_id") or "small_local")
    resolution = resolved.get("model_resolution") if isinstance(resolved.get("model_resolution"), dict) else {}
    clamped = bool(
        resolved.get("mls_clamped")
        or resolution.get("downgrade_reason") == "mls_external_cloud_clamped"
        or (requested_tier and selected_tier != requested_tier and rank >= 20)
    )
    return {
        "tier": selected_tier,
        "profile": resolved,
        "clamped_by_mls": clamped,
        "original_tier": requested_tier or selected_tier,
    }


def dispatch_task_cast(
    *,
    target: str,
    prompt: str,
    tier: str | None = None,
    security_label: SecurityLabel | None = None,
    config_path: Path | None = None,
    bundle_dir: Path | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Build a Meshworks cast envelope with MLS clamping and optionally execute it."""
    cfg = config_path if config_path is not None else (
        DEFAULT_CAST_MODELS_PATH if DEFAULT_CAST_MODELS_PATH.is_file() else None
    )
    if meshworks_client.has_meshworks_submodule("mw_task_cast"):
        return meshworks_client.dispatch_task_cast(
            target=target,
            prompt=prompt,
            tier=tier,
            security_label=security_label,
            config_path=cfg,
            bundle_dir=bundle_dir,
            dry_run=dry_run,
        )
    rank = security_label.rank if security_label is not None else 0
    selection = select_safe_cast_tier(
        requested_tier=tier,
        security_label=security_label,
        config_path=cfg,
    )
    envelope = meshworks_client.cast_task(
        target=target,
        query=prompt,
        model_tier=selection["tier"],
        models_config_path=cfg,
        bundle_dir=bundle_dir,
        classification_rank=rank,
    )
    result: dict[str, Any] = {
        "selection": selection,
        "envelope": envelope,
        "executed": False,
    }
    if not dry_run:
        result["execution"] = meshworks_client.execute_cast(envelope)
        result["executed"] = True
    return result
