# SPDX-License-Identifier: Apache-2.0
"""Pre-dumped skills bundle compiler using the ``meshworks.models`` v2 catalog."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.kg.context_tree import build_default_decision_tree
from omnibus_engine.skills.sync import discover_all_sources, regenerate_manifest, resolve_precedence
from omnibus_engine.store.factory import OMNIBUS_ROOT, write_json_atomic


def _load_mw_models() -> Any:
    try:
        from meshworks import models as mw_models

        return mw_models
    except ImportError as exc:
        from omnibus_engine.integrations.meshworks_client import MeshworksNotInstalledError

        raise MeshworksNotInstalledError(
            "Optional companion package 'meshworks' (>=2.0) is required for cast-model predump bundles. "
            'Install with `pip install "omnibus-engine[meshworks]"`.'
        ) from exc

DEFAULT_CAST_MODELS_PATH = OMNIBUS_ROOT / "config" / "cast-models.json"
PREDUMP_SCHEMA_VERSION = "brain.predump.v2"


def load_or_default_cast_models_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load Omnibus's ``config/cast-models.json`` via ``meshworks.models``."""
    candidate = Path(config_path) if config_path is not None else DEFAULT_CAST_MODELS_PATH
    mw_models = _load_mw_models()
    if candidate.is_file():
        return mw_models.load_cast_models_registry(models_config_path=candidate)
    return mw_models.load_cast_models_registry()


def compile_predumped_skills_bundle(
    *,
    tier_dirs: dict[str, Path],
    output_dir: Path,
    cast_models_path: Path | None = None,
    decision_tree: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile skills, Meshworks decision-tree.json, and v2 model catalog into an offline bundle."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    candidates = discover_all_sources(tier_dirs)
    resolved = resolve_precedence(candidates)["resolved"]
    manifest = regenerate_manifest(resolved)

    cfg_path = Path(cast_models_path) if cast_models_path is not None else (
        DEFAULT_CAST_MODELS_PATH if DEFAULT_CAST_MODELS_PATH.is_file() else None
    )
    models_cfg = load_or_default_cast_models_config(cfg_path)
    default_tier = str(models_cfg.get("default_tier") or "small_local")
    default_profile = _load_mw_models().resolve_cast_model_profile(
        model_tier=default_tier, models_config_path=cfg_path
    )

    skills_dir = out / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    for skill_id, item in sorted(resolved.items()):
        target = skills_dir / f"{skill_id}.md"
        with open(target, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(str(item.get("content") or "").replace("\r\n", "\n"))

    write_json_atomic(out / "skills-manifest.json", manifest)
    write_json_atomic(out / "cast-models.json", models_cfg)

    tree_doc = decision_tree or build_default_decision_tree(
        skill_ids=sorted(resolved.keys()),
        default_tier=default_tier,
    )
    write_json_atomic(out / "decision-tree.json", tree_doc)

    bundle_index = {
        "schema_version": PREDUMP_SCHEMA_VERSION,
        "compiled_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "default_tier": default_tier,
        "default_model": default_profile.get("model_name", ""),
        "skill_count": len(resolved),
        "artifacts": {
            "manifest": "skills-manifest.json",
            "cast_models": "cast-models.json",
            "decision_tree": "decision-tree.json",
            "skills_dir": "skills",
        },
    }
    write_json_atomic(out / "bundle-index.json", bundle_index)
    return bundle_index
