# SPDX-License-Identifier: Apache-2.0
"""Pre-dumped skills bundle compiler with MLS clearance filtering and optional Meshworks catalog."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from omnibus_engine.kg.context_tree import build_default_decision_tree
from omnibus_engine.kg.graphify_bridge import load_graphify_observations_and_playbooks
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel
from omnibus_engine.skills.sync import discover_all_sources, regenerate_manifest, resolve_precedence, validate_skill_id
from omnibus_engine.store.factory import OMNIBUS_ROOT, atomic_write_text, write_json_atomic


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
PREDUMP_SCHEMA_VERSION = "omnibus.predump.v2"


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
    clearance_rank: int | None = None,
    clearance_compartments: Iterable[str] | None = None,
    project_repo: Path | None = None,
    graphify_workspace: Path | None = None,
    skill_filter: Iterable[str] | None = None,
    consent_registry: Any | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Compile MLS-filtered skills, decision-tree.json, and v2 model catalog into an offline bundle."""
    out = Path(output_dir)
    if out.is_symlink():
        raise ValueError(f"Refusing symlink output directory '{out}'.")
    out.mkdir(parents=True, exist_ok=True)

    eff_tier_dirs = dict(tier_dirs)
    if project_repo is not None:
        proj_skills = Path(project_repo) / ".ai" / "skills"
        if proj_skills.is_dir() and not proj_skills.is_symlink():
            eff_tier_dirs["project"] = proj_skills

    candidates = discover_all_sources(eff_tier_dirs)
    # Never silently bundle unconsented project_local overrides when no consent_registry is supplied.
    if consent_registry is None:
        candidates = [c for c in candidates if str(c.get("tier") or "") != "project_local"]
    resolved = resolve_precedence(
        candidates,
        consent_registry=consent_registry,
        project_id=project_id,
    )["resolved"]

    allow_ids = {str(s).strip() for s in (skill_filter or ()) if str(s).strip()}
    if allow_ids:
        resolved = {sid: item for sid, item in resolved.items() if sid in allow_ids}

    filtered_by_mls = 0
    if clearance_rank is not None:
        reg = ClassificationPolicyRegistry()
        clearance = SecurityLabel(
            int(clearance_rank),
            frozenset(str(c).strip().lower() for c in (clearance_compartments or ()) if str(c).strip()),
        )
        kept: dict[str, dict[str, Any]] = {}
        for sid, item in resolved.items():
            label = SecurityLabel(0)
            for key in ("security_label", "mls_label", "mls", "classification"):
                raw_cls = item.get(key)
                if raw_cls is None:
                    continue
                try:
                    label = label.join(reg.resolve_label(raw_cls))
                except (ValueError, TypeError):
                    # Fail closed on malformed MLS carriers so invalid labels are never bundled as public.
                    label = SecurityLabel(100, label.compartments)
            if clearance.dominates(label):
                kept[sid] = item
            else:
                filtered_by_mls += 1
        resolved = kept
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
    if skills_dir.is_symlink():
        raise ValueError(f"Refusing symlink skills directory '{skills_dir}'.")
    skills_dir.mkdir(parents=True, exist_ok=True)
    skills_dir_resolved = skills_dir.resolve()
    for skill_id, item in sorted(resolved.items()):
        sid = validate_skill_id(skill_id)
        target = skills_dir / f"{sid}.md"
        # Reject symlinks or any resolved path escaping skills_dir before writing atomically.
        if target.is_symlink() or not target.resolve().is_relative_to(skills_dir_resolved):
            raise ValueError(f"Refusing symlink or escaping predump skill target '{target}'.")
        atomic_write_text(target, str(item.get("content") or ""))

    write_json_atomic(out / "skills-manifest.json", manifest)
    write_json_atomic(out / "cast-models.json", models_cfg)

    tree_doc = decision_tree or build_default_decision_tree(
        skill_ids=sorted(resolved.keys()),
        default_tier=default_tier,
    )
    write_json_atomic(out / "decision-tree.json", tree_doc)

    graphify_count = 0
    if graphify_workspace is not None:
        gdata = load_graphify_observations_and_playbooks(graphify_workspace)
        graphify_count = len(gdata["observations"]) + len(gdata["playbooks"])
        write_json_atomic(out / "graphify-context.json", gdata)

    bundle_index = {
        "schema_version": PREDUMP_SCHEMA_VERSION,
        "compiled_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "default_tier": default_tier,
        "default_model": default_profile.get("model_name", ""),
        "skill_count": len(resolved),
        "filtered_by_mls": filtered_by_mls,
        "graphify_items_included": graphify_count,
        "artifacts": {
            "manifest": "skills-manifest.json",
            "cast_models": "cast-models.json",
            "decision_tree": "decision-tree.json",
            "skills_dir": "skills",
        },
    }
    write_json_atomic(out / "bundle-index.json", bundle_index)
    return bundle_index
