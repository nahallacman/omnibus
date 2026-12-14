# SPDX-License-Identifier: Apache-2.0
"""Skill watch loop and incremental Knowledge Graph skill synchronization."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from omnibus_engine.skills.sync import TIER_PRECEDENCE, apply_sync
from omnibus_engine.store.factory import read_json_safe
from omnibus_engine.store.protocol import OmnibusStateStore


def load_config(config_path: Path) -> dict[str, Any]:
    """Load a skill watch JSON config, returning defaults if absent."""
    cfg = read_json_safe(Path(config_path), None)
    return cfg if isinstance(cfg, dict) else {"poll_seconds": 30, "sources": {}}


def resolve_sync_sources(config: dict[str, Any], *, base_dir: Path | None = None) -> dict[str, Path]:
    """Resolve configured tier directories into normalized ``Path`` entries."""
    sources = config.get("sources") if isinstance(config.get("sources"), dict) else {}
    resolved: dict[str, Path] = {}
    root = Path(base_dir) if base_dir is not None else Path.cwd()
    for tier in TIER_PRECEDENCE:
        raw = sources.get(tier)
        if not raw:
            continue
        p = Path(str(raw))
        resolved[tier] = p if p.is_absolute() else (root / p)
    return resolved


def compute_local_source_fingerprint(tier_dirs: dict[str, Path]) -> str:
    """Compute a deterministic fingerprint over all ``SKILL.md`` files across tier dirs."""
    hasher = hashlib.sha256()
    for tier in TIER_PRECEDENCE:
        src_dir = tier_dirs.get(tier)
        if src_dir is None or not Path(src_dir).is_dir():
            continue
        for skill_file in sorted(Path(src_dir).rglob("SKILL.md")):
            rel = skill_file.relative_to(src_dir).as_posix()
            stat = skill_file.stat()
            hasher.update(f"{tier}:{rel}:{stat.st_size}:{int(stat.st_mtime_ns)}\n".encode("utf-8"))
    return hasher.hexdigest()


def sync_and_update_knowledge_graph(
    *,
    tier_dirs: dict[str, Path],
    target_dir: Path,
    store: OmnibusStateStore | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Run ``apply_sync`` and mirror resolved skills into ``OmnibusStateStore`` KG nodes."""
    result = apply_sync(tier_dirs, target_dir, manifest_path=manifest_path)
    if store is not None:
        manifest = result["manifest"]
        store.save_skills_manifest(manifest)
        for skill in manifest.get("skills", []):
            store.upsert_kg_node(
                {
                    "id": f"skill:{skill['id']}",
                    "label": skill.get("name", skill["id"]),
                    "kind": "skill",
                    "summary": skill.get("description", ""),
                    "metadata": {"version": skill.get("version", "1.0.0"), "sha256": skill.get("sha256", "")},
                },
                tier=str(skill.get("tier") or "personal"),
            )
    return result


def run_watch_tick(
    *,
    tier_dirs: dict[str, Path],
    target_dir: Path,
    previous_fingerprint: str = "",
    store: OmnibusStateStore | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Execute one idempotent watch cycle; skips sync if fingerprint is unchanged."""
    current = compute_local_source_fingerprint(tier_dirs)
    if previous_fingerprint and current == previous_fingerprint:
        return {"changed": False, "fingerprint": current, "sync": None}
    sync_result = sync_and_update_knowledge_graph(
        tier_dirs=tier_dirs,
        target_dir=target_dir,
        store=store,
        manifest_path=manifest_path,
    )
    return {"changed": True, "fingerprint": current, "sync": sync_result}
