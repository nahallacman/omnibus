# SPDX-License-Identifier: Apache-2.0
"""Five-tier AI skill discovery, precedence resolution, drift detection, and sync."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import Any

from omnibus_engine.skills.diff import parse_skill_frontmatter
from omnibus_engine.store.factory import atomic_write_text, read_json_safe, write_json_atomic

TIER_PRECEDENCE: tuple[str, ...] = ("company", "group", "personal", "project", "project_local")
TIER_PRIORITY: dict[str, int] = {tier: idx for idx, tier in enumerate(TIER_PRECEDENCE)}
_GOVERNED_TIERS: frozenset[str] = frozenset({"company", "group", "personal", "project"})
_SKILL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_skill_id(skill_id: Any) -> str:
    """Validate a skill identifier against path traversal, separators, and control bytes."""
    sid = str(skill_id or "").strip()
    # Reject empty IDs, path separators, parent traversal, colons, NUL bytes, or non-conforming characters.
    if (
        not sid
        or "/" in sid
        or "\\" in sid
        or ".." in sid
        or ":" in sid
        or "\x00" in sid
        or not _SKILL_ID_RE.fullmatch(sid)
    ):
        raise ValueError(f"Invalid skill_id {skill_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$.")
    return sid


def _has_symlink_component_under(path: Path, base: Path) -> bool:
    cur = path
    while True:
        if cur.is_symlink():
            return True
        if cur == base or cur.parent == cur:
            break
        cur = cur.parent
    return False


def _safe_target_skill_path(dest: Path, skill_id: str) -> Path:
    sid = validate_skill_id(skill_id)
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink target directory '{dest}'.")
    dest_resolved = dest.resolve()
    skill_dir = dest / sid
    installed = skill_dir / "SKILL.md"
    # Block symlink directories/files or any resolved target path escaping the sync destination root.
    if (
        skill_dir.is_symlink()
        or installed.is_symlink()
        or not skill_dir.resolve().is_relative_to(dest_resolved)
        or not installed.resolve().is_relative_to(dest_resolved)
    ):
        raise ValueError(f"Skill target path escapes or symlinks outside '{dest}': {sid!r}")
    return installed


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def discover_skills(root_dir: Path, *, tier: str) -> list[dict[str, Any]]:
    """Discover ``SKILL.md`` files under ``root_dir`` and parse metadata + checksums."""
    if tier not in TIER_PRIORITY:
        raise ValueError(f"Unknown skill tier '{tier}'. Expected one of {TIER_PRECEDENCE}.")
    base = Path(root_dir)
    if base.is_symlink() or not base.is_dir():
        return []
    base_resolved = base.resolve()
    discovered: list[dict[str, Any]] = []
    for skill_file in sorted(base.rglob("SKILL.md")):
        # Skip symlinked SKILL.md files, symlinked parent directories, or paths escaping base.
        if (
            skill_file.is_symlink()
            or not skill_file.is_file()
            or _has_symlink_component_under(skill_file.parent, base)
            or not skill_file.resolve().is_relative_to(base_resolved)
        ):
            continue
        raw = skill_file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        fm, _ = parse_skill_frontmatter(raw)
        skill_id = validate_skill_id(fm.get("id") or fm.get("name") or skill_file.parent.name)
        discovered.append({
            "id": skill_id,
            "name": str(fm.get("name") or skill_id),
            "description": str(fm.get("description") or ""),
            "tier": tier,
            "priority": TIER_PRIORITY[tier],
            "non_overridable": bool(fm.get("non_overridable", False)) if tier in _GOVERNED_TIERS else False,
            "classification": fm.get("classification") or fm.get("security_label") or fm.get("mls_label") or fm.get("mls"),
            "version": str(fm.get("version") or "1.0.0"),
            "source_path": str(skill_file.resolve()),
            "sha256": _sha256_text(raw),
            "content": raw,
        })
    return discovered


def discover_all_sources(tier_dirs: dict[str, Path]) -> list[dict[str, Any]]:
    """Discover skills across all provided ``tier -> directory`` mappings."""
    for tier_key in tier_dirs:
        if tier_key not in TIER_PRIORITY:
            raise ValueError(f"Unknown skill tier '{tier_key}'. Expected one of {TIER_PRECEDENCE}.")
    all_items: list[dict[str, Any]] = []
    for tier in TIER_PRECEDENCE:
        src_dir = tier_dirs.get(tier)
        if src_dir is not None:
            all_items.extend(discover_skills(Path(src_dir), tier=tier))
    return all_items


def resolve_precedence(
    candidates: list[dict[str, Any]],
    *,
    consent_registry: Any | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Resolve winners across 5 tiers honoring ``non_overridable`` locks and consent-gated hash pinning."""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in candidates:
        sid = validate_skill_id(item.get("id"))
        tier = str(item.get("tier") or "").strip()
        if tier not in TIER_PRIORITY:
            raise ValueError(f"Unknown skill tier '{item.get('tier')}' for skill '{sid}'.")
        norm_item = dict(item)
        norm_item["id"] = sid
        norm_item["tier"] = tier
        grouped.setdefault(sid, []).append(norm_item)

    resolved: dict[str, dict[str, Any]] = {}
    blocked_overrides: list[dict[str, Any]] = []
    eff_project = str(project_id or "default")

    for skill_id in sorted(grouped.keys()):
        ordered = sorted(grouped[skill_id], key=lambda x: TIER_PRIORITY[str(x["tier"])])

        # Only governed tiers (company, group, personal, project) may assert non_overridable locks.
        locked_entry = next(
            (entry for entry in ordered if entry.get("non_overridable") and entry["tier"] in _GOVERNED_TIERS),
            None,
        )
        if locked_entry is not None:
            winner = dict(locked_entry)
            winner["locked_by_tier"] = locked_entry["tier"]
            for candidate in ordered:
                if TIER_PRIORITY[candidate["tier"]] > TIER_PRIORITY[locked_entry["tier"]]:
                    blocked_overrides.append({
                        "skill_id": skill_id,
                        "locked_tier": locked_entry["tier"],
                        "blocked_tier": candidate["tier"],
                        "reason": "NON_OVERRIDABLE_SKILL_LOCK",
                    })
            resolved[skill_id] = winner
            continue

        # Gate project_local overrides through consent_registry (project_local can never lock out governed tiers).
        eligible: list[dict[str, Any]] = []
        for candidate in ordered:
            tier = str(candidate["tier"])
            if tier == "project_local" and consent_registry is not None:
                cand_sha = str(candidate.get("sha256") or "").strip().lower()
                consented = bool(cand_sha) and bool(
                    consent_registry.is_consented(eff_project, skill_id, override_sha256=cand_sha)
                )
                if not consented:
                    prior_grant = (
                        consent_registry.get_grant(eff_project, skill_id)
                        if hasattr(consent_registry, "get_grant")
                        else None
                    )
                    reason = "CONSENT_HASH_MISMATCH" if prior_grant is not None else "UNCONSENTED_LOCAL_OVERRIDE"
                    blocked_overrides.append({
                        "skill_id": skill_id,
                        "locked_tier": "project",
                        "blocked_tier": "project_local",
                        "reason": reason,
                    })
                    continue
            eligible.append(candidate)

        if eligible:
            winner = dict(eligible[-1])
            if winner["tier"] == "project_local":
                winner["non_overridable"] = False
            resolved[skill_id] = winner

    return {
        "resolved": resolved,
        "blocked_overrides": blocked_overrides,
    }


def detect_drift(resolved_skills: dict[str, dict[str, Any]], target_dir: Path) -> dict[str, Any]:
    """Compare resolved canonical skills against installed files in ``target_dir``."""
    dest = Path(target_dir)
    if dest.is_symlink():
        raise ValueError(f"Refusing symlink target directory '{dest}'.")
    missing: list[str] = []
    modified: list[str] = []
    up_to_date: list[str] = []

    for skill_id, item in sorted(resolved_skills.items()):
        installed = _safe_target_skill_path(dest, skill_id)
        if not installed.is_file():
            missing.append(skill_id)
            continue
        actual_sha = _sha256_text(installed.read_text(encoding="utf-8", errors="replace"))
        if actual_sha != item["sha256"]:
            modified.append(skill_id)
        else:
            up_to_date.append(skill_id)

    return {
        "has_drift": bool(missing or modified),
        "missing": missing,
        "modified": modified,
        "up_to_date": up_to_date,
    }


def regenerate_manifest(resolved_skills: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Build a serializable manifest (without inline Markdown bodies)."""
    entries = []
    for skill_id in sorted(resolved_skills.keys()):
        item = resolved_skills[skill_id]
        entries.append({
            "id": skill_id,
            "name": item.get("name", skill_id),
            "description": item.get("description", ""),
            "tier": item.get("tier", "company"),
            "version": item.get("version", "1.0.0"),
            "non_overridable": bool(item.get("non_overridable", False)),
            "sha256": item.get("sha256", ""),
            "source_path": item.get("source_path", ""),
        })
    return {
        "schema_version": "2.0.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "skill_count": len(entries),
        "skills": entries,
    }


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    raw = read_json_safe(Path(manifest_path), None)
    return raw if isinstance(raw, dict) else {"schema_version": "2.0.0", "skill_count": 0, "skills": []}


def apply_sync(
    tier_dirs: dict[str, Path],
    target_dir: Path,
    *,
    manifest_path: Path | None = None,
    dry_run: bool = False,
    consent_registry: Any | None = None,
    project_id: str | None = None,
) -> dict[str, Any]:
    """Resolve 5-tier skills and sync winners atomically into ``target_dir``."""
    candidates = discover_all_sources(tier_dirs)
    resolution = resolve_precedence(
        candidates,
        consent_registry=consent_registry,
        project_id=project_id,
    )
    resolved = resolution["resolved"]
    drift = detect_drift(resolved, target_dir)
    written: list[str] = []

    if not dry_run:
        dest = Path(target_dir)
        if dest.is_symlink():
            raise ValueError(f"Refusing symlink target directory '{dest}'.")
        dest.mkdir(parents=True, exist_ok=True)
        for skill_id in sorted(resolved.keys()):
            installed = _safe_target_skill_path(dest, skill_id)
            if skill_id in drift["missing"] or skill_id in drift["modified"]:
                atomic_write_text(installed, resolved[skill_id]["content"])
                written.append(skill_id)

    manifest = regenerate_manifest(resolved)
    if manifest_path is not None and not dry_run:
        write_json_atomic(Path(manifest_path), manifest)

    return {
        "dry_run": dry_run,
        "skill_count": len(resolved),
        "written": written,
        "drift": drift,
        "blocked_overrides": resolution["blocked_overrides"],
        "manifest": manifest,
    }
