# SPDX-License-Identifier: Apache-2.0
"""Five-tier ``.ai/`` project layer compiler, consent-gated overrides, and skill telemetry."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
from typing import Any

from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel
from omnibus_engine.skills.diff import parse_skill_frontmatter
from omnibus_engine.skills.promotion import propose_skill_mr
from omnibus_engine.store.factory import read_json_safe, write_json_atomic


@dataclass
class ProjectSlot:
    """Compiled view of a repository's ``.ai/`` governance and knowledge directory."""

    project_id: str
    repo_root: Path
    classification: SecurityLabel
    compartment_locked: bool
    skills_by_id: dict[str, dict[str, Any]] = field(default_factory=dict)
    knowledge_chunks: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manifest_meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "repo_root": str(self.repo_root),
            "classification": self.classification.to_dict(),
            "compartment_locked": self.compartment_locked,
            "skill_count": len(self.skills_by_id),
            "knowledge_chunk_count": len(self.knowledge_chunks),
            "warnings": list(self.warnings),
        }


def inspect_repo_ai_directory(repo_root: Path) -> dict[str, Any]:
    """Inspect a repository's ``.ai/`` layout without modifying any files."""
    root = Path(repo_root).resolve()
    ai_dir = root / ".ai"
    project_json = ai_dir / "project.json"
    skills_dir = ai_dir / "skills"
    return {
        "repo_root": str(root),
        "has_ai_dir": ai_dir.is_dir(),
        "has_project_json": project_json.is_file(),
        "has_skills_dir": skills_dir.is_dir(),
        "skill_files": [str(p.relative_to(root).as_posix()) for p in sorted(skills_dir.rglob("SKILL.md"))]
        if skills_dir.is_dir()
        else [],
    }


def _collect_markdown_chunks(root: Path, source_rel: str) -> list[dict[str, Any]]:
    source_path = (root / source_rel).resolve()
    if not source_path.is_relative_to(root) or not source_path.exists():
        return []
    files = [source_path] if source_path.is_file() else sorted(source_path.rglob("*.md"))
    chunks: list[dict[str, Any]] = []
    for md_file in files:
        if not md_file.is_file() or md_file.name.upper() == "SKILL.MD":
            continue
        text = md_file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        chunks.append({
            "source": md_file.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16],
            "bytes": len(text.encode("utf-8")),
            "preview": text[:240].strip(),
        })
    return chunks


def compile_project_slot(
    repo_root: Path,
    *,
    registry: ClassificationPolicyRegistry | None = None,
) -> ProjectSlot:
    """Compile a repository's ``.ai/`` metadata, skills, and design/plan knowledge chunks."""
    root = Path(repo_root).resolve()
    reg = registry or ClassificationPolicyRegistry()
    warnings: list[str] = []
    project_json_path = root / ".ai" / "project.json"
    meta = read_json_safe(project_json_path, None)

    if not isinstance(meta, dict):
        warnings.append("Missing or invalid .ai/project.json")
        meta = {}

    project_id = str(meta.get("project_id") or root.name).strip()
    raw_cls = meta.get("classification") if isinstance(meta.get("classification"), dict) else {}
    classification = reg.resolve_label(raw_cls)
    compartment_locked = bool(raw_cls.get("compartment_locked", False))

    ingest_sources = meta.get("ingest_sources")
    if not isinstance(ingest_sources, list):
        ingest_sources = [".ai/design", ".ai/plans", ".ai/knowledge", ".ai/skills"]

    skills_by_id: dict[str, dict[str, Any]] = {}
    knowledge_chunks: list[dict[str, Any]] = []

    skills_dir = root / ".ai" / "skills"
    if skills_dir.is_dir():
        for skill_file in sorted(skills_dir.rglob("SKILL.md")):
            raw = skill_file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
            fm, _ = parse_skill_frontmatter(raw)
            sid = str(fm.get("id") or fm.get("name") or skill_file.parent.name).strip()
            skills_by_id[sid] = {
                "id": sid,
                "name": str(fm.get("name") or sid),
                "description": str(fm.get("description") or ""),
                "tier": "project",
                "non_overridable": bool(fm.get("non_overridable", False)),
                "path": skill_file.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            }

    for rel in ingest_sources:
        rel_str = str(rel).strip()
        if not rel_str:
            continue
        target = (root / rel_str).resolve()
        if not target.is_relative_to(root):
            warnings.append(f"Ingest source '{rel_str}' escapes repository root.")
            continue
        if not target.exists():
            continue
        if target.suffix.lower() == ".json":
            doc = read_json_safe(target, None)
            if isinstance(doc, dict) and isinstance(doc.get("skills"), list):
                for entry in doc["skills"]:
                    if isinstance(entry, dict) and entry.get("name"):
                        sid = str(entry["name"])
                        skills_by_id.setdefault(sid, {
                            "id": sid,
                            "name": sid,
                            "description": str(entry.get("description") or ""),
                            "tier": "project",
                            "path": str(entry.get("path") or rel_str),
                        })
        else:
            knowledge_chunks.extend(_collect_markdown_chunks(root, rel_str))

    return ProjectSlot(
        project_id=project_id,
        repo_root=root,
        classification=classification,
        compartment_locked=compartment_locked,
        skills_by_id=skills_by_id,
        knowledge_chunks=knowledge_chunks,
        warnings=warnings,
        manifest_meta=meta,
    )


class OverrideConsentRegistry:
    """Tracks explicit human consent grants with SHA-256 hash pinning for ``project_local`` overrides."""

    def __init__(self, ledger_path: Path | None = None) -> None:
        self._ledger_path = Path(ledger_path) if ledger_path is not None else None
        raw = read_json_safe(self._ledger_path, {}) if self._ledger_path else {}
        self._grants: dict[str, dict[str, Any]] = dict(raw) if isinstance(raw, dict) else {}

    def grant(
        self,
        *,
        project_id: str,
        skill_id: str,
        granted_by: str,
        reason: str,
        override_sha256: str | None = None,
    ) -> dict[str, Any]:
        key = f"{project_id}:{skill_id}"
        pinned_hash = str(override_sha256 or "").strip().lower()
        record = {
            "project_id": project_id,
            "skill_id": skill_id,
            "granted_by": granted_by,
            "reason": reason,
            "override_sha256": pinned_hash,
            "granted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        self._grants[key] = record
        if self._ledger_path is not None:
            write_json_atomic(self._ledger_path, self._grants)
        return record

    def get_grant(self, project_id: str, skill_id: str) -> dict[str, Any] | None:
        rec = self._grants.get(f"{project_id}:{skill_id}")
        return dict(rec) if isinstance(rec, dict) else None

    def revoke(self, project_id: str, skill_id: str) -> bool:
        key = f"{project_id}:{skill_id}"
        if key not in self._grants:
            return False
        del self._grants[key]
        if self._ledger_path is not None:
            write_json_atomic(self._ledger_path, self._grants)
        return True

    def is_consented(
        self,
        project_id: str,
        skill_id: str,
        *,
        override_sha256: str | None = None,
        require_pin: bool = False,
    ) -> bool:
        record = self._grants.get(f"{project_id}:{skill_id}")
        if not isinstance(record, dict):
            return False
        pinned = str(record.get("override_sha256") or "").strip().lower()
        if pinned:
            actual = str(override_sha256 or "").strip().lower()
            # Fail closed when a hash-pinned consent grant is checked without a matching content digest.
            if not actual:
                return False
            return hmac.compare_digest(pinned, actual)
        # Unpinned grants cannot authorize hash-checked project_local overrides or require_pin=True checks.
        if override_sha256 is not None or require_pin:
            return False
        return True


class MultiProjectOmnibusWorkspace:
    """Manages multiple compiled ``ProjectSlot`` instances with compartment isolation."""

    def __init__(self) -> None:
        self._slots: dict[str, ProjectSlot] = {}

    def register_repo(self, repo_root: Path) -> ProjectSlot:
        slot = compile_project_slot(repo_root)
        self._slots[slot.project_id] = slot
        return slot

    def get_slot(self, project_id: str) -> ProjectSlot | None:
        return self._slots.get(project_id)

    def list_slots(self) -> list[dict[str, Any]]:
        return [slot.to_dict() for slot in self._slots.values()]


class SkillTelemetryEngine:
    """Records lightweight skill invocation counters and success rates."""

    def __init__(self) -> None:
        self._stats: dict[str, dict[str, int]] = {}

    def record(self, skill_id: str, *, succeeded: bool = True) -> dict[str, int]:
        bucket = self._stats.setdefault(skill_id, {"invocations": 0, "successes": 0, "failures": 0})
        bucket["invocations"] += 1
        if succeeded:
            bucket["successes"] += 1
        else:
            bucket["failures"] += 1
        return dict(bucket)

    def snapshot(self) -> dict[str, dict[str, int]]:
        return {k: dict(v) for k, v in sorted(self._stats.items())}


def propose_skill_promotion(
    *,
    skill_id: str,
    before_markdown: str,
    after_markdown: str,
    target_tier: str = "group",
) -> dict[str, Any]:
    """Propose promoting a project skill upward via ``propose_skill_mr``."""
    return propose_skill_mr(
        skill_id=skill_id,
        before_markdown=before_markdown,
        after_markdown=after_markdown,
        target_tier=target_tier,
    )
