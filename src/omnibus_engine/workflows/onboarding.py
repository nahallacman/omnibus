# SPDX-License-Identifier: Apache-2.0
"""Project onboarding scaffolder for ``.ai/project.json`` and Brain registry intake."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from omnibus_engine.skills.project_layer import compile_project_slot
from omnibus_engine.store.factory import write_json_atomic
from omnibus_engine.store.protocol import OmnibusStateStore


def scaffold_project_ai_metadata(
    repo_root: Path,
    *,
    project_id: str | None = None,
    rank: int = 0,
    compartments: list[str] | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create ``.ai/project.json`` for a repository and compile its initial ``ProjectSlot``."""
    root = Path(repo_root).resolve()
    pid = (project_id or root.name).strip().lower()
    target = root / ".ai" / "project.json"
    if not target.exists() or overwrite:
        payload = {
            "schema_version": "brain-project-ai/v1",
            "project_id": pid,
            "classification": {
                "rank": int(rank),
                "compartments": sorted({c.strip().lower() for c in (compartments or []) if c.strip()}),
                "compartment_locked": bool(compartments),
            },
            "uncontrolled_opt_in": rank == 0,
            "ingest_sources": [".ai/design", ".ai/plans", ".ai/skills"],
        }
        write_json_atomic(target, payload)
    slot = compile_project_slot(root)
    return {"project_json": str(target), "slot": slot.to_dict()}


def onboard_project(
    store: OmnibusStateStore,
    repo_root: Path,
    *,
    project_id: str | None = None,
    rank: int = 0,
    compartments: list[str] | None = None,
) -> dict[str, Any]:
    """Scaffold ``.ai/`` metadata and register the project inside ``OmnibusStateStore``."""
    scaffold = scaffold_project_ai_metadata(
        repo_root,
        project_id=project_id,
        rank=rank,
        compartments=compartments,
    )
    slot = scaffold["slot"]
    saved = store.upsert_project({
        "id": slot["project_id"],
        "name": slot["project_id"],
        "repo_root": str(Path(repo_root).resolve()),
        "classification": slot["classification"],
    })
    return {"project": saved, "slot": slot}
