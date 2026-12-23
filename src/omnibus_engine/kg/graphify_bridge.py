# SPDX-License-Identifier: Apache-2.0
"""Opt-in workspace bridge for ``.ai/graphify/`` operational observations and support playbooks."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
from typing import Any

from omnibus_engine.security.path_and_dlp_guards import is_junction_path_compat, reject_unc_or_device_path
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

_SAFE_OBS_ID_RE = re.compile(r"^[A-Za-z0-9:._-]+$")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_graphify_workspace(explicit: Path | str | None = None) -> Path | None:
    """Resolve a repository workspace containing ``.ai/graphify``; fail closed on invalid explicit workspaces."""
    if explicit is not None and str(explicit).strip():
        raw_explicit = str(explicit).strip()
        reject_unc_or_device_path(raw_explicit)
        cand = Path(raw_explicit)
        if cand.is_symlink() or is_junction_path_compat(cand):
            raise ValueError(f"Refused symlink or junction graphify_workspace: '{raw_explicit}'.")
        gdir = cand / ".ai" / "graphify"
        # Fail closed when an explicit workspace lacks .ai/graphify instead of falling back to env/CWD.
        if gdir.is_symlink() or is_junction_path_compat(gdir) or not gdir.is_dir():
            raise ValueError(f"Explicit graphify_workspace does not contain '.ai/graphify': '{raw_explicit}'.")
        return cand.resolve()

    candidates: list[Path] = []
    for env_key in ("OMNIBUS_GRAPHIFY_WORKSPACE", "BRAIN_JEV_WORKSPACE"):
        val = os.environ.get(env_key, "").strip()
        if val:
            reject_unc_or_device_path(val)
            candidates.append(Path(val))
    candidates.append(Path.cwd())
    for cand in candidates:
        try:
            gdir = cand / ".ai" / "graphify"
            # Skip symlinked or junction .ai/graphify directories during implicit workspace discovery.
            if not cand.is_symlink() and not is_junction_path_compat(cand) and not gdir.is_symlink() and not is_junction_path_compat(gdir) and gdir.is_dir():
                return cand.resolve()
        except OSError:
            continue
    return None


def load_graphify_observations_and_playbooks(
    workspace: Path | str | None = None,
) -> dict[str, Any]:
    """Load read-only observations and support playbooks from ``<workspace>/.ai/graphify/`` if present."""
    ws = resolve_graphify_workspace(workspace)
    if ws is None:
        return {"workspace": None, "observations": [], "playbooks": []}

    gdir = ws / ".ai" / "graphify"
    observations: list[dict[str, Any]] = []
    playbooks: list[dict[str, Any]] = []

    obs_doc = read_json_safe(gdir / "harvested_cluster_observations.json", None)
    if isinstance(obs_doc, dict) and isinstance(obs_doc.get("observations"), list):
        for raw in obs_doc["observations"]:
            if not isinstance(raw, dict):
                continue
            oid = str(raw.get("observation_id") or raw.get("id") or "").strip()
            svc = str(raw.get("service_id") or raw.get("service") or "").strip()
            summary = str(raw.get("summary") or raw.get("solution_summary") or "").strip()
            if not oid and not summary:
                continue
            observations.append({
                "id": oid or f"graphify-obs-{len(observations) + 1}",
                "subject_id": svc or oid,
                "symptom": str(raw.get("symptom") or summary).strip(),
                "resolution": str(raw.get("root_cause") or summary).strip(),
                "summary": summary,
                "tier": "graphify",
                "source": "graphify",
                "tags": ["graphify", svc.lower()] if svc else ["graphify"],
            })

    pb_doc = read_json_safe(gdir / "support_ticket_playbooks.json", None)
    if isinstance(pb_doc, dict) and isinstance(pb_doc.get("playbooks"), list):
        for raw in pb_doc["playbooks"]:
            if not isinstance(raw, dict):
                continue
            pid = str(raw.get("playbook_id") or raw.get("id") or "").strip()
            title = str(raw.get("title") or pid).strip()
            summary = str(raw.get("solution_summary") or raw.get("jev_question") or "").strip()
            if not pid:
                continue
            playbooks.append({
                "id": f"playbook:{pid}",
                "label": title,
                "kind": "runbook",
                "tier": "company",
                "domain": "processes_workflows",
                "summary": summary[:280],
                "tags": sorted({str(k).strip().lower() for k in (raw.get("symptom_keywords") or []) if str(k).strip()} | {"playbook", "graphify"}),
                "metadata": {"source": "graphify", "service_id": str(raw.get("service_id") or "")},
            })

    return {"workspace": str(ws), "observations": observations, "playbooks": playbooks}


def record_graphify_observation(
    *,
    obs_id: str,
    service: str,
    summary: str,
    symptom: str = "",
    root_cause: str = "",
    workspace: Path | str | None = None,
    mirror_tier: str | None = "personal",
    home: Path | None = None,
) -> dict[str, Any]:
    """Atomically write an observation to ``.ai/graphify/harvested_cluster_observations.json`` and optionally mirror into Omnibus KG."""
    clean_id = str(obs_id or "").strip()
    if not clean_id or not _SAFE_OBS_ID_RE.fullmatch(clean_id):
        raise ValueError(f"Invalid obs_id '{obs_id}'. Must match ^[A-Za-z0-9:._-]+$.")
    clean_svc = str(service or "").strip()
    clean_summary = str(summary or "").strip()
    if not clean_svc or not clean_summary:
        raise ValueError("Both 'service' and 'summary' must be non-empty.")

    ws = resolve_graphify_workspace(workspace)
    if ws is None:
        raise FileNotFoundError(
            "Unable to locate .ai/graphify workspace; pass --graphify-workspace or set OMNIBUS_GRAPHIFY_WORKSPACE."
        )
    obs_file = ws / ".ai" / "graphify" / "harvested_cluster_observations.json"
    existing = read_json_safe(obs_file, None)
    doc: dict[str, Any] = (
        dict(existing)
        if isinstance(existing, dict) and isinstance(existing.get("observations"), list)
        else {"schema_version": "GraphKnowledgeHarvester v1", "updated_at": _now_iso(), "observations": []}
    )
    entry = {
        "observation_id": clean_id,
        "collector_skill": "agent:omnibus-curator",
        "service_id": clean_svc,
        "summary": clean_summary,
        "symptom": str(symptom or clean_summary).strip(),
        "root_cause": str(root_cause or clean_summary).strip(),
        "updated_at": _now_iso(),
    }
    kept = [o for o in doc["observations"] if isinstance(o, dict) and o.get("observation_id") != clean_id]
    kept.append(entry)
    doc["observations"] = kept
    doc["updated_at"] = _now_iso()
    write_json_atomic(obs_file, doc)

    mirror_receipt: dict[str, Any] | None = None
    if mirror_tier and str(mirror_tier).strip().lower() != "none":
        from omnibus_engine.kg.curator import record_jev_observation

        mirror_receipt = record_jev_observation(
            subject_id=clean_svc,
            symptom=str(symptom or clean_summary).strip(),
            resolution=str(root_cause or clean_summary).strip(),
            tier=str(mirror_tier).strip().lower(),
            tags=["graphify", clean_svc.lower()],
            home=home,
        )

    return {
        "status": "recorded",
        "observation_id": clean_id,
        "service": clean_svc,
        "observations_file": str(obs_file),
        "total_observations": len(kept),
        "omnibus_mirror": mirror_receipt,
    }


__all__ = [
    "load_graphify_observations_and_playbooks",
    "record_graphify_observation",
    "resolve_graphify_workspace",
]
