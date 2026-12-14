# SPDX-License-Identifier: Apache-2.0
"""Local staged KG MR preview overlay and passive GitLab MR anti-churn opener."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.store.factory import read_json_safe, write_json_atomic


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(raw: Any) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def resolve_preview_file(preview_path: Path | None = None, *, home: Path | None = None) -> Path:
    return Path(preview_path) if preview_path is not None else (resolve_runtime_data_dir(home=home) / "staged_kg_preview.json")


def resolve_staged_mrs_dir(staged_mrs_dir: Path | None = None, *, home: Path | None = None) -> Path:
    return Path(staged_mrs_dir) if staged_mrs_dir is not None else (resolve_runtime_data_dir(home=home) / "staged_mrs")


def load_staged_preview(preview_path: Path | None = None, *, home: Path | None = None) -> dict[str, Any]:
    """Load local staged KG preview proposals so queries reflect staged MRs immediately."""
    path = resolve_preview_file(preview_path, home=home)
    raw = read_json_safe(path, None)
    if not isinstance(raw, dict) or not isinstance(raw.get("proposals"), dict):
        return {"schema_version": "2.0.0", "proposals": {}}
    return {"schema_version": str(raw.get("schema_version") or "2.0.0"), "proposals": deepcopy(raw["proposals"])}


def record_staged_proposal_and_preview(
    *,
    proposal_id: str,
    tier: str,
    branch: str,
    commit_sha: str,
    base_branch: str,
    compare_url: str,
    added_or_updated_nodes: list[dict[str, Any]] | None = None,
    added_edges: list[dict[str, Any]] | None = None,
    removed_node_ids: list[str] | None = None,
    apply_local_preview: bool = True,
    preview_path: Path | None = None,
    staged_mrs_dir: Path | None = None,
    home: Path | None = None,
    mr_status: str = "staged_local",
    mr_iid: int | None = None,
    mr_url: str | None = None,
    last_pushed_at: str | None = None,
) -> dict[str, Any]:
    """Persist staged MR receipt and optional local preview overlay."""
    mrs_dir = resolve_staged_mrs_dir(staged_mrs_dir, home=home)
    mrs_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = mrs_dir / f"{proposal_id}.json"
    existing = read_json_safe(receipt_path, None)
    prior = existing if isinstance(existing, dict) else {}
    receipt_doc = {
        "proposal_id": proposal_id,
        "tier": tier,
        "branch": branch,
        "base_branch": base_branch,
        "commit_sha": commit_sha,
        "compare_url": compare_url,
        "mr_status": mr_status,
        "mr_iid": mr_iid if mr_iid is not None else prior.get("mr_iid"),
        "mr_url": mr_url or prior.get("mr_url"),
        "auto_merge": False,
        "last_pushed_at": last_pushed_at or prior.get("last_pushed_at"),
        "nodes": list(added_or_updated_nodes or []),
        "edges": list(added_edges or []),
        "removed_node_ids": list(removed_node_ids or []),
        "created_at": now_iso(),
    }
    write_json_atomic(receipt_path, receipt_doc)
    if apply_local_preview:
        pfile = resolve_preview_file(preview_path, home=home)
        pdoc = load_staged_preview(pfile)
        pdoc["proposals"][proposal_id] = receipt_doc
        pdoc["updated_at"] = now_iso()
        write_json_atomic(pfile, pdoc)
    return receipt_doc


def list_staged_proposals(*, staged_mrs_dir: Path | None = None, home: Path | None = None) -> dict[str, Any]:
    """List recorded staged MR receipts under ``staged_mrs/``."""
    mrs_dir = resolve_staged_mrs_dir(staged_mrs_dir, home=home)
    items: list[dict[str, Any]] = []
    if mrs_dir.is_dir():
        for path in sorted(mrs_dir.glob("*.json")):
            doc = read_json_safe(path, None)
            if isinstance(doc, dict) and doc.get("proposal_id"):
                items.append(doc)
    return {"staged_count": len(items), "staged_mrs": items, "staged_mrs_dir": str(mrs_dir)}


def clear_staged_preview_proposals(
    *,
    proposal_id: str | None = None,
    preview_path: Path | None = None,
    staged_mrs_dir: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Clear one or all local staged KG preview entries (and matching receipt files)."""
    pfile = resolve_preview_file(preview_path, home=home)
    mrs_dir = resolve_staged_mrs_dir(staged_mrs_dir, home=home)
    pdoc = load_staged_preview(pfile)
    proposals = pdoc["proposals"]
    removed: list[str] = []
    if proposal_id:
        if proposal_id in proposals:
            del proposals[proposal_id]
            removed.append(proposal_id)
        rfile = mrs_dir / f"{proposal_id}.json"
        if rfile.is_file():
            rfile.unlink(missing_ok=True)
    else:
        removed = sorted(proposals.keys())
        proposals.clear()
        if mrs_dir.is_dir():
            for rfile in mrs_dir.glob("*.json"):
                rfile.unlink(missing_ok=True)
    if proposals:
        pdoc["updated_at"] = now_iso()
        write_json_atomic(pfile, pdoc)
    elif pfile.is_file():
        pfile.unlink(missing_ok=True)
    return {"status": "cleared", "removed_proposals": removed, "remaining_count": len(proposals)}


def apply_staged_preview_overlay(
    merged_nodes: dict[str, dict[str, Any]],
    all_edges: list[dict[str, Any]],
    *,
    preview_path: Path | None = None,
    home: Path | None = None,
) -> int:
    """Overlay locally staged MR proposals in memory so queries reflect staged updates immediately."""
    pdoc = load_staged_preview(preview_path=preview_path, home=home)
    proposals = pdoc.get("proposals") or {}
    applied = 0
    for prop in proposals.values():
        if not isinstance(prop, dict):
            continue
        applied += 1
        for rem_id in prop.get("removed_node_ids") or []:
            merged_nodes.pop(str(rem_id), None)
        for node in prop.get("nodes") or []:
            if isinstance(node, dict) and node.get("id"):
                existing = dict(merged_nodes.get(str(node["id"]), {}))
                existing.update(node)
                existing["staged_preview"] = True
                merged_nodes[str(node["id"])] = existing
        for edge in prop.get("edges") or []:
            if isinstance(edge, dict):
                all_edges.append(edge)
    return applied
