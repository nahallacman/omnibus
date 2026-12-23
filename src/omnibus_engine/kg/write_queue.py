# SPDX-License-Identifier: Apache-2.0
"""Asymmetric model-tier KG write queue: fast agents enqueue, stronger models or humans review & apply."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import uuid

from omnibus_engine.harvesters.obsidian import _sanitize_primary_url
from omnibus_engine.kg.curator import (
    VALID_TIERS,
    _extract_node_security_label,
    add_curated_edge,
    load_tier_graph,
    record_jev_observation,
    remove_curated_node,
    upsert_curated_node,
)
from omnibus_engine.kg.graphify_bridge import record_graphify_observation, resolve_graphify_workspace
from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.security.mls_lattice import SecurityLabel, apply_visibility_filter
from omnibus_engine.security.path_and_dlp_guards import reject_unc_or_device_path
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

KG_WRITE_QUEUE_SCHEMA_VERSION = "omnibus-kg-write-queue/v1"
VALID_QUEUE_OPERATIONS: frozenset[str] = frozenset({
    "add-node",
    "upsert-node",
    "add-edge",
    "remove-node",
    "observe",
    "jev-record",
})
VALID_QUEUE_STATUSES: frozenset[str] = frozenset({"pending", "applied", "rejected"})
_VALID_QUEUE_TIERS: frozenset[str] = frozenset({"personal", "group", "company", "graphify", "jev"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_write_queue_path(explicit: Path | None = None, *, home: Path | None = None) -> Path:
    """Return the path to ``kg_write_queue.json`` in runtime data dir or explicit override."""
    if explicit is not None:
        return Path(explicit)
    return resolve_runtime_data_dir(home=home) / "kg_write_queue.json"


def _load_queue_doc(queue_path: Path | None = None, *, home: Path | None = None) -> tuple[Path, dict[str, Any]]:
    target = resolve_write_queue_path(queue_path, home=home)
    raw = read_json_safe(target, None)
    if not isinstance(raw, dict):
        return target, {
            "schema_version": KG_WRITE_QUEUE_SCHEMA_VERSION,
            "updated_at": _now_iso(),
            "items": [],
        }
    items = raw.get("items")
    return target, {
        "schema_version": str(raw.get("schema_version") or KG_WRITE_QUEUE_SCHEMA_VERSION),
        "updated_at": str(raw.get("updated_at") or _now_iso()),
        "items": [deepcopy(it) for it in items if isinstance(it, dict)] if isinstance(items, list) else [],
    }


def _save_queue_doc(target: Path, doc: dict[str, Any]) -> None:
    doc["schema_version"] = KG_WRITE_QUEUE_SCHEMA_VERSION
    doc["updated_at"] = _now_iso()
    write_json_atomic(target, doc)


def _normalize_tier(raw: Any) -> str:
    tier = str(raw or "personal").strip().lower()
    if tier not in VALID_TIERS:
        raise ValueError(f"Unsupported KG tier '{raw}'. Expected one of {VALID_TIERS}.")
    return tier


def _normalize_queue_payload(operation: str, payload: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    """Fail-closed validation and canonical normalization of a candidate KG write."""
    op = str(operation or "").strip().lower()
    if op not in VALID_QUEUE_OPERATIONS:
        raise ValueError(f"Unsupported queue operation '{operation}'. Expected one of {sorted(VALID_QUEUE_OPERATIONS)}.")
    if not isinstance(payload, dict):
        raise ValueError("Queue payload must be a dict.")

    if op in {"add-node", "upsert-node"}:
        tier = _normalize_tier(payload.get("tier"))
        node_id = str(payload.get("node_id") or payload.get("id") or "").strip()
        if not node_id:
            raise ValueError("Queued node mutation requires non-empty 'id' / 'node_id'.")
        norm_payload: dict[str, Any] = {
            "tier": tier,
            "id": node_id,
            "label": str(payload.get("label") or node_id).strip(),
            "kind": str(payload.get("kind") or "service").strip(),
            "summary": str(payload.get("summary") or "").strip(),
        }
        if payload.get("domain"):
            norm_payload["domain"] = str(payload["domain"]).strip()
        if payload.get("primary_url"):
            clean_url, warn = _sanitize_primary_url(str(payload["primary_url"]))
            if warn or not clean_url:
                raise ValueError(f"Unsafe primary_url in queued write: {warn or 'must be http(s)'}")
            norm_payload["primary_url"] = clean_url
        if isinstance(payload.get("tags"), list):
            norm_payload["tags"] = sorted({str(t).strip().lower() for t in payload["tags"] if str(t).strip()})
        if isinstance(payload.get("control_plane_urls"), list):
            cp_links: list[dict[str, str]] = []
            for item in payload["control_plane_urls"]:
                if isinstance(item, dict) and item.get("url"):
                    u_clean, u_warn = _sanitize_primary_url(str(item["url"]))
                    if u_warn or not u_clean:
                        raise ValueError(f"Unsafe control_plane_url in queued write: {u_warn or 'must be http(s)'}")
                    cp_links.append({
                        "label": str(item.get("label") or u_clean).strip(),
                        "url": u_clean,
                        "system": str(item.get("system") or "web").strip(),
                    })
            if cp_links:
                norm_payload["control_plane_urls"] = cp_links
        return "add-node", tier, norm_payload

    if op == "add-edge":
        tier = _normalize_tier(payload.get("tier"))
        src = str(payload.get("source") or "").strip()
        dst = str(payload.get("target") or "").strip()
        rel = str(payload.get("relation") or "depends_on").strip() or "depends_on"
        if not src or not dst:
            raise ValueError("Queued edge requires non-empty 'source' and 'target'.")
        if src == dst:
            raise ValueError(f"Self-loop edge on '{src}' is disallowed.")
        return "add-edge", tier, {"tier": tier, "source": src, "target": dst, "relation": rel}

    if op == "remove-node":
        tier = _normalize_tier(payload.get("tier"))
        node_id = str(payload.get("node_id") or payload.get("id") or "").strip()
        if not node_id:
            raise ValueError("Queued remove-node requires non-empty 'id' / 'node_id'.")
        return "remove-node", tier, {"tier": tier, "id": node_id}

    # observe / jev-record
    subject = str(payload.get("subject_id") or payload.get("subject") or payload.get("service") or "").strip()
    symptom = str(payload.get("symptom") or payload.get("summary") or "").strip()
    resolution = str(payload.get("resolution") or payload.get("root_cause") or payload.get("summary") or "").strip()
    if not subject or not symptom:
        raise ValueError("Queued observation requires non-empty 'subject'/'service' and 'symptom'/'summary'.")
    tier_raw = str(payload.get("tier") or payload.get("mirror_tier") or "personal").strip().lower()
    tier = "graphify" if tier_raw in {"none", "graphify", "jev"} else _normalize_tier(tier_raw)
    raw_gws = str(payload.get("graphify_workspace") or payload.get("jev_workspace") or "").strip() or None
    if raw_gws is not None:
        reject_unc_or_device_path(raw_gws)
        resolved_gws = resolve_graphify_workspace(raw_gws)
        raw_gws = str(resolved_gws) if resolved_gws is not None else raw_gws
    obs_payload: dict[str, Any] = {
        "tier": tier,
        "subject_id": subject,
        "symptom": symptom,
        "resolution": resolution,
        "obs_id": str(payload.get("obs_id") or "").strip(),
        "tags": sorted({str(t).strip().lower() for t in (payload.get("tags") or []) if str(t).strip()}),
        "graphify_workspace": raw_gws,
    }
    return "observe", tier, obs_payload


def _load_tier_nodes_and_high_water(
    *,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
) -> tuple[list[tuple[str, dict[str, dict[str, Any]]]], dict[str, SecurityLabel]]:
    """Load tier node maps and compute cross-tier monotonic high-water MLS labels per node ID."""
    paths_map = tier_paths or {}
    tier_docs: list[tuple[str, dict[str, dict[str, Any]]]] = []
    high_water: dict[str, SecurityLabel] = {}
    for tier_name in VALID_TIERS:
        doc = load_tier_graph(tier_name, explicit_path=paths_map.get(tier_name), home=home)
        by_id = {str(n.get("id")): n for n in doc.get("nodes", []) if isinstance(n, dict) and n.get("id")}
        tier_docs.append((tier_name, by_id))
        for nid, node in by_id.items():
            lbl = _extract_node_security_label(node)
            prev = high_water.get(nid)
            high_water[nid] = lbl if prev is None else prev.join(lbl)
    return tier_docs, high_water


def _find_existing_conflicts(
    op: str,
    payload: dict[str, Any],
    *,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    clearance: SecurityLabel | None = None,
) -> list[dict[str, Any]]:
    """Surface existing cross-tier nodes matching target IDs while strictly enforcing MLS clearance."""
    target_ids: list[str] = []
    if op in {"add-node", "remove-node"}:
        target_ids = [str(payload["id"])]
    elif op == "add-edge":
        target_ids = [str(payload["source"]), str(payload["target"])]
    elif op == "observe":
        target_ids = [str(payload["subject_id"])]

    conflicts: list[dict[str, Any]] = []
    tier_docs, high_water = _load_tier_nodes_and_high_water(tier_paths=tier_paths, home=home)
    for tier_name, by_id in tier_docs:
        for nid in target_ids:
            existing = by_id.get(nid)
            if not isinstance(existing, dict):
                continue
            # Omit classified nodes above caller clearance so label/summary never leak into queue or responses.
            if clearance is not None and not clearance.dominates(high_water.get(nid, _extract_node_security_label(existing))):
                continue
            conflicts.append({
                "tier": tier_name,
                "node_id": nid,
                "label": str(existing.get("label") or nid),
                "summary": str(existing.get("summary") or "")[:140],
            })
    return conflicts


def _filter_item_conflicts_by_clearance(
    items: list[dict[str, Any]],
    *,
    clearance: SecurityLabel,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
) -> list[dict[str, Any]]:
    """Strip previously stored existing_conflicts whose target node exceeds caller MLS clearance."""
    if not any(it.get("existing_conflicts") for it in items):
        return items
    _, high_water = _load_tier_nodes_and_high_water(tier_paths=tier_paths, home=home)
    sanitized: list[dict[str, Any]] = []
    for item in items:
        copy_item = deepcopy(item)
        raw_conflicts = copy_item.get("existing_conflicts")
        if isinstance(raw_conflicts, list) and raw_conflicts:
            kept: list[dict[str, Any]] = []
            for entry in raw_conflicts:
                if not isinstance(entry, dict) or entry.get("hidden"):
                    continue
                if not apply_visibility_filter([entry], clearance):
                    continue
                cid = str(entry.get("node_id") or "")
                if cid in high_water and not clearance.dominates(high_water[cid]):
                    continue
                kept.append(entry)
            copy_item["existing_conflicts"] = kept
        sanitized.append(copy_item)
    return sanitized


def enqueue_kg_write(
    operation: str,
    payload: dict[str, Any],
    *,
    rationale: str = "",
    proposed_by: str = "",
    queue_path: Path | None = None,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """Validate and append a candidate KG/observation mutation to ``kg_write_queue.json``."""
    canonical_op, tier, norm_payload = _normalize_queue_payload(operation, payload)
    conflicts = _find_existing_conflicts(
        canonical_op,
        norm_payload,
        tier_paths=tier_paths,
        home=home,
        clearance=clearance,
    )
    target, doc = _load_queue_doc(queue_path, home=home)
    queue_id = f"q-{uuid.uuid4().hex[:10]}"
    entry: dict[str, Any] = {
        "queue_id": queue_id,
        "status": "pending",
        "operation": canonical_op,
        "tier": tier,
        "payload": norm_payload,
        "rationale": str(rationale or "").strip(),
        "proposed_by": str(proposed_by or "").strip(),
        "existing_conflicts": conflicts,
        "created_at": _now_iso(),
        "reviewed_at": None,
        "reviewed_by": None,
        "review_note": None,
        "apply_receipt": None,
    }
    doc["items"].append(entry)
    _save_queue_doc(target, doc)
    pending_count = sum(1 for item in doc["items"] if item.get("status") == "pending")
    return {
        "status": "queued",
        "queue_id": queue_id,
        "operation": canonical_op,
        "tier": tier,
        "pending_count": pending_count,
        "existing_conflicts": conflicts,
        "queue_path": str(target),
    }


def list_queued_writes(
    *,
    status: str = "pending",
    tier: str = "all",
    queue_path: Path | None = None,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """List queued candidate KG writes filtered by status, tier, and optional MLS clearance."""
    st_filter = str(status or "pending").strip().lower()
    t_filter = str(tier or "all").strip().lower()
    if st_filter not in (*VALID_QUEUE_STATUSES, "all"):
        raise ValueError(f"Unsupported status filter '{status}'. Expected pending, applied, rejected, or all.")
    if t_filter not in (*_VALID_QUEUE_TIERS, "all"):
        raise ValueError(f"Unsupported tier filter '{tier}'. Expected all, personal, group, company, or graphify.")

    target, doc = _load_queue_doc(queue_path, home=home)
    all_items = doc["items"]
    filtered = [
        item for item in all_items
        if (st_filter == "all" or item.get("status") == st_filter)
        and (t_filter == "all" or item.get("tier") == t_filter)
    ]
    if clearance is not None:
        filtered = _filter_item_conflicts_by_clearance(
            filtered, clearance=clearance, tier_paths=tier_paths, home=home,
        )
    return {
        "schema_version": KG_WRITE_QUEUE_SCHEMA_VERSION,
        "queue_path": str(target),
        "status_filter": st_filter,
        "tier_filter": t_filter,
        "total_count": len(all_items),
        "pending_count": sum(1 for item in all_items if item.get("status") == "pending"),
        "count": len(filtered),
        "items": filtered,
    }


def count_pending_queued_writes(queue_path: Path | None = None, *, home: Path | None = None) -> int:
    target = resolve_write_queue_path(queue_path, home=home)
    if not target.is_file():
        return 0
    _, doc = _load_queue_doc(target)
    return sum(1 for item in doc["items"] if item.get("status") == "pending")


def _find_queue_item(doc: dict[str, Any], queue_id: str) -> dict[str, Any]:
    clean_id = str(queue_id or "").strip()
    if not clean_id:
        raise ValueError("queue_id must be non-empty.")
    for item in doc["items"]:
        if item.get("queue_id") == clean_id:
            return item
    raise ValueError(f"Queued write '{clean_id}' not found.")


def apply_queued_write(
    queue_id: str,
    *,
    reviewed_by: str = "high-tier",
    review_note: str = "",
    direct: bool | None = None,
    stage_mr: bool | None = None,
    slug: str | None = None,
    push: bool = False,
    open_mr: bool = False,
    cooldown_seconds: int = 120,
    max_active_pipelines: int = 3,
    max_open_passive_mrs: int = 2,
    gitlab_client: Any = None,
    queue_path: Path | None = None,
    tier_paths: dict[str, Path] | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
    clearance: SecurityLabel | None = None,
    security_mode: str | None = None,
) -> dict[str, Any]:
    """Approve and apply one pending queued KG write through the standard curator & MR stager."""
    target, doc = _load_queue_doc(queue_path, home=home)
    item = _find_queue_item(doc, queue_id)
    if item.get("status") != "pending":
        raise ValueError(f"Queued write '{queue_id}' is '{item.get('status')}', not 'pending'.")

    op = str(item.get("operation") or "")
    payload = deepcopy(item.get("payload") or {})
    paths_map = tier_paths or {}
    mr_kwargs: dict[str, Any] = {
        "direct": direct,
        "stage_mr": stage_mr,
        "slug": slug,
        "push": push,
        "open_mr": open_mr,
        "cooldown_seconds": cooldown_seconds if open_mr else 0,
        "max_active_pipelines": max_active_pipelines,
        "max_open_passive_mrs": max_open_passive_mrs,
        "gitlab_client": gitlab_client,
        "home": home,
        "allow_engine_repo_write": allow_engine_repo_write,
    }

    if op == "add-node":
        tier = str(payload["tier"])
        node_body = {k: v for k, v in payload.items() if k != "tier"}
        receipt = upsert_curated_node(
            node_body,
            tier=tier,
            explicit_path=paths_map.get(tier),
            clearance=clearance,
            security_mode=security_mode,
            **mr_kwargs,
        )
    elif op == "add-edge":
        tier = str(payload["tier"])
        receipt = add_curated_edge(
            str(payload["source"]), str(payload["target"]), str(payload.get("relation") or "depends_on"),
            tier=tier, explicit_path=paths_map.get(tier), **mr_kwargs,
        )
    elif op == "remove-node":
        tier = str(payload["tier"])
        target_nid = str(payload["id"])
        receipt = remove_curated_node(
            target_nid,
            tier=tier,
            explicit_path=paths_map.get(tier),
            clearance=clearance,
            security_mode=security_mode,
            **mr_kwargs,
        )
    elif op == "observe":
        raw_gws = payload.get("graphify_workspace")
        gws: Path | None = None
        if raw_gws:
            reject_unc_or_device_path(str(raw_gws))
            gws = resolve_graphify_workspace(str(raw_gws))
        if gws is not None:
            receipt = record_graphify_observation(
                obs_id=str(payload.get("obs_id") or f"obs-{queue_id}"),
                service=str(payload["subject_id"]),
                summary=str(payload["resolution"] or payload["symptom"]),
                symptom=str(payload["symptom"]),
                root_cause=str(payload["resolution"]),
                workspace=gws,
                mirror_tier=None if payload.get("tier") == "graphify" else str(payload.get("tier") or "personal"),
                home=home,
            )
        else:
            tier = "personal" if payload.get("tier") == "graphify" else str(payload.get("tier") or "personal")
            receipt = record_jev_observation(
                subject_id=str(payload["subject_id"]),
                symptom=str(payload["symptom"]),
                resolution=str(payload["resolution"]),
                tier=tier,
                tags=list(payload.get("tags") or []),
                explicit_path=paths_map.get(tier),
                home=home,
                allow_engine_repo_write=allow_engine_repo_write,
            )
    else:
        raise ValueError(f"Unsupported queued operation '{op}'.")

    reviewer = str(reviewed_by or "high-tier").strip() or "high-tier"
    note = str(review_note or "").strip()
    item["status"] = "applied"
    item["reviewed_at"] = _now_iso()
    item["reviewed_by"] = reviewer
    item["review_note"] = note
    item["apply_receipt"] = receipt
    _save_queue_doc(target, doc)

    return {
        "status": "applied",
        "queue_id": item["queue_id"],
        "operation": op,
        "tier": item.get("tier"),
        "reviewed_by": reviewer,
        "review_note": note,
        "apply_receipt": receipt,
        "pending_count": sum(1 for entry in doc["items"] if entry.get("status") == "pending"),
    }


def reject_queued_write(
    queue_id: str,
    *,
    reason: str = "",
    reviewed_by: str = "high-tier",
    queue_path: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Reject a pending queued write with a review reason without mutating any KG tier."""
    target, doc = _load_queue_doc(queue_path, home=home)
    item = _find_queue_item(doc, queue_id)
    if item.get("status") != "pending":
        raise ValueError(f"Queued write '{queue_id}' is '{item.get('status')}', not 'pending'.")
    reviewer = str(reviewed_by or "high-tier").strip() or "high-tier"
    clean_reason = str(reason or "").strip()
    item["status"] = "rejected"
    item["reviewed_at"] = _now_iso()
    item["reviewed_by"] = reviewer
    item["review_note"] = clean_reason
    _save_queue_doc(target, doc)
    return {
        "status": "rejected",
        "queue_id": item["queue_id"],
        "operation": item.get("operation"),
        "tier": item.get("tier"),
        "reviewed_by": reviewer,
        "reason": clean_reason,
        "pending_count": sum(1 for entry in doc["items"] if entry.get("status") == "pending"),
    }


def clear_resolved_queued_writes(
    *,
    include_pending: bool = False,
    queue_path: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Remove applied/rejected items (or all items if ``include_pending=True``) from the write queue."""
    target, doc = _load_queue_doc(queue_path, home=home)
    before = len(doc["items"])
    doc["items"] = [] if include_pending else [it for it in doc["items"] if it.get("status") == "pending"]
    _save_queue_doc(target, doc)
    return {
        "status": "cleared",
        "removed_count": before - len(doc["items"]),
        "remaining_count": len(doc["items"]),
        "pending_count": sum(1 for it in doc["items"] if it.get("status") == "pending"),
        "queue_path": str(target),
    }


__all__ = [
    "KG_WRITE_QUEUE_SCHEMA_VERSION",
    "VALID_QUEUE_OPERATIONS",
    "VALID_QUEUE_STATUSES",
    "apply_queued_write",
    "clear_resolved_queued_writes",
    "count_pending_queued_writes",
    "enqueue_kg_write",
    "list_queued_writes",
    "reject_queued_write",
    "resolve_write_queue_path",
]
