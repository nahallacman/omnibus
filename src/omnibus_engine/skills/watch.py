# SPDX-License-Identifier: Apache-2.0
"""Skill watch loop, upstream alert queue, and incremental Knowledge Graph skill synchronization."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import time
from typing import Any
import uuid

from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.skills.sync import TIER_PRECEDENCE, apply_sync
from omnibus_engine.store.factory import read_json_safe, write_json_atomic
from omnibus_engine.store.protocol import OmnibusStateStore


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def resolve_watch_alerts_path(explicit: Path | None = None, *, home: Path | None = None) -> Path:
    return Path(explicit) if explicit is not None else (resolve_runtime_data_dir(home=home) / "skill_watch_alerts.json")


def resolve_watch_state_path(explicit: Path | None = None, *, home: Path | None = None) -> Path:
    return Path(explicit) if explicit is not None else (resolve_runtime_data_dir(home=home) / "skill_watch_state.json")


def list_watch_alerts(*, alerts_path: Path | None = None, home: Path | None = None, include_acked: bool = False) -> dict[str, Any]:
    path = resolve_watch_alerts_path(alerts_path, home=home)
    raw = read_json_safe(path, None)
    alerts = list(raw.get("alerts") or []) if isinstance(raw, dict) and isinstance(raw.get("alerts"), list) else []
    visible = [a for a in alerts if isinstance(a, dict) and (include_acked or not a.get("acked"))]
    return {"alerts_path": str(path), "count": len(visible), "total_count": len(alerts), "alerts": visible}


def record_watch_alert(
    *,
    tier: str,
    summary: str,
    fingerprint: str = "",
    alerts_path: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    path = resolve_watch_alerts_path(alerts_path, home=home)
    cur = list_watch_alerts(alerts_path=path, include_acked=True)["alerts"]
    alert = {
        "id": f"wa-{uuid.uuid4().hex[:8]}",
        "tier": tier,
        "summary": summary.strip(),
        "fingerprint": fingerprint,
        "acked": False,
        "created_at": _now_iso(),
    }
    cur.append(alert)
    write_json_atomic(path, {"schema_version": "2.0.0", "updated_at": _now_iso(), "alerts": cur[-100:]})
    return alert


def ack_watch_alert(alert_id: str, *, alerts_path: Path | None = None, home: Path | None = None) -> dict[str, Any]:
    path = resolve_watch_alerts_path(alerts_path, home=home)
    cur = list_watch_alerts(alerts_path=path, include_acked=True)["alerts"]
    found = False
    for alert in cur:
        if alert.get("id") == alert_id or alert_id == "all":
            alert["acked"] = True
            alert["acked_at"] = _now_iso()
            found = True
    write_json_atomic(path, {"schema_version": "2.0.0", "updated_at": _now_iso(), "alerts": cur})
    return {"acked": found, "alert_id": alert_id}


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
    state_path: Path | None = None,
    alerts_path: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Execute one idempotent watch cycle; skips sync if fingerprint is unchanged."""
    st_file = resolve_watch_state_path(state_path, home=home)
    if not previous_fingerprint and st_file.is_file():
        prev_doc = read_json_safe(st_file, None)
        if isinstance(prev_doc, dict):
            previous_fingerprint = str(prev_doc.get("fingerprint") or "")

    current = compute_local_source_fingerprint(tier_dirs)
    if previous_fingerprint and current == previous_fingerprint:
        return {"changed": False, "fingerprint": current, "sync": None}
    sync_result = sync_and_update_knowledge_graph(
        tier_dirs=tier_dirs,
        target_dir=target_dir,
        store=store,
        manifest_path=manifest_path,
    )
    write_json_atomic(st_file, {"schema_version": "2.0.0", "fingerprint": current, "checked_at": _now_iso()})
    if previous_fingerprint:
        record_watch_alert(
            tier="all",
            summary=f"Skill tiers updated ({len((sync_result.get('manifest') or {}).get('skills', []))} resolved skills).",
            fingerprint=current[:12],
            alerts_path=alerts_path,
            home=home,
        )
    return {"changed": True, "fingerprint": current, "sync": sync_result}


def run_watch_loop(
    *,
    tier_dirs: dict[str, Path],
    target_dir: Path,
    interval_seconds: float = 5.0,
    max_iterations: int | None = None,
    store: OmnibusStateStore | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Run continuous watch loop until interrupted or ``max_iterations`` reached."""
    prev = ""
    ticks = 0
    syncs = 0
    try:
        while max_iterations is None or ticks < max_iterations:
            res = run_watch_tick(tier_dirs=tier_dirs, target_dir=target_dir, previous_fingerprint=prev, store=store, home=home)
            prev = res["fingerprint"]
            ticks += 1
            if res["changed"]:
                syncs += 1
            if max_iterations is not None and ticks >= max_iterations:
                break
            time.sleep(max(0.1, float(interval_seconds)))
    except KeyboardInterrupt:
        pass
    return {"ticks": ticks, "syncs": syncs, "last_fingerprint": prev}
