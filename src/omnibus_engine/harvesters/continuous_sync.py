# SPDX-License-Identifier: Apache-2.0
"""Zero-LLM fingerprint-gated continuous synchronization for Omnibus multi-source harvesters."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import time
from typing import Any

from omnibus_engine.harvesters.sources import load_sources_registry, sync_sources
from omnibus_engine.kg.curator import validate_all_tiers
from omnibus_engine.platform.keystore import omnibus_home
from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.security.path_and_dlp_guards import is_junction_path_compat
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

_SYNC_STATE_FILENAME = "sources_sync_state.json"
_LOCAL_PATH_KEYS: tuple[str, ...] = ("vault", "path", "company", "group", "personal", "project")
_SKIP_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    ".obsidian",
    ".trash",
    "private",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "target",
    "vendor",
})
_SKIP_FILENAMES: frozenset[str] = frozenset({"curated-graph.json", "knowledge-graph.json"})
_MAX_FINGERPRINT_FILES = 5000


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_epoch(raw: str) -> float:
    text = str(raw or "").strip()
    if not text:
        return 0.0
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.timestamp()
    except ValueError:
        return 0.0


def resolve_sync_state_path(home: Path | None = None) -> Path:
    """Return ``sources_sync_state.json`` under runtime data dir or ``<OMNIBUS_HOME>/data`` (never inside tool repo)."""
    if home is not None or any(os.environ.get(k, "").strip() for k in ("OMNIBUS_STATE_ROOT", "OMNIBUS_DATA_DIR", "OMNIBUS_HOME")):
        return resolve_runtime_data_dir(home=home) / _SYNC_STATE_FILENAME
    return omnibus_home() / "data" / _SYNC_STATE_FILENAME


def _walk_local_fingerprint(root: Path, hash_lines: list[str], budget: list[int]) -> None:
    if root.is_symlink() or is_junction_path_compat(root) or not root.is_dir():
        return
    resolved_root = root.resolve()
    stack: list[Path] = [resolved_root]
    visited: set[Path] = {resolved_root}
    while stack and budget[0] > 0:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower(), reverse=True)
        except OSError:
            continue
        for entry in entries:
            if budget[0] <= 0:
                break
            try:
                if entry.is_symlink() or is_junction_path_compat(entry):
                    continue
                if entry.is_dir():
                    if entry.name.lower() in _SKIP_DIR_NAMES:
                        continue
                    res_dir = entry.resolve()
                    if res_dir not in visited and res_dir.is_relative_to(resolved_root):
                        visited.add(res_dir)
                        stack.append(res_dir)
                elif entry.is_file():
                    if entry.name.lower() in _SKIP_FILENAMES:
                        continue
                    st = entry.stat()
                    rel = entry.relative_to(resolved_root).as_posix()
                    hash_lines.append(f"{resolved_root.name}/{rel}:{st.st_size}:{int(st.st_mtime_ns)}")
                    budget[0] -= 1
            except OSError:
                continue


def compute_source_fingerprint(source_entry: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a source's local files (or ``'remote'``)."""
    cfg = source_entry.get("config") if isinstance(source_entry.get("config"), dict) else {}
    local_roots: list[Path] = []
    for key in _LOCAL_PATH_KEYS:
        raw = str(cfg.get(key) or "").strip()
        if raw:
            local_roots.append(Path(raw))
    if not local_roots:
        return "remote"
    hash_lines: list[str] = []
    budget = [_MAX_FINGERPRINT_FILES]
    for root in local_roots:
        _walk_local_fingerprint(root, hash_lines, budget)
    hasher = hashlib.sha256()
    for line in sorted(hash_lines):
        hasher.update(line.encode("utf-8") + b"\n")
    return hasher.hexdigest()


def sync_sources_if_changed(
    *,
    source_id: str | None = None,
    force: bool = False,
    validate: bool = True,
    min_remote_interval_seconds: int = 300,
    home: Path | None = None,
    data_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Selectively sync only sources whose fingerprint changed since the last recorded run."""
    started = time.perf_counter()
    reg = load_sources_registry(home=home)
    state_path = resolve_sync_state_path(home=home)
    prev_doc = read_json_safe(state_path, None)
    prev_sources: dict[str, Any] = dict(prev_doc.get("sources") or {}) if isinstance(prev_doc, dict) else {}

    target_id = str(source_id or "").strip().lower() or None
    selected = [
        s for s in reg.get("sources", [])
        if (target_id is None and bool(s.get("enabled", True)))
        or (target_id is not None and str(s.get("id") or "").lower() == target_id)
    ]
    if target_id is not None and not selected:
        raise KeyError(f"Source '{source_id}' is not registered in {reg['path']}.")

    synced_ids: list[str] = []
    skipped_ids: list[str] = []
    results_out: list[dict[str, Any]] = []
    now_epoch = time.time()
    all_ok = True

    for src in selected:
        sid = str(src["id"])
        fp = compute_source_fingerprint(src)
        prev_entry = prev_sources.get(sid) if isinstance(prev_sources.get(sid), dict) else {}
        prev_fp = str(prev_entry.get("fingerprint") or "")
        last_synced_epoch = _parse_iso_epoch(str(prev_entry.get("last_sync_at") or src.get("last_sync_at") or ""))

        should_sync = force
        if not should_sync:
            if fp == "remote":
                should_sync = (now_epoch - last_synced_epoch) >= max(0, int(min_remote_interval_seconds))
            else:
                should_sync = fp != prev_fp

        if not should_sync:
            skipped_ids.append(sid)
            continue

        sres = sync_sources(source_id=sid, home=home, data_dir=data_dir)
        if not sres.get("ok"):
            all_ok = False
        synced_ids.append(sid)
        results_out.extend(sres.get("results") or [])
        prev_sources[sid] = {
            "fingerprint": fp,
            "last_sync_at": _now_iso(),
            "last_status": str(((sres.get("results") or [{}])[0]).get("status") or "unknown"),
        }

    state_path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(
        state_path,
        {"schema_version": "2.0.0", "updated_at": _now_iso(), "sources": prev_sources},
    )
    validation: dict[str, Any] | None = None
    if synced_ids and validate:
        validation = validate_all_tiers(home=home)
        if not validation.get("ok"):
            all_ok = False

    return {
        "ok": all_ok,
        "changed": bool(synced_ids),
        "synced_count": len(synced_ids),
        "skipped_count": len(skipped_ids),
        "synced_ids": synced_ids,
        "skipped_ids": skipped_ids,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "results": results_out,
        "validation": validation,
        "state_path": str(state_path),
    }


def watch_sources(
    *,
    interval_seconds: float = 120.0,
    max_ticks: int | None = None,
    source_id: str | None = None,
    home: Path | None = None,
    data_dir: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Run periodic fingerprint-gated sync ticks (use ``max_ticks=1`` for one-shot check)."""
    reports: list[dict[str, Any]] = []
    tick = 0
    sleep_sec = max(0.05, float(interval_seconds))
    while max_ticks is None or tick < max_ticks:
        reports.append(sync_sources_if_changed(source_id=source_id, home=home, data_dir=data_dir))
        tick += 1
        if max_ticks is not None and tick >= max_ticks:
            break
        time.sleep(sleep_sec)
    return reports
