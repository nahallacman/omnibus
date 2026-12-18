# SPDX-License-Identifier: Apache-2.0
"""Sandboxed Obsidian vault auto-discovery, folder browser, and redacted Markdown note preview."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote

from omnibus_engine.harvesters.obsidian import (
    DEFAULT_OBSIDIAN_EXCLUDE_DIRS,
    MAX_OBSIDIAN_NOTE_BYTES,
    MAX_VAULT_DEPTH,
    _parse_markdown_note,
    _redact_secrets,
    _slugify,
    _slugify_rel,
    is_junction_path,
    is_reserved_device_name,
    normalize_dir_name,
    read_safe_markdown_text,
)
from omnibus_engine.kg.opscryer_view import build_opscryer_deep_link
from omnibus_engine.platform.keystore import omnibus_home, write_private_bytes
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel
from omnibus_engine.store.factory import read_json_safe

_MAX_COUNT_SCAN = 500
_MAX_DIRS_SCAN = 2000
_MAX_REGISTRY_BYTES = 1024 * 1024
_MAX_PREVIEW_CHARS = 1500
_MAX_WIKILINK_SCAN = 5000
_EXCLUDED_NORM = frozenset(normalize_dir_name(d) for d in DEFAULT_OBSIDIAN_EXCLUDE_DIRS)


def _is_excluded_rel_parts(parts: tuple[str, ...]) -> bool:
    """Return True if any relative directory component is a dot-dir or normalized excluded dir."""
    return any(p.startswith(".") or normalize_dir_name(p) in _EXCLUDED_NORM for p in parts)


def _assert_no_symlink_below_root(raw_target: Path, matched_root: Path) -> None:
    """Refuse symlinks or OS junctions on ``raw_target`` or any ancestor below ``matched_root``."""
    cur = raw_target
    seen: set[str] = set()
    while True:
        key = str(cur)
        if key in seen:
            break
        seen.add(key)
        try:
            if cur.is_symlink() or is_junction_path(cur):
                raise PermissionError(f"Refused symlink or junction path component: '{cur.name}'.")
        except OSError as exc:
            raise PermissionError(f"Refused inaccessible path component: '{cur.name}'.") from exc
        try:
            if cur.resolve(strict=False) == matched_root:
                break
        except OSError:
            pass
        if cur.parent == cur:
            break
        cur = cur.parent


def _candidate_obsidian_registry_files(user_home: Path) -> list[Path]:
    """Return cross-platform Obsidian Desktop registry JSON paths without OS branching."""
    candidates: list[Path] = []
    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        candidates.append(Path(appdata) / "obsidian" / "obsidian.json")
    candidates.append(user_home / "Library" / "Application Support" / "obsidian" / "obsidian.json")
    candidates.append(user_home / ".config" / "obsidian" / "obsidian.json")
    return candidates


def _count_markdown_capped(root: Path, cap: int = _MAX_COUNT_SCAN, *, max_depth: int = MAX_VAULT_DEPTH) -> int:
    count = 0
    dirs_seen = 0
    visited: set[Path] = {root}
    stack: list[tuple[Path, int]] = [(root, 0)]
    # Stop scanning once the markdown file cap or directory count cap is reached.
    while stack and count < cap and dirs_seen < _MAX_DIRS_SCAN:
        cur, depth = stack.pop()
        dirs_seen += 1
        try:
            entries = list(cur.iterdir())
        except OSError:
            continue
        for entry in entries:
            # Skip symlinks, OS directory junctions, and Windows reserved device names.
            if entry.is_symlink() or is_junction_path(entry) or is_reserved_device_name(entry.name):
                continue
            try:
                resolved = entry.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root):
                continue
            if entry.is_dir():
                # Enforce depth cap, cycle check, dot-dir exclusion, and Unicode-normalized exclusions.
                if (
                    depth < max_depth
                    and resolved not in visited
                    and not entry.name.startswith(".")
                    and normalize_dir_name(entry.name) not in _EXCLUDED_NORM
                ):
                    visited.add(resolved)
                    stack.append((resolved, depth + 1))
            elif entry.is_file() and entry.suffix.lower() == ".md":
                count += 1
                if count >= cap:
                    break
    return count


def remember_obsidian_vault(vault_path: Path | str, *, home: Path | None = None) -> list[str]:
    """Persist a harvested vault path into ~/.omnibus/config.json so UI pickers open it automatically."""
    resolved = str(Path(vault_path).resolve())
    eff_home = Path(home) if home is not None else omnibus_home()
    cfg_path = eff_home / "config.json"
    cfg = read_json_safe(cfg_path, {})
    if not isinstance(cfg, dict):
        cfg = {}
    existing = [str(p).strip() for p in cfg.get("obsidian_vaults", []) if str(p).strip()]
    updated = [resolved] + [p for p in existing if p.lower() != resolved.lower()]
    cfg["obsidian_vaults"] = updated[:12]
    cfg["last_obsidian_vault"] = resolved
    write_private_bytes(cfg_path, (json.dumps(cfg, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return cfg["obsidian_vaults"]


def discover_obsidian_vaults(
    *,
    home: Path | None = None,
    user_home: Path | None = None,
) -> list[dict[str, Any]]:
    """Auto-discover local Obsidian vaults from Omnibus config, Obsidian Desktop, and common folders."""
    eff_home = Path(home) if home is not None else omnibus_home()
    u_home = (Path(user_home) if user_home is not None else Path.home()).resolve()
    cfg = read_json_safe(eff_home / "config.json", {})
    last_used = str(cfg.get("last_obsidian_vault") or "").strip().lower() if isinstance(cfg, dict) else ""

    found: dict[str, dict[str, Any]] = {}

    def _register(raw_path: str | Path, source: str) -> None:
        if "\x00" in str(raw_path):
            return
        try:
            resolved = Path(raw_path).resolve(strict=True)
        except OSError:
            return
        # Refuse non-directories and filesystem roots (e.g. '/' or 'C:\\') from becoming allowed browse roots.
        if not resolved.is_dir() or resolved == resolved.parent:
            return
        key = str(resolved).lower()
        if key in found:
            return
        found[key] = {
            "name": resolved.name,
            "path": str(resolved),
            "source": source,
            "has_obsidian_dir": (resolved / ".obsidian").is_dir(),
            "is_last_used": key == last_used,
            "md_count": _count_markdown_capped(resolved),
        }

    if isinstance(cfg, dict):
        if cfg.get("last_obsidian_vault"):
            _register(str(cfg["last_obsidian_vault"]), "omnibus_config")
        for vp in cfg.get("obsidian_vaults", []) or []:
            if str(vp).strip():
                _register(str(vp), "omnibus_config")

    for reg_file in _candidate_obsidian_registry_files(u_home):
        if not reg_file.is_file() or reg_file.is_symlink():
            continue
        try:
            if reg_file.stat().st_size > _MAX_REGISTRY_BYTES:
                continue
            parsed = json.loads(reg_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        vaults_map = parsed.get("vaults") if isinstance(parsed, dict) else None
        if isinstance(vaults_map, dict):
            for info in vaults_map.values():
                if isinstance(info, dict) and info.get("path"):
                    _register(str(info["path"]), "obsidian_app")

    for base_name in ("Documents", "Obsidian", "Vaults", "Notes"):
        base_dir = u_home / base_name
        if not base_dir.is_dir():
            continue
        if (base_dir / ".obsidian").is_dir():
            _register(base_dir, "detected")
        try:
            for child in sorted(base_dir.iterdir(), key=lambda p: p.name.lower()):
                if child.is_dir() and not child.is_symlink() and (child / ".obsidian").is_dir():
                    _register(child, "detected")
        except OSError:
            continue

    vault_list = list(found.values())
    vault_list.sort(key=lambda item: (0 if item["is_last_used"] else 1, 0 if item["has_obsidian_dir"] else 1, item["name"].lower()))
    return vault_list


def _allowed_roots(*, home: Path | None = None, user_home: Path | None = None) -> list[Path]:
    del user_home
    eff_home = Path(home) if home is not None else omnibus_home()
    cfg = read_json_safe(eff_home / "config.json", {})
    if not isinstance(cfg, dict):
        return []
    candidates: list[str] = []
    if cfg.get("last_obsidian_vault"):
        candidates.append(str(cfg["last_obsidian_vault"]).strip())
    for vp in cfg.get("obsidian_vaults", []) or []:
        text = str(vp).strip()
        if text:
            candidates.append(text)
    roots: list[Path] = []
    for raw in candidates:
        if not raw or "\x00" in raw:
            continue
        try:
            resolved = Path(raw).resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_dir() or resolved == resolved.parent:
            continue
        if not any(resolved.is_relative_to(r) for r in roots):
            roots.append(resolved)
    return roots


def _resolve_within_allowed_roots(target: Path, roots: list[Path]) -> tuple[Path, Path]:
    if not roots:
        raise PermissionError("No Obsidian vaults are registered. Register a vault via CLI before browsing.")
    resolved = target.resolve(strict=True)
    for root in roots:
        if resolved.is_relative_to(root):
            return resolved, root
    raise PermissionError(f"Path '{resolved}' is outside explicitly registered Obsidian vault roots.")


def browse_vault_directory(
    path: str | Path | None = None,
    *,
    home: Path | None = None,
    user_home: Path | None = None,
    limit: int = 120,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """List subdirectories and Markdown (.md) notes inside an explicitly registered Obsidian vault."""
    u_home = (Path(user_home) if user_home is not None else Path.home()).resolve()
    vaults = discover_obsidian_vaults(home=home, user_home=u_home)
    roots = _allowed_roots(home=home, user_home=u_home)
    eff_clearance = SecurityLabel(0) if clearance is None else clearance

    if path is not None and str(path).strip():
        raw_str = str(path).strip()
        if "\x00" in raw_str:
            raise ValueError("Browse path cannot contain NUL bytes.")
        target = Path(raw_str)
    elif roots:
        target = roots[0]
    else:
        raise PermissionError("No Obsidian vaults are registered. Register a vault via CLI before browsing.")

    if is_reserved_device_name(target.name):
        raise PermissionError(f"Refused reserved device path: '{target.name}'.")
    resolved, matched_root = _resolve_within_allowed_roots(target, roots)
    _assert_no_symlink_below_root(target, matched_root)
    if not resolved.is_dir():
        raise NotADirectoryError(f"Not a directory: {resolved}")
    rel_parts = resolved.relative_to(matched_root).parts
    if _is_excluded_rel_parts(rel_parts):
        raise PermissionError("Browse blocked: directory resides inside an excluded or hidden folder.")

    dirs: list[dict[str, Any]] = []
    md_files: list[dict[str, Any]] = []
    for entry in sorted(resolved.iterdir(), key=lambda p: p.name.lower()):
        # Skip symlinks, OS directory junctions, and Windows reserved device names.
        if entry.is_symlink() or is_junction_path(entry) or is_reserved_device_name(entry.name):
            continue
        try:
            entry_resolved = entry.resolve(strict=True)
        except OSError:
            continue
        if not entry_resolved.is_relative_to(matched_root):
            continue
        if entry.is_dir():
            if entry.name.startswith("."):
                continue
            excluded = normalize_dir_name(entry.name) in _EXCLUDED_NORM
            dirs.append({
                "name": entry.name,
                "path": str(entry),
                "has_obsidian_dir": (entry / ".obsidian").is_dir(),
                "excluded": excluded,
            })
        elif entry.is_file() and entry.suffix.lower() == ".md":
            try:
                rel_entry = entry_resolved.relative_to(matched_root).as_posix()
                note_text = read_safe_markdown_text(entry_resolved, max_bytes=MAX_OBSIDIAN_NOTE_BYTES)
                parsed_note = _parse_markdown_note(entry_resolved, rel_entry, text=note_text)
                note_label = SecurityLabel.from_dict(parsed_note.get("security_label"))
            except (OSError, ValueError):
                continue
            if not eff_clearance.dominates(note_label):
                continue
            try:
                size = entry.stat().st_size
            except OSError:
                size = 0
            md_files.append({
                "name": entry.name,
                "stem": entry.stem,
                "path": str(entry),
                "size_bytes": size,
            })

    max_items = max(1, min(300, int(limit or 120)))
    breadcrumbs: list[dict[str, str]] = []
    breadcrumbs.append({"name": matched_root.name or str(matched_root), "path": str(matched_root)})
    cursor = matched_root
    for part in rel_parts:
        cursor = cursor / part
        breadcrumbs.append({"name": part, "path": str(cursor)})

    parent_path = str(resolved.parent) if resolved != matched_root else None
    has_obs = (resolved / ".obsidian").is_dir()

    return {
        "ok": True,
        "current_path": str(resolved),
        "parent_path": parent_path,
        "root_path": str(matched_root),
        "has_obsidian_dir": has_obs,
        "is_vault_candidate": has_obs or len(md_files) > 0,
        "breadcrumbs": breadcrumbs,
        "directories": dirs[:max_items],
        "markdown_files": md_files[:max_items],
        "total_directories": len(dirs),
        "total_markdown_files": len(md_files),
        "truncated": len(dirs) > max_items or len(md_files) > max_items,
        "vaults": vaults,
    }


def _resolve_vault_wikilinks(
    eff_vault: Path | None,
    note_rel_posix: str,
    wikilinks: list[dict[str, str]],
) -> list[dict[str, Any]]:
    """Resolve parsed wikilinks to existing safe .md files inside ``eff_vault``."""
    targets: list[str] = []
    seen_targets: set[str] = set()
    for wl in wikilinks:
        target = str(wl.get("target") or "").strip()
        key = target.lower()
        # Keep first occurrence of each distinct wikilink target in document order.
        if target and key not in seen_targets:
            seen_targets.add(key)
            targets.append(target)
    if not targets:
        return []
    if eff_vault is None:
        return [{"target": t, "path": "", "exists": False} for t in targets]

    by_rel: dict[str, str] = {}
    by_stem: dict[str, str] = {}
    visited_dirs: set[Path] = {eff_vault}
    stack: list[tuple[Path, int]] = [(eff_vault, 0)]
    scanned = 0
    dirs_seen = 0
    # Bound both indexed markdown note count and traversed directory count against directory bombs.
    while stack and scanned < _MAX_WIKILINK_SCAN and dirs_seen < _MAX_DIRS_SCAN:
        cur, depth = stack.pop()
        dirs_seen += 1
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        subdirs: list[Path] = []
        for entry in entries:
            # Skip symlinks, OS directory junctions, and Windows reserved device names.
            if entry.is_symlink() or is_junction_path(entry) or is_reserved_device_name(entry.name):
                continue
            try:
                resolved_entry = entry.resolve(strict=True)
            except OSError:
                continue
            if not resolved_entry.is_relative_to(eff_vault):
                continue
            if entry.is_dir():
                # Skip dot-directories, Unicode-normalized excluded folders, deep dirs, and cycles.
                if (
                    depth >= MAX_VAULT_DEPTH
                    or resolved_entry in visited_dirs
                    or entry.name.startswith(".")
                    or normalize_dir_name(entry.name) in _EXCLUDED_NORM
                ):
                    continue
                visited_dirs.add(resolved_entry)
                subdirs.append(resolved_entry)
            elif entry.is_file() and entry.suffix.lower() == ".md":
                rel_lower = resolved_entry.relative_to(eff_vault).as_posix().lower()
                rel_no_ext = rel_lower[:-3] if rel_lower.endswith(".md") else rel_lower
                abs_str = str(resolved_entry)
                by_rel[rel_lower] = abs_str
                by_rel[rel_no_ext] = abs_str
                by_stem.setdefault(resolved_entry.stem.lower(), abs_str)
                by_stem.setdefault(resolved_entry.name.lower(), abs_str)
                scanned += 1
                if scanned >= _MAX_WIKILINK_SCAN:
                    break
        for sub in reversed(subdirs):
            stack.append((sub, depth + 1))

    parent_rel = Path(note_rel_posix).parent.as_posix()
    resolved_links: list[dict[str, Any]] = []
    for target in targets:
        norm = target.replace("\\", "/").strip()
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.lstrip("/")
        norm_lower = norm.lower()
        same_dir = f"{parent_rel.lower()}/{norm_lower}" if parent_rel not in {"", "."} else norm_lower
        # Match same-directory relative path first, then vault-relative path, then case-insensitive stem.
        matched = by_rel.get(same_dir) or by_rel.get(norm_lower) or by_stem.get(norm_lower) or ""
        resolved_links.append({
            "target": target,
            "path": matched,
            "exists": bool(matched),
        })
    return resolved_links


def preview_vault_markdown(
    file_path: str | Path,
    *,
    vault_root: str | Path | None = None,
    home: Path | None = None,
    user_home: Path | None = None,
    max_note_bytes: int = MAX_OBSIDIAN_NOTE_BYTES,
    clearance: SecurityLabel | None = None,
) -> dict[str, Any]:
    """Return a secret-redacted preview and metadata for one Markdown note inside an allowed root."""
    raw_file_str = str(file_path)
    if "\x00" in raw_file_str:
        raise ValueError("Preview path cannot contain NUL bytes.")
    u_home = (Path(user_home) if user_home is not None else Path.home()).resolve()
    roots = _allowed_roots(home=home, user_home=u_home)
    eff_clearance = SecurityLabel(0) if clearance is None else clearance
    raw_target = Path(raw_file_str)
    if is_reserved_device_name(raw_target.name):
        raise PermissionError(f"Refused reserved device Markdown preview: '{raw_target.name}'.")
    if raw_target.is_symlink() or is_junction_path(raw_target):
        raise PermissionError("Refused symlink Markdown preview.")
    resolved, matched_root = _resolve_within_allowed_roots(raw_target, roots)
    _assert_no_symlink_below_root(raw_target, matched_root)
    if not resolved.is_file() or resolved.suffix.lower() != ".md":
        raise ValueError("Preview supports existing .md Markdown files only.")

    rel_from_root = resolved.relative_to(matched_root)
    # Refuse previewing notes located inside dot-directories or normalized excluded dirs (e.g. PRIVATE/).
    if _is_excluded_rel_parts(rel_from_root.parts[:-1]):
        raise PermissionError("Preview blocked: note resides inside an excluded or hidden directory (e.g. Private/).")

    eff_vault: Path | None = None
    if vault_root is not None and str(vault_root).strip():
        raw_vr = str(vault_root).strip()
        if "\x00" in raw_vr:
            raise ValueError("vault_root cannot contain NUL bytes.")
        vr_path = Path(raw_vr)
        if not vr_path.is_symlink() and not is_junction_path(vr_path):
            cand = vr_path.resolve(strict=True)
            # Ensure explicit vault_root is a dir inside the permitted root and encloses the note.
            if cand.is_dir() and cand.is_relative_to(matched_root) and resolved.is_relative_to(cand):
                eff_vault = cand
    if eff_vault is None:
        for v in discover_obsidian_vaults(home=home, user_home=u_home):
            vp = Path(v["path"])
            if resolved.is_relative_to(vp):
                eff_vault = vp
                break
    if eff_vault is None:
        cur = resolved.parent
        while cur.is_relative_to(matched_root):
            if (cur / ".obsidian").is_dir():
                eff_vault = cur
                break
            if cur == matched_root or cur == cur.parent:
                break
            cur = cur.parent

    rel_posix = (resolved.relative_to(eff_vault) if eff_vault else rel_from_root).as_posix()
    raw_text = read_safe_markdown_text(resolved, max_bytes=max_note_bytes).replace("\r\n", "\n")
    parsed = _parse_markdown_note(resolved, rel_posix, text=raw_text)
    note_label = SecurityLabel.from_dict(parsed.get("security_label"))
    if not eff_clearance.dominates(note_label):
        raise PermissionError(
            f"MLS_CLEARANCE_DENIED: Note security rank {note_label.rank} exceeds session clearance rank {eff_clearance.rank}."
        )
    resolved_wikilinks = _resolve_vault_wikilinks(eff_vault, rel_posix, parsed["wikilinks"])
    excerpt = _redact_secrets(raw_text)[:_MAX_PREVIEW_CHARS]

    node_id = ""
    obsidian_uri = ""
    opscryer_url = ""
    if eff_vault is not None:
        v_slug = _slugify(eff_vault.name, fallback="vault")
        rel_no_ext = rel_posix[:-3] if rel_posix.lower().endswith(".md") else rel_posix
        node_id = f"obsidian-note:{v_slug}:{_slugify_rel(rel_no_ext)}"
        obsidian_uri = f"obsidian://open?vault={quote(eff_vault.name, safe='')}&file={quote(rel_posix, safe='/')}"
        opscryer_url = build_opscryer_deep_link(node_id, view="local_links", depth=2, home=home)

    return {
        "ok": True,
        "path": str(resolved),
        "file_uri": resolved.as_uri(),
        "relative_path": rel_posix,
        "label": parsed["label"],
        "kind": parsed["kind"],
        "domain": parsed["domain"],
        "security_label": parsed["security_label"],
        "tags": parsed["tags"],
        "wikilinks": parsed["wikilinks"],
        "resolved_wikilinks": resolved_wikilinks,
        "summary": parsed["summary"],
        "excerpt": excerpt,
        "truncated": len(raw_text) > _MAX_PREVIEW_CHARS,
        "node_id": node_id,
        "obsidian_uri": obsidian_uri,
        "opscryer_url": opscryer_url,
    }
