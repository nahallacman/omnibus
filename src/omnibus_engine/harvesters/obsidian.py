# SPDX-License-Identifier: Apache-2.0
"""Deterministic Zero-AI personal-tier Obsidian vault and Markdown KG harvester."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import Any, Iterable
import unicodedata
from urllib.parse import quote, unquote, urlparse

import yaml

from omnibus_engine.harvesters.registry import HarvestContext, HarvesterPlugin, HarvestResult
from omnibus_engine.kg.graph import SPATIAL_DOMAINS, compute_graph_revision
from omnibus_engine.security.boundary_linter import sanitize_git_url, scrub_graph_credentials
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import (
    UNSAFE_URL_CHARS_RE,
    exceeds_yaml_nesting_depth,
    is_junction_path_compat,
    is_reserved_device_name,
    redact_sensitive_text,
    reject_unc_or_device_path,
    sanitize_untrusted_text,
)

DEFAULT_OBSIDIAN_EXCLUDE_DIRS: frozenset[str] = frozenset({".obsidian", ".trash", ".git", "Private", "private", "node_modules"})
MAX_OBSIDIAN_NOTE_BYTES = 2 * 1024 * 1024
MAX_FRONTMATTER_BYTES = 64 * 1024
MAX_VAULT_DEPTH = 32
MAX_VAULT_FILES = 10_000
_URI_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*:", re.IGNORECASE)
_WIN_DRIVE_RE = re.compile(r"^[a-z]:", re.IGNORECASE)
_VALID_DOMAINS: frozenset[str] = frozenset(SPATIAL_DOMAINS)
_SAFE_NOTE_KINDS: frozenset[str] = frozenset({"knowledge_article", "note", "concept", "runbook", "process", "workflow", "project", "service", "skill", "decision", "moc"})
_SAFE_STATUS_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,31}$")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9\-_]+")
_SAFE_COMP_RE = re.compile(r"[^a-z0-9_.\-]+")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_INLINE_TAG_RE = re.compile(r"(?:^|(?<=[\s(\[,]))#([A-Za-z_][A-Za-z0-9_/\-]{0,63})(?=$|[\s.,;:!?)\]}])")
_WIKILINK_RE = re.compile(r"\[\[([^\[\]\n]+)\]\]")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\n]+)\)")
_H1_HEADING_RE = re.compile(r"(?m)^#[ \t]+(.+?)[ \t]*#*[ \t]*$")
_EXTERNAL_SCHEMES = ("http://", "https://", "mailto:", "obsidian:", "javascript:", "data:", "tel:")


def _slugify(value: str, fallback: str = "item") -> str:
    return _SAFE_SLUG_RE.sub("-", value.strip().lower()).strip("-_") or fallback


def _slugify_rel(rel_posix: str) -> str:
    return "/".join(_slugify(p, fallback="part") for p in rel_posix.split("/") if p) or "note"


def _redact_secrets(text: str) -> str:
    """Scrub embedded credentials, bearer tokens, API keys, JWTs, and PEM blocks from text."""
    cleaned, _ = redact_sensitive_text(str(scrub_graph_credentials(text or "")))
    return cleaned


def _strip_code_segments(body: str) -> str:
    """Remove fenced code blocks and inline code spans before link/tag extraction."""
    kept: list[str] = []
    fence = ""
    for line in body.splitlines():
        stripped = line.lstrip(" \t")
        if not fence:
            if stripped.startswith(("```", "~~~")):
                fence = stripped[:3]
                continue
            kept.append(_INLINE_CODE_RE.sub(" ", line))
        elif stripped.startswith(fence):
            fence = ""
    return "\n".join(kept)


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects anchor/alias expansion bombs in frontmatter."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not permitted in Obsidian frontmatter.")
        return super().compose_node(parent, index)


def normalize_dir_name(name: str) -> str:
    """Normalize directory names with Unicode NFC and casefolding for exclusion checks."""
    return unicodedata.normalize("NFC", str(name or "")).strip().strip("/\\").casefold()


def is_junction_path(path: Path) -> bool:
    """Return True if ``path`` is an OS directory junction (Python 3.11+ safe without OS branching)."""
    return is_junction_path_compat(path)


def read_safe_markdown_text(note_file: Path, *, max_bytes: int = MAX_OBSIDIAN_NOTE_BYTES) -> str:
    """Read a regular UTF-8 Markdown file with strict size, symlink, device-name, and binary guards."""
    reject_unc_or_device_path(note_file)
    st = os.lstat(note_file)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refused non-regular Markdown path: {note_file.name}")
    if st.st_size > max_bytes:
        raise ValueError(f"Markdown note exceeds size limit ({st.st_size} > {max_bytes} bytes): {note_file.name}")
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(note_file, open_flags)
    try:
        f_st = os.fstat(fd)
        if not stat.S_ISREG(f_st.st_mode):
            raise ValueError(f"Refused non-regular Markdown descriptor: {note_file.name}")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"Markdown note exceeds size limit ({len(raw)} > {max_bytes} bytes): {note_file.name}")
    if b"\x00" in raw:
        raise ValueError(f"Refused binary or NUL-byte file masquerading as Markdown: {note_file.name}")
    sample = raw[:8192]
    if sample:
        # Reject files dominated by non-whitespace ASCII control bytes (binary blobs without NUL).
        ctrl_count = sum(1 for b in sample if b < 9 or (13 < b < 32))
        if ctrl_count > max(8, len(sample) // 20):
            raise ValueError(f"Refused binary control-byte file masquerading as Markdown: {note_file.name}")
    text = raw.decode("utf-8", errors="replace")
    if text and text.count("\ufffd") > max(8, len(text) // 20):
        raise ValueError(f"Refused non-UTF8 binary file masquerading as Markdown: {note_file.name}")
    return text


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str, str | None]:
    """Parse optional YAML frontmatter safely without crashing on malformed YAML or alias bombs."""
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n") and normalized != "---":
        return {}, normalized, None
    lines = normalized.split("\n")
    end_idx = next((i for i in range(1, len(lines)) if lines[i].strip() in {"---", "..."}), -1)
    if end_idx == -1:
        return {}, normalized, None
    body = "\n".join(lines[end_idx + 1 :])
    fm_raw = "\n".join(lines[1:end_idx])
    if len(fm_raw.encode("utf-8")) > MAX_FRONTMATTER_BYTES:
        return {}, body, f"Ignored oversized YAML frontmatter (>{MAX_FRONTMATTER_BYTES} bytes)."
    if exceeds_yaml_nesting_depth(fm_raw, max_depth=32):
        return {}, body, "Ignored deeply nested YAML frontmatter (>32 levels)."
    try:
        loaded = yaml.load(fm_raw, Loader=_NoAliasSafeLoader)
    except (yaml.YAMLError, RecursionError) as exc:
        return {}, body, f"Malformed YAML frontmatter: {exc}"
    if loaded is not None and not isinstance(loaded, dict):
        return {}, body, "Ignored non-mapping YAML frontmatter."
    return (loaded or {}), body, None


def _coerce_str_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [p.strip() for p in re.split(r"[,;\n]+", raw) if p.strip()]
    if isinstance(raw, (list, tuple, set)):
        return [str(i).strip() for i in raw if i is not None and str(i).strip()]
    return [s] if (s := str(raw).strip()) else []


def _sanitize_primary_url(raw_url: Any) -> tuple[str, str | None]:
    """Allow only http:// or https:// URLs with a host; reject unsafe schemes and markup/escape chars."""
    text = str(raw_url or "").strip()
    if not text:
        return "", None
    if UNSAFE_URL_CHARS_RE.search(text):
        return "", "Rejected primary_url containing unsafe whitespace, control, backslash, or markup characters."
    parsed = urlparse(text)
    # Enforce strict http/https scheme allowlist and non-empty netloc before accepting primary_url.
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return "", f"Rejected unsafe primary_url scheme '{parsed.scheme or 'relative'}'."
    cleaned = sanitize_git_url(text)
    if UNSAFE_URL_CHARS_RE.search(cleaned):
        return "", "Rejected sanitized primary_url containing unsafe characters."
    return cleaned, None


def _parse_mls_label(frontmatter: dict[str, Any]) -> dict[str, Any]:
    raw_rank, rank = frontmatter.get("mls_rank", 0), 0
    # Exclude booleans (subclass of int in Python) and clamp parsed rank to [0, 100].
    if raw_rank is not None and not isinstance(raw_rank, bool):
        try:
            rank = max(0, min(100, int(raw_rank)))
        except (TypeError, ValueError):
            rank = 0
    comps = {c for item in _coerce_str_list(frontmatter.get("compartments")) if (c := _SAFE_COMP_RE.sub("-", item.lower()).strip("-"))}
    return SecurityLabel(rank=rank, compartments=frozenset(comps)).to_dict()


def _strip_fenced_blocks(body: str) -> str:
    kept: list[str] = []
    fence = ""
    for line in body.splitlines():
        stripped = line.lstrip(" \t")
        if not fence:
            if stripped.startswith(("```", "~~~")):
                fence = stripped[:3]
                continue
            kept.append(line)
        elif stripped.startswith(fence):
            fence = ""
    return "\n".join(kept)


def _extract_summary(frontmatter: dict[str, Any], raw_body: str) -> str:
    explicit = str(frontmatter.get("summary") or frontmatter.get("description") or "").strip()
    if explicit:
        return sanitize_untrusted_text(_redact_secrets(explicit), max_len=240)
    # Redact secrets over the full body first so multi-line PEM blocks cannot leak base64 lines.
    prose_lines: list[str] = []
    for line in _redact_secrets(_strip_fenced_blocks(raw_body)).splitlines():
        stripped = line.strip()
        # Skip blank lines, markdown headings, and thematic horizontal rules when summarizing prose.
        if not stripped or stripped.startswith("#") or stripped in {"---", "***", "___"}:
            continue
        prose = _WIKILINK_RE.sub(lambda m: m.group(1).split("|")[-1].split("#")[0].strip(), _MD_LINK_RE.sub(r"\1", stripped))
        prose = re.sub(r"`([^`\n]+)`", r"\1", prose).replace("**", "").replace("__", "")
        prose_lines.append(prose)
        if sum(len(part) for part in prose_lines) >= 260:
            break
    joined = sanitize_untrusted_text(_redact_secrets(" ".join(prose_lines)), max_len=260)
    if len(joined) > 240:
        joined = joined[:237].rsplit(" ", 1)[0].rstrip(" ,;:-") + "..."
    return joined


def _parse_markdown_note(
    note_file: Path,
    rel_posix: str,
    *,
    text: str | None = None,
    max_bytes: int = MAX_OBSIDIAN_NOTE_BYTES,
) -> dict[str, Any]:
    raw_text = read_safe_markdown_text(note_file, max_bytes=max_bytes) if text is None else text
    fm, body, fm_warn = _split_frontmatter(raw_text)
    clean_body = _strip_code_segments(body)
    warnings: list[str] = [f"{rel_posix}: {fm_warn}"] if fm_warn else []

    raw_title = str(fm.get("title") or "").strip()
    if not raw_title:
        h1 = _H1_HEADING_RE.search(clean_body)
        raw_title = h1.group(1).strip() if h1 else note_file.stem
    primary_url, url_warn = _sanitize_primary_url(fm.get("primary_url") or fm.get("url"))
    if url_warn:
        warnings.append(f"{rel_posix}: {url_warn}")

    raw_tags = [t.lstrip("#") for t in _coerce_str_list(fm.get("tags")) if t.lstrip("#")]
    raw_tags.extend(m.group(1) for m in _INLINE_TAG_RE.finditer(clean_body))
    clean_tags: list[str] = []
    for raw_t in raw_tags:
        red_t, hits = redact_sensitive_text(raw_t)
        sanitized_t = sanitize_untrusted_text(red_t if hits else raw_t.lower(), max_len=64)
        if sanitized_t:
            clean_tags.append(sanitized_t)
    wikilinks: list[dict[str, str]] = []
    for m in _WIKILINK_RE.finditer(clean_body):
        raw_t = m.group(1).split("|", 1)[0].strip()
        note_part, heading_part = raw_t.split("#", 1) if "#" in raw_t else (raw_t, "")
        if note_part.strip():
            safe_heading = sanitize_untrusted_text(_redact_secrets(heading_part.strip()), max_len=120)
            wikilinks.append({"target": note_part.strip(), "heading": safe_heading})

    md_links: list[dict[str, str]] = []
    for m in _MD_LINK_RE.finditer(clean_body):
        href = m.group(2).strip().split()[0].strip("<>")
        # Reject anchors, external/arbitrary URI schemes, UNC paths, absolute paths, and NUL bytes.
        if (
            not href
            or "\x00" in href
            or href.startswith(("#", "/", "\\"))
            or href.lower().startswith(_EXTERNAL_SCHEMES)
            or bool(_URI_SCHEME_RE.match(href))
            or bool(_WIN_DRIVE_RE.match(href))
        ):
            continue
        safe_link_label = sanitize_untrusted_text(_redact_secrets(m.group(1).strip()), max_len=160)
        md_links.append({"label": safe_link_label, "href": href})

    raw_kind = str(fm.get("kind") or "knowledge_article").strip().lower()
    raw_domain = str(fm.get("domain") or "processes_workflows").strip().lower()
    raw_status = str(fm.get("status") or "healthy").strip().lower()
    raw_aliases = dict.fromkeys(_coerce_str_list(fm.get("aliases")) + _coerce_str_list(fm.get("alias")))
    redacted_aliases = [
        cleaned
        for a in raw_aliases
        if (cleaned := sanitize_untrusted_text(_redact_secrets(a), max_len=120))
    ][:16]
    redacted_refs = list(dict.fromkeys(
        cleaned
        for r in _coerce_str_list(fm.get("brain_refs"))
        if (cleaned := sanitize_untrusted_text(_redact_secrets(r), max_len=160))
    ))
    safe_label = (
        sanitize_untrusted_text(_redact_secrets(raw_title), max_len=160)
        or sanitize_untrusted_text(_redact_secrets(note_file.stem), max_len=160)
        or "note"
    )
    raw_lock = fm.get("non_overridable")
    # Honor non_overridable strictly from parsed YAML frontmatter (boolean True or literal 'true' string).
    is_non_overridable = raw_lock is True or (isinstance(raw_lock, str) and raw_lock.strip().lower() == "true")
    return {
        "label": safe_label,
        "kind": raw_kind if raw_kind in _SAFE_NOTE_KINDS else "knowledge_article",
        "domain": raw_domain if raw_domain in _VALID_DOMAINS else "processes_workflows",
        "status": raw_status if _SAFE_STATUS_RE.fullmatch(raw_status) else "healthy",
        "summary": _extract_summary(fm, body), "primary_url": primary_url,
        "tags": sorted(set(clean_tags))[:32],
        "aliases": redacted_aliases,
        "brain_refs": redacted_refs,
        "non_overridable": is_non_overridable,
        "security_label": _parse_mls_label(fm), "wikilinks": wikilinks, "md_links": md_links, "warnings": warnings,
    }


def _walk_vault_markdown(
    vault_root: Path,
    exclude_names: frozenset[str],
    warnings: list[str],
    *,
    max_depth: int = MAX_VAULT_DEPTH,
    max_files: int = MAX_VAULT_FILES,
) -> tuple[list[Path], int, int]:
    """Recursively collect Markdown files inside ``vault_root``, refusing symlinks, junctions, and deep bombs."""
    files: list[Path] = []
    skipped_symlinks, skipped_excluded = 0, 0
    norm_excludes = frozenset(normalize_dir_name(d) for d in exclude_names if normalize_dir_name(d))
    visited_dirs: set[Path] = {vault_root}
    stack: list[tuple[Path, int]] = [(vault_root, 0)]
    while stack:
        cur_dir, depth = stack.pop()
        try:
            entries = sorted(cur_dir.iterdir(), key=lambda p: p.name.lower(), reverse=True)
        except OSError as exc:
            warnings.append(f"Skipped unreadable directory '{cur_dir.relative_to(vault_root).as_posix()}': {exc}")
            continue
        for entry in entries:
            rel_posix = entry.relative_to(vault_root).as_posix()
            if is_reserved_device_name(entry.name):
                skipped_excluded += 1
                warnings.append(f"Refused reserved device filename: {rel_posix}")
                continue
            try:
                # Refuse symlinks, OS directory junctions, broken links, or resolved targets outside vault_root.
                if entry.is_symlink() or is_junction_path(entry):
                    resolved = None
                else:
                    resolved = entry.resolve(strict=True)
            except OSError:
                resolved = None
            if resolved is None or not resolved.is_relative_to(vault_root):
                skipped_symlinks += 1
                warnings.append(f"Refused symlink or vault escape path: {rel_posix}")
                continue
            if entry.is_dir():
                norm_name = normalize_dir_name(entry.name)
                norm_rel = normalize_dir_name(rel_posix)
                if norm_name in norm_excludes or norm_rel in norm_excludes:
                    skipped_excluded += 1
                elif depth >= max_depth:
                    skipped_excluded += 1
                    warnings.append(f"Refused directory exceeding max depth ({max_depth}): {rel_posix}")
                elif resolved in visited_dirs:
                    skipped_symlinks += 1
                    warnings.append(f"Refused cyclic directory path: {rel_posix}")
                else:
                    visited_dirs.add(resolved)
                    stack.append((entry, depth + 1))
            elif entry.is_file() and entry.suffix.lower() == ".md":
                if len(files) >= max_files:
                    warnings.append(f"Stopped vault walk at max file cap ({max_files}).")
                    stack.clear()
                    break
                files.append(resolved)
    files.sort(key=lambda p: p.relative_to(vault_root).as_posix().lower())
    return files, skipped_symlinks, skipped_excluded


def _personal_node(node_id: str, label: str, **fields: Any) -> dict[str, Any]:
    node: dict[str, Any] = {
        "id": node_id, "label": label, "tier": "personal", "source_system": "obsidian_vault",
        "kind": fields.get("kind", "knowledge_article"), "domain": fields.get("domain", "processes_workflows"),
        "level_index": int(fields.get("level_index", 1)), "summary": str(fields.get("summary", "")),
        "status": str(fields.get("status", "healthy")), "primary_url": str(fields.get("primary_url", "")),
        "security_label": dict(fields.get("security_label") or {"rank": 0, "compartments": []}),
        "tags": list(fields.get("tags") or []), "metadata": dict(fields.get("metadata") or {}),
    }
    if "drilldown_children" in fields:
        node["drilldown_children"] = list(fields["drilldown_children"])
    if fields.get("section"):
        node["section"] = str(fields["section"])
    return node


def harvest_obsidian_vault(
    vault_path: Path | str, *, exclude_dirs: Iterable[str] | None = None,
    include_local_uri: bool = True, cache: dict[str, dict[str, Any]] | None = None,
    max_note_bytes: int = MAX_OBSIDIAN_NOTE_BYTES, max_depth: int = MAX_VAULT_DEPTH,
) -> dict[str, Any]:
    """Harvest a local Obsidian/Markdown vault into a personal-tier Knowledge Graph dict."""
    reject_unc_or_device_path(vault_path)
    raw_vault = Path(vault_path)
    # Refuse symlink or directory-junction vault roots before resolving filesystem paths.
    if raw_vault.is_symlink() or is_junction_path_compat(raw_vault):
        raise ValueError(f"Refused symlink or junction Obsidian vault root: {raw_vault}")
    vault_root = raw_vault.resolve(strict=True)
    if not vault_root.is_dir():
        raise NotADirectoryError(f"Obsidian vault path is not a directory: {vault_root}")
    if vault_root == vault_root.parent:
        raise ValueError(f"Refused filesystem root as Obsidian vault path: {vault_root}")
    # Always union default sensitive exclusions so passing exclude_dirs=[] can never expose Private/.git/.obsidian.
    extra_excludes = frozenset(str(d).strip() for d in (exclude_dirs or ()) if str(d).strip())
    exclude_set = DEFAULT_OBSIDIAN_EXCLUDE_DIRS | extra_excludes
    warnings: list[str] = []
    md_files, skipped_symlinks, skipped_excluded = _walk_vault_markdown(
        vault_root, exclude_set, warnings, max_depth=max(1, int(max_depth)),
    )
    vault_slug, cache_hits, cache_misses, skipped_unsafe = _slugify(vault_root.name, fallback="vault"), 0, 0, 0
    vault_node_id = f"obsidian-vault:{vault_slug}"
    note_records: list[dict[str, Any]] = []
    used_ids: set[str] = {vault_node_id}
    by_abs_path: dict[Path, str] = {}
    by_rel_path: dict[str, str] = {}
    by_stem: dict[str, str] = {}
    by_alias: dict[str, str] = {}
    folder_children: dict[str, list[str]] = {"": []}

    for note_file in md_files:
        rel_path = note_file.relative_to(vault_root)
        rel_posix = rel_path.as_posix()
        safe_rel_posix = _redact_secrets(rel_posix)
        safe_rel_no_ext = safe_rel_posix[:-3] if safe_rel_posix.lower().endswith(".md") else safe_rel_posix
        rel_no_ext = rel_posix[:-3] if rel_posix.lower().endswith(".md") else rel_posix
        base_nid = f"obsidian-note:{vault_slug}:{_slugify_rel(safe_rel_no_ext)}"
        note_id = f"{base_nid}-{hashlib.sha256(rel_posix.encode('utf-8')).hexdigest()[:6]}" if base_nid in used_ids else base_nid

        try:
            st = note_file.lstat()
        except OSError as exc:
            skipped_unsafe += 1
            warnings.append(f"{rel_posix}: Skipped unreadable note: {exc}")
            continue
        cache_key = str(note_file)
        cached = cache.get(cache_key) if cache is not None else None
        # Reuse parsed note metadata when file mtime_ns and byte size match the incremental cache.
        if isinstance(cached, dict) and cached.get("mtime_ns") == st.st_mtime_ns and cached.get("size") == st.st_size and isinstance(cached.get("parsed"), dict):
            parsed, cache_hits = cached["parsed"], cache_hits + 1
        else:
            try:
                parsed = _parse_markdown_note(note_file, safe_rel_posix, max_bytes=max_note_bytes)
            except (RecursionError, ValueError, OSError) as exc:
                skipped_unsafe += 1
                warnings.append(f"{safe_rel_posix}: {_redact_secrets(str(exc))}")
                continue
            cache_misses += 1
            if cache is not None:
                cache[cache_key] = {"mtime_ns": st.st_mtime_ns, "size": st.st_size, "parsed": parsed}
        used_ids.add(note_id)

        warnings.extend(parsed["warnings"])
        note_records.append({
            "id": note_id, "file": note_file, "rel_posix": rel_posix,
            "safe_rel_posix": safe_rel_posix, "rel_path": rel_path, "parsed": parsed,
        })
        by_abs_path[note_file] = by_rel_path[rel_posix.lower()] = by_rel_path[rel_no_ext.lower()] = note_id
        for key in (note_file.stem.lower(), note_file.name.lower()):
            by_stem.setdefault(key, note_id)
        for alias in (parsed["label"], *parsed["aliases"]):
            by_alias.setdefault(alias.lower(), note_id)

        parent_key = ""
        for depth in range(len(rel_path.parts[:-1])):
            cur_rel = "/".join(rel_path.parts[: depth + 1])
            cur_id = f"obsidian-folder:{vault_slug}:{_slugify_rel(cur_rel)}"
            if cur_id not in folder_children.setdefault(parent_key, []):
                folder_children[parent_key].append(cur_id)
            folder_children.setdefault(cur_rel, [])
            parent_key = cur_rel
        folder_children[parent_key].append(note_id)

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_edge(src: str, dst: str, rel: str, meta: dict[str, Any] | None = None) -> None:
        key = (src, dst, rel)
        # Skip blank, self-referential, or duplicate (source, target, relation) edges.
        if src and dst and src != dst and key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": src, "target": dst, "relation": rel, "tier": "personal", "metadata": meta or {}})

    vault_meta: dict[str, Any] = {"vault_name": vault_root.name, "note_count": len(note_records), "folder_count": len(folder_children) - 1}
    if include_local_uri:
        vault_meta["local_uri"] = f"obsidian://open?vault={quote(vault_root.name, safe='')}"
    root_children = sorted(dict.fromkeys(folder_children.get("", [])))
    nodes.append(_personal_node(
        vault_node_id, vault_root.name, kind="folder", domain="processes_workflows", level_index=0, section="z0_overview",
        summary=f"Local Obsidian vault '{vault_root.name}' ({len(note_records)} notes).",
        tags=["obsidian", "vault"], metadata=vault_meta, drilldown_children=root_children,
    ))
    for cid in root_children:
        _add_edge(vault_node_id, cid, "contains")

    for folder_rel in sorted(k for k in folder_children if k):
        folder_id = f"obsidian-folder:{vault_slug}:{_slugify_rel(folder_rel)}"
        children = sorted(dict.fromkeys(folder_children[folder_rel]))
        nodes.append(_personal_node(
            folder_id, folder_rel.rsplit("/", 1)[-1], kind="folder", domain="processes_workflows",
            level_index=len(folder_rel.split("/")), summary=f"Obsidian folder '{folder_rel}' ({len(children)} items).",
            tags=["obsidian", "folder"], metadata={"folder_path": folder_rel, "vault_name": vault_root.name}, drilldown_children=children,
        ))
        for cid in children:
            _add_edge(folder_id, cid, "contains")

    for rec in note_records:
        nid, parsed, safe_rel_posix, note_file = rec["id"], rec["parsed"], rec["safe_rel_posix"], rec["file"]
        note_meta: dict[str, Any] = {"relative_path": safe_rel_posix, "vault_name": vault_root.name}
        if parsed["aliases"]:
            note_meta["aliases"] = list(parsed["aliases"])
        if include_local_uri:
            note_meta["local_uri"] = f"obsidian://open?vault={quote(vault_root.name, safe='')}&file={quote(safe_rel_posix, safe='/')}"
        nodes.append(_personal_node(
            nid, parsed["label"], kind=parsed["kind"], domain=parsed["domain"], level_index=len(rec["rel_path"].parts),
            summary=parsed["summary"], status=parsed["status"], primary_url=parsed["primary_url"],
            security_label=parsed["security_label"], tags=parsed["tags"], metadata=note_meta,
        ))
        parent_rel = rec["rel_path"].parent.as_posix()
        for wl in parsed["wikilinks"]:
            raw_norm = wl["target"].replace("\\", "/").lstrip("./").lower()
            same_dir = f"{parent_rel.lower()}/{raw_norm}" if parent_rel not in {"", "."} else raw_norm
            target_id = by_rel_path.get(same_dir) or by_rel_path.get(raw_norm) or by_stem.get(raw_norm) or by_alias.get(raw_norm)
            if target_id:
                _add_edge(nid, target_id, "references", {"heading": wl["heading"]} if wl["heading"] else {})
        for ml in parsed["md_links"]:
            href_clean = unquote(ml["href"].split("#", 1)[0].split("?", 1)[0]).strip()
            # Reject NUL bytes, UNC shares, absolute paths, and Windows drive-letter paths before resolving.
            if (
                not href_clean
                or "\x00" in href_clean
                or href_clean.startswith(("/", "\\"))
                or bool(_WIN_DRIVE_RE.match(href_clean))
            ):
                continue
            try:
                reject_unc_or_device_path(href_clean)
                cand = (note_file.parent / href_clean).resolve()
            except (OSError, ValueError):
                continue
            if cand.is_relative_to(vault_root):
                target_id = by_abs_path.get(cand) or by_abs_path.get(cand.with_suffix(".md"))
                if target_id:
                    _add_edge(nid, target_id, "links_to", {"label": ml["label"]})
        for ref_id in parsed["brain_refs"]:
            _add_edge(nid, ref_id, "relates_to", {"cross_link": True, "kind": "brain_ref"})

    total_bytes_scanned = 0
    for rec in note_records:
        try:
            total_bytes_scanned += int(rec["file"].stat().st_size)
        except OSError:
            continue

    warnings = [_redact_secrets(w) for w in warnings]
    nodes.sort(key=lambda item: str(item["id"]))
    edges.sort(key=lambda item: (str(item["source"]), str(item["target"]), str(item["relation"])))
    return {
        "schema_version": "2.0.0", "source_id": vault_node_id, "title": f"Obsidian Vault: {vault_root.name}",
        "tier": "personal", "vault": vault_root.name, "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "node_count": len(nodes), "edge_count": len(edges), "warnings": warnings,
        "stats": {"files_scanned": len(md_files), "source_bytes_scanned": total_bytes_scanned, "cache_hits": cache_hits, "cache_misses": cache_misses, "skipped_symlinks": skipped_symlinks, "skipped_excluded": skipped_excluded, "skipped_unsafe": skipped_unsafe},
        "nodes": nodes, "edges": edges,
    }


class ObsidianVaultHarvester(HarvesterPlugin):
    """Harvests local Obsidian vaults into personal-tier Knowledge Graph nodes and edges."""

    plugin_id, requires_auth = "obsidian_vault", False
    default_tier, stage = "personal", "core"
    description = "Harvests local Obsidian/Markdown vaults into personal-tier KG nodes and edges."
    config_schema: dict[str, Any] = {
        "vault": "Path to local Obsidian vault directory",
        "exclude_dirs": "Optional list of extra directory names to exclude",
    }

    def __init__(self, vault_path: Path | str | None = None, *, exclude_dirs: Iterable[str] | None = None, include_local_uri: bool = True) -> None:
        self._vault_path = Path(vault_path) if vault_path is not None else None
        self._exclude_dirs, self._include_local_uri = exclude_dirs, include_local_uri
        self._cache: dict[str, dict[str, Any]] = {}

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        vault_opt = ctx.options.get("obsidian_vault") or ctx.options.get("vault") or ctx.options.get("path") or self._vault_path
        if not vault_opt:
            return HarvestResult(plugin_id=self.plugin_id, status="ok", nodes=[], edges=[])
        opt_cache = ctx.options.get("obsidian_cache")
        try:
            doc = harvest_obsidian_vault(
                vault_opt,
                exclude_dirs=ctx.options.get("obsidian_exclude_dirs", ctx.options.get("exclude_dirs", self._exclude_dirs)),
                include_local_uri=bool(ctx.options.get("obsidian_include_local_uri", self._include_local_uri)),
                cache=opt_cache if isinstance(opt_cache, dict) else self._cache,
            )
        except (FileNotFoundError, NotADirectoryError, OSError, ValueError) as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        return HarvestResult(
            plugin_id=self.plugin_id, status="ok", nodes=doc["nodes"], edges=doc["edges"], warnings=doc["warnings"],
            metadata={"vault": doc["vault"], "tier": "personal", "graph_revision": doc["graph_revision"], "stats": doc["stats"]},
        )
