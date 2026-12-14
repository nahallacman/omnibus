# SPDX-License-Identifier: Apache-2.0
"""Deterministic Zero-AI personal-tier Obsidian vault and Markdown KG harvester."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import Any, Iterable
from urllib.parse import quote, unquote, urlparse

import yaml

from omnibus_engine.harvesters.registry import HarvestContext, HarvesterPlugin, HarvestResult
from omnibus_engine.kg.graph import SPATIAL_DOMAINS, compute_graph_revision
from omnibus_engine.security.boundary_linter import sanitize_git_url, scrub_graph_credentials
from omnibus_engine.security.mls_lattice import SecurityLabel

DEFAULT_OBSIDIAN_EXCLUDE_DIRS: frozenset[str] = frozenset({".obsidian", ".trash", ".git", "Private", "private", "node_modules"})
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
_URI_CRED_RE = re.compile(r"([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
_SECRET_REDACTORS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?", re.DOTALL), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"(?i)(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._\-+/=]{12,}"), "Bearer [REDACTED]"),
)
_EXTERNAL_SCHEMES = ("http://", "https://", "mailto:", "obsidian:", "javascript:", "data:", "tel:")


def _slugify(value: str, fallback: str = "item") -> str:
    return _SAFE_SLUG_RE.sub("-", value.strip().lower()).strip("-_") or fallback


def _slugify_rel(rel_posix: str) -> str:
    return "/".join(_slugify(p, fallback="part") for p in rel_posix.split("/") if p) or "note"


def _redact_secrets(text: str) -> str:
    """Scrub embedded credentials, bearer tokens, API keys, and PEM blocks from text."""
    cleaned = _URI_CRED_RE.sub(r"\1", str(scrub_graph_credentials(text or "")))
    for pattern, replacement in _SECRET_REDACTORS:
        cleaned = pattern.sub(replacement, cleaned)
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


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str, str | None]:
    """Parse optional YAML frontmatter safely without crashing on malformed YAML."""
    normalized = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.startswith("---\n") and normalized != "---":
        return {}, normalized, None
    lines = normalized.split("\n")
    end_idx = next((i for i in range(1, len(lines)) if lines[i].strip() in {"---", "..."}), -1)
    if end_idx == -1:
        return {}, normalized, None
    body = "\n".join(lines[end_idx + 1 :])
    try:
        loaded = yaml.safe_load("\n".join(lines[1:end_idx]))
    except yaml.YAMLError as exc:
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
    """Allow only http:// or https:// URLs with a host; reject javascript:/file: schemes."""
    text = str(raw_url or "").strip()
    if not text:
        return "", None
    parsed = urlparse(text)
    # Enforce strict http/https scheme allowlist and non-empty netloc before accepting primary_url.
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return "", f"Rejected unsafe primary_url scheme '{parsed.scheme or 'relative'}'."
    return sanitize_git_url(text), None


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
        return _redact_secrets(" ".join(explicit.split()))[:240]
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
    joined = _redact_secrets(" ".join(" ".join(prose_lines).split()))
    if len(joined) > 240:
        joined = joined[:237].rsplit(" ", 1)[0].rstrip(" ,;:-") + "..."
    return joined


def _parse_markdown_note(note_file: Path, rel_posix: str) -> dict[str, Any]:
    fm, body, fm_warn = _split_frontmatter(note_file.read_text(encoding="utf-8", errors="replace"))
    clean_body = _strip_code_segments(body)
    warnings: list[str] = [f"{rel_posix}: {fm_warn}"] if fm_warn else []

    raw_title = str(fm.get("title") or "").strip()
    if not raw_title:
        h1 = _H1_HEADING_RE.search(clean_body)
        raw_title = h1.group(1).strip() if h1 else note_file.stem
    primary_url, url_warn = _sanitize_primary_url(fm.get("primary_url") or fm.get("url"))
    if url_warn:
        warnings.append(f"{rel_posix}: {url_warn}")

    fm_tags = [t.lstrip("#").lower() for t in _coerce_str_list(fm.get("tags")) if t.lstrip("#")]
    inline_tags = [m.group(1).lower() for m in _INLINE_TAG_RE.finditer(clean_body)]
    wikilinks: list[dict[str, str]] = []
    for m in _WIKILINK_RE.finditer(clean_body):
        raw_t = m.group(1).split("|", 1)[0].strip()
        note_part, heading_part = raw_t.split("#", 1) if "#" in raw_t else (raw_t, "")
        if note_part.strip():
            wikilinks.append({"target": note_part.strip(), "heading": heading_part.strip()})

    md_links: list[dict[str, str]] = []
    for m in _MD_LINK_RE.finditer(clean_body):
        href = m.group(2).strip().split()[0].strip("<>")
        # Ignore anchors and external URI schemes so only relative vault Markdown targets are tracked.
        if not href or href.startswith("#") or href.lower().startswith(_EXTERNAL_SCHEMES):
            continue
        md_links.append({"label": m.group(1).strip(), "href": href})

    raw_kind = str(fm.get("kind") or "knowledge_article").strip().lower()
    raw_domain = str(fm.get("domain") or "processes_workflows").strip().lower()
    raw_status = str(fm.get("status") or "healthy").strip().lower()
    return {
        "label": _redact_secrets(raw_title) or note_file.stem,
        "kind": raw_kind if raw_kind in _SAFE_NOTE_KINDS else "knowledge_article",
        "domain": raw_domain if raw_domain in _VALID_DOMAINS else "processes_workflows",
        "status": raw_status if _SAFE_STATUS_RE.fullmatch(raw_status) else "healthy",
        "summary": _extract_summary(fm, body), "primary_url": primary_url,
        "tags": sorted(set(fm_tags + inline_tags)),
        "aliases": list(dict.fromkeys(_coerce_str_list(fm.get("aliases")) + _coerce_str_list(fm.get("alias")))),
        "brain_refs": list(dict.fromkeys(_coerce_str_list(fm.get("brain_refs")))),
        "security_label": _parse_mls_label(fm), "wikilinks": wikilinks, "md_links": md_links, "warnings": warnings,
    }


def _walk_vault_markdown(vault_root: Path, exclude_names: frozenset[str], warnings: list[str]) -> tuple[list[Path], int, int]:
    """Recursively collect Markdown files inside ``vault_root``, refusing all symlinks/escapes."""
    files: list[Path] = []
    skipped_symlinks, skipped_excluded = 0, 0
    stack: list[Path] = [vault_root]
    while stack:
        for entry in sorted(stack.pop().iterdir(), key=lambda p: p.name.lower(), reverse=True):
            rel_posix = entry.relative_to(vault_root).as_posix()
            try:
                resolved = None if entry.is_symlink() else entry.resolve(strict=True)
            except OSError:
                resolved = None
            # Refuse symlinks, broken links, or any resolved target outside vault_root.
            if resolved is None or not resolved.is_relative_to(vault_root):
                skipped_symlinks += 1
                warnings.append(f"Refused symlink or vault escape path: {rel_posix}")
                continue
            if entry.is_dir():
                if entry.name in exclude_names or rel_posix in exclude_names:
                    skipped_excluded += 1
                else:
                    stack.append(entry)
            elif entry.is_file() and entry.suffix.lower() == ".md":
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
) -> dict[str, Any]:
    """Harvest a local Obsidian/Markdown vault into a personal-tier Knowledge Graph dict."""
    vault_root = Path(vault_path).resolve(strict=True)
    if not vault_root.is_dir():
        raise NotADirectoryError(f"Obsidian vault path is not a directory: {vault_root}")
    exclude_set = DEFAULT_OBSIDIAN_EXCLUDE_DIRS if exclude_dirs is None else frozenset(str(d).strip() for d in exclude_dirs if str(d).strip())
    warnings: list[str] = []
    md_files, skipped_symlinks, skipped_excluded = _walk_vault_markdown(vault_root, exclude_set, warnings)
    vault_slug, cache_hits, cache_misses = _slugify(vault_root.name, fallback="vault"), 0, 0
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
        rel_no_ext = rel_posix[:-3] if rel_posix.lower().endswith(".md") else rel_posix
        base_nid = f"obsidian-note:{vault_slug}:{_slugify_rel(rel_no_ext)}"
        note_id = f"{base_nid}-{hashlib.sha256(rel_posix.encode('utf-8')).hexdigest()[:6]}" if base_nid in used_ids else base_nid
        used_ids.add(note_id)

        st, cache_key = note_file.stat(), str(note_file)
        cached = cache.get(cache_key) if cache is not None else None
        # Reuse parsed note metadata when file mtime_ns and byte size match the incremental cache.
        if isinstance(cached, dict) and cached.get("mtime_ns") == st.st_mtime_ns and cached.get("size") == st.st_size and isinstance(cached.get("parsed"), dict):
            parsed, cache_hits = cached["parsed"], cache_hits + 1
        else:
            parsed, cache_misses = _parse_markdown_note(note_file, rel_posix), cache_misses + 1
            if cache is not None:
                cache[cache_key] = {"mtime_ns": st.st_mtime_ns, "size": st.st_size, "parsed": parsed}

        warnings.extend(parsed["warnings"])
        note_records.append({"id": note_id, "file": note_file, "rel_posix": rel_posix, "rel_path": rel_path, "parsed": parsed})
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
        nid, parsed, rel_posix, note_file = rec["id"], rec["parsed"], rec["rel_posix"], rec["file"]
        note_meta: dict[str, Any] = {"relative_path": rel_posix, "vault_name": vault_root.name}
        if parsed["aliases"]:
            note_meta["aliases"] = list(parsed["aliases"])
        if include_local_uri:
            note_meta["local_uri"] = f"obsidian://open?vault={quote(vault_root.name, safe='')}&file={quote(rel_posix, safe='/')}"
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
            cand = (note_file.parent / href_clean).resolve() if href_clean else None
            if cand is not None and cand.is_relative_to(vault_root):
                target_id = by_abs_path.get(cand) or by_abs_path.get(cand.with_suffix(".md"))
                if target_id:
                    _add_edge(nid, target_id, "links_to", {"label": ml["label"]})
        for ref_id in parsed["brain_refs"]:
            _add_edge(nid, ref_id, "relates_to", {"cross_link": True, "kind": "brain_ref"})

    nodes.sort(key=lambda item: str(item["id"]))
    edges.sort(key=lambda item: (str(item["source"]), str(item["target"]), str(item["relation"])))
    return {
        "schema_version": "2.0.0", "source_id": vault_node_id, "title": f"Obsidian Vault: {vault_root.name}",
        "tier": "personal", "vault": vault_root.name, "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "node_count": len(nodes), "edge_count": len(edges), "warnings": warnings,
        "stats": {"files_scanned": len(md_files), "cache_hits": cache_hits, "cache_misses": cache_misses, "skipped_symlinks": skipped_symlinks, "skipped_excluded": skipped_excluded},
        "nodes": nodes, "edges": edges,
    }


class ObsidianVaultHarvester(HarvesterPlugin):
    """Harvests local Obsidian vaults into personal-tier Knowledge Graph nodes and edges."""

    plugin_id, requires_auth = "obsidian_vault", False
    description = "Harvests local Obsidian/Markdown vaults into personal-tier KG nodes and edges."

    def __init__(self, vault_path: Path | str | None = None, *, exclude_dirs: Iterable[str] | None = None, include_local_uri: bool = True) -> None:
        self._vault_path = Path(vault_path) if vault_path is not None else None
        self._exclude_dirs, self._include_local_uri = exclude_dirs, include_local_uri
        self._cache: dict[str, dict[str, Any]] = {}

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        vault_opt = ctx.options.get("obsidian_vault") or self._vault_path
        if not vault_opt:
            return HarvestResult(plugin_id=self.plugin_id, status="ok", nodes=[], edges=[])
        opt_cache = ctx.options.get("obsidian_cache")
        try:
            doc = harvest_obsidian_vault(
                vault_opt,
                exclude_dirs=ctx.options.get("obsidian_exclude_dirs", self._exclude_dirs),
                include_local_uri=bool(ctx.options.get("obsidian_include_local_uri", self._include_local_uri)),
                cache=opt_cache if isinstance(opt_cache, dict) else self._cache,
            )
        except (FileNotFoundError, NotADirectoryError, OSError, ValueError) as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        return HarvestResult(
            plugin_id=self.plugin_id, status="ok", nodes=doc["nodes"], edges=doc["edges"], warnings=doc["warnings"],
            metadata={"vault": doc["vault"], "tier": "personal", "graph_revision": doc["graph_revision"], "stats": doc["stats"]},
        )
