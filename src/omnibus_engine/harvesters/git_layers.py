# SPDX-License-Identifier: Apache-2.0
"""Zero-AI 4-layer Git repository and Markdown documentation harvesters for Omnibus."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Sequence
from urllib.parse import unquote

import yaml

from omnibus_engine.harvesters.obsidian import (
    DEFAULT_OBSIDIAN_EXCLUDE_DIRS,
    _NoAliasSafeLoader,
    _WIN_DRIVE_RE,
    _parse_markdown_note,
    _redact_secrets,
    _sanitize_primary_url,
    _slugify,
    _slugify_rel,
    normalize_dir_name,
)
from omnibus_engine.harvesters.registry import HarvestContext, HarvesterPlugin, HarvestResult
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.platform.tier_storage import resolve_workstation_tier_dirs
from omnibus_engine.security.path_and_dlp_guards import (
    exceeds_yaml_nesting_depth,
    is_junction_path_compat,
    is_reserved_device_name,
    redact_sensitive_text,
    reject_unc_or_device_path,
    sanitize_untrusted_text,
)

FOUR_LAYER_ORDER: tuple[str, ...] = ("company", "group", "personal", "project")
DEFAULT_REPO_EXCLUDE_DIRS: frozenset[str] = (
    DEFAULT_OBSIDIAN_EXCLUDE_DIRS
    | frozenset({".venv", "venv", "dist", "build", "__pycache__", ".pytest_cache", ".mypy_cache", "target", "vendor"})
)
_DOC_ROOT_NAMES: frozenset[str] = frozenset({"docs", "doc", "adr", "adrs", "runbooks", "architecture"})
_POLYGLOT_MANIFESTS: tuple[tuple[str, str], ...] = (
    ("pyproject.toml", "python"),
    ("package.json", "javascript"),
    ("go.mod", "go"),
    ("Cargo.toml", "rust"),
    ("pom.xml", "java"),
    ("Chart.yaml", "helm"),
)
_SSH_REMOTE_RE = re.compile(r"^git@([A-Za-z0-9._-]+):(.+?)(?:\.git)?$")
_ORIGIN_URL_RE = re.compile(r'(?ms)^\[remote\s+"origin"\][^\[]*?^\s*url\s*=\s*(.+?)\s*$')
_PYPROJECT_NAME_RE = re.compile(r'(?m)^\s*name\s*=\s*["\']([^"\']+)["\']')
_GOMOD_RE = re.compile(r"(?m)^\s*module\s+(\S+)")
_MAX_SCAN_FILE_BYTES = 512 * 1024


def _resolve_local_git_dir(base: Path, raw_ref: str) -> Path | None:
    """Resolve a gitdir/commondir reference safely, refusing UNC/device paths and symlink/junction dirs."""
    reject_unc_or_device_path(raw_ref)
    cand = Path(raw_ref) if Path(raw_ref).is_absolute() else (base / raw_ref)
    if cand.is_symlink() or is_junction_path_compat(cand):
        return None
    resolved = cand.resolve(strict=True)
    return resolved if resolved.is_dir() else None


def _read_origin_web_url(repo_root: Path) -> str:
    """Extract a credential-free HTTPS repository URL from ``.git/config`` with symlink/UNC/size guards."""
    git_entry = repo_root / ".git"
    try:
        reject_unc_or_device_path(git_entry)
    except ValueError:
        return ""
    if git_entry.is_symlink() or is_junction_path_compat(git_entry):
        return ""
    cfg_path: Path | None = None
    if git_entry.is_dir():
        cfg_path = git_entry / "config"
    elif git_entry.is_file():
        # Handle git worktree ``.git`` pointer files safely with 4 KiB cap and non-symlink local dir checks.
        try:
            with open(git_entry, "rb") as fh:
                first_line = fh.read(4096).decode("utf-8", errors="replace").splitlines()[0]
            if first_line.lower().startswith("gitdir:"):
                git_dir = _resolve_local_git_dir(repo_root, first_line.split(":", 1)[1].strip())
                if git_dir is None:
                    return ""
                commondir_file = git_dir / "commondir"
                if commondir_file.is_file():
                    if commondir_file.is_symlink() or is_junction_path_compat(commondir_file):
                        return ""
                    with open(commondir_file, "rb") as cfh:
                        common_rel = cfh.read(4096).decode("utf-8", errors="replace").strip()
                    common_dir = _resolve_local_git_dir(git_dir, common_rel)
                    cfg_path = (common_dir / "config") if common_dir is not None else None
                else:
                    cfg_path = git_dir / "config"
        except (OSError, IndexError, ValueError):
            cfg_path = None
    # Refuse absent, symlinked, or junctioned git config files before reading.
    if cfg_path is None or cfg_path.is_symlink() or is_junction_path_compat(cfg_path) or not cfg_path.is_file():
        return ""
    try:
        with open(cfg_path, "rb") as fh:
            text = fh.read(32768).decode("utf-8", errors="replace")
    except OSError:
        return ""
    match = _ORIGIN_URL_RE.search(text)
    if not match:
        return ""
    raw_url = match.group(1).strip()
    ssh_match = _SSH_REMOTE_RE.match(raw_url)
    candidate_url = f"https://{ssh_match.group(1)}/{ssh_match.group(2)}" if ssh_match else raw_url
    cleaned, _ = _sanitize_primary_url(candidate_url)
    return (cleaned[:-4] if cleaned.endswith(".git") else cleaned) if cleaned else ""


def _safe_walk_files(
    root_dir: Path,
    exclude_dirs: frozenset[str],
    warnings: list[str],
    *,
    max_files: int = 1200,
    max_depth: int = 32,
) -> list[Path]:
    """Walk ``root_dir`` safely, refusing symlinks, junctions, device names, cycles, and deep bombs."""
    collected: list[Path] = []
    norm_excludes = frozenset(normalize_dir_name(d) for d in exclude_dirs if normalize_dir_name(d))
    visited_dirs: set[Path] = {root_dir}
    stack: list[tuple[Path, int]] = [(root_dir, 0)]
    while stack and len(collected) < max_files:
        cur, depth = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower(), reverse=True)
        except OSError:
            continue
        for entry in entries:
            rel_posix = entry.relative_to(root_dir).as_posix()
            if is_reserved_device_name(entry.name):
                warnings.append(f"Refused reserved device filename: {rel_posix}")
                continue
            try:
                # Refuse symlinks, NTFS directory junctions, and resolved targets outside root_dir.
                if entry.is_symlink() or is_junction_path_compat(entry):
                    resolved = None
                else:
                    resolved = entry.resolve(strict=True)
            except OSError:
                resolved = None
            if resolved is None or not resolved.is_relative_to(root_dir):
                warnings.append(f"Refused symlink or outside path: {rel_posix}")
                continue
            if entry.is_dir():
                norm_name = normalize_dir_name(entry.name)
                norm_rel = normalize_dir_name(rel_posix)
                if norm_name in norm_excludes or norm_rel in norm_excludes:
                    continue
                if entry.name.startswith(".") and entry.name.lower() != ".ai":
                    continue
                if depth >= max_depth:
                    warnings.append(f"Refused directory exceeding max depth ({max_depth}): {rel_posix}")
                    continue
                if resolved in visited_dirs:
                    warnings.append(f"Refused cyclic directory path: {rel_posix}")
                    continue
                visited_dirs.add(resolved)
                stack.append((entry, depth + 1))
            elif entry.is_file():
                collected.append(resolved)
                if len(collected) >= max_files:
                    break
    collected.sort(key=lambda p: p.relative_to(root_dir).as_posix().lower())
    return collected


def _is_repo_doc_markdown(rel_path: Path) -> bool:
    """Select README, docs/ADRs/runbooks, and .ai/knowledge Markdown files (excluding SKILL.md)."""
    if rel_path.suffix.lower() != ".md" or rel_path.name.upper() == "SKILL.MD":
        return False
    parts_low = [p.lower() for p in rel_path.parts]
    if len(parts_low) == 1:
        return parts_low[0] in {"readme.md", "architecture.md", "security.md", "contributing.md", "runbook.md"}
    if parts_low[0] in _DOC_ROOT_NAMES:
        return True
    return len(parts_low) >= 2 and parts_low[0] == ".ai" and parts_low[1] in {"knowledge", "docs", "decisions"}


def _parse_polyglot_manifest(manifest: Path, rel_posix: str, ecosystem: str) -> tuple[str, str]:
    """Extract package/chart name and concise summary from a repository manifest."""
    with open(manifest, "rb") as fh:
        raw = fh.read(32768).decode("utf-8", errors="replace")
    if manifest.name == "package.json":
        try:
            data = json.loads(raw)
            name = sanitize_untrusted_text(_redact_secrets(str(data.get("name") or manifest.parent.name)), max_len=160)
            desc = sanitize_untrusted_text(_redact_secrets(str(data.get("description") or f"Node/TypeScript package ({rel_posix})")), max_len=220)
            return name or manifest.parent.name, desc
        except ValueError:
            return sanitize_untrusted_text(manifest.parent.name, max_len=160), f"JavaScript manifest ({rel_posix})"
    if manifest.name == "pyproject.toml":
        m = _PYPROJECT_NAME_RE.search(raw)
        name = sanitize_untrusted_text(_redact_secrets(m.group(1) if m else manifest.parent.name), max_len=160)
        return name or manifest.parent.name, f"Python package manifest ({rel_posix})"
    if manifest.name == "go.mod":
        m = _GOMOD_RE.search(raw)
        name = sanitize_untrusted_text(_redact_secrets(m.group(1) if m else manifest.parent.name), max_len=160)
        return name or manifest.parent.name, f"Go module ({rel_posix})"
    if manifest.name == "Chart.yaml":
        try:
            if not exceeds_yaml_nesting_depth(raw, max_depth=32):
                data = yaml.load(raw, Loader=_NoAliasSafeLoader) or {}
                if isinstance(data, dict):
                    name = sanitize_untrusted_text(_redact_secrets(str(data.get("name") or manifest.parent.name)), max_len=160)
                    desc = sanitize_untrusted_text(_redact_secrets(str(data.get("description") or f"Helm chart ({rel_posix})")), max_len=220)
                    return name or manifest.parent.name, desc
        except (yaml.YAMLError, RecursionError):
            pass
    return sanitize_untrusted_text(manifest.parent.name, max_len=160), f"{ecosystem} manifest ({rel_posix})"


def _normalize_storage_tier(tier: str) -> str:
    norm = str(tier or "company").strip().lower()
    return norm if norm in {"company", "group", "personal"} else "personal"


def _clean_tags(items: Iterable[Any]) -> list[str]:
    out: list[str] = []
    for raw in items:
        s = str(raw or "").strip()
        if not s:
            continue
        red, hits = redact_sensitive_text(s)
        cleaned = sanitize_untrusted_text(red if hits else s.lower(), max_len=64)
        if cleaned:
            out.append(cleaned)
    return sorted(set(out))[:32]


def harvest_git_repository(
    repo_path: Path | str,
    *,
    tier: str = "company",
    layer: str | None = None,
    source_id: str = "",
    exclude_dirs: Iterable[str] | None = None,
    max_doc_files: int = 250,
) -> dict[str, Any]:
    """Deterministically harvest a Git repository (manifests, Backstage YAML, skills, docs)."""
    reject_unc_or_device_path(repo_path)
    raw_repo = Path(repo_path)
    if raw_repo.is_symlink() or is_junction_path_compat(raw_repo):
        raise ValueError(f"Refused symlink or junction repository root: {raw_repo}")
    root = raw_repo.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Repository path is not a directory: {root}")
    if root == root.parent:
        raise ValueError(f"Refused filesystem root as repository path: {root}")

    storage_tier = _normalize_storage_tier(tier)
    eff_layer = str(layer or tier or storage_tier).strip().lower()
    exclude_set = (
        DEFAULT_REPO_EXCLUDE_DIRS
        if exclude_dirs is None
        else DEFAULT_REPO_EXCLUDE_DIRS | frozenset(str(d).strip() for d in exclude_dirs if str(d).strip())
    )
    warnings: list[str] = []
    files = _safe_walk_files(root, exclude_set, warnings)
    repo_slug = _slugify(root.name, fallback="repo")
    repo_node_id = f"repo:{eff_layer}:{repo_slug}"
    origin_url = _read_origin_web_url(root)
    eff_source_id = source_id or f"git:{eff_layer}:{repo_slug}"

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    files_scanned = 0
    source_bytes_scanned = 0
    doc_count = 0
    skill_records: list[dict[str, Any]] = []

    def _add_edge(src: str, dst: str, rel: str, meta: dict[str, Any] | None = None) -> None:
        key = (src, dst, rel)
        if src and dst and src != dst and key not in seen_edges:
            seen_edges.add(key)
            edge_meta = dict(meta or {})
            edge_meta.setdefault("source_id", eff_source_id)
            edges.append({"source": src, "target": dst, "relation": rel, "tier": storage_tier, "metadata": edge_meta})

    repo_children: list[str] = []
    doc_nodes_by_rel: dict[str, str] = {}
    doc_nodes_by_abs: dict[Path, str] = {}
    pending_doc_links: list[tuple[str, Path, list[dict[str, str]]]] = []
    manifest_map = dict(_POLYGLOT_MANIFESTS)

    for fpath in files:
        rel_path = fpath.relative_to(root)
        rel_posix = rel_path.as_posix()
        try:
            fsize = int(fpath.stat().st_size)
        except OSError:
            continue
        if fsize > _MAX_SCAN_FILE_BYTES:
            continue

        fname = fpath.name
        # 1. Polyglot package/build manifests (Python, JS/TS, Go, Rust, Java, Helm, .NET).
        if fname in manifest_map or fname.endswith(".csproj"):
            eco = manifest_map.get(fname, "dotnet")
            pkg_name, pkg_summary = _parse_polyglot_manifest(fpath, rel_posix, eco)
            pkg_id = f"pkg:{repo_slug}:{_slugify(pkg_name, fallback='pkg')}"
            if pkg_id not in repo_children:
                repo_children.append(pkg_id)
                nodes.append({
                    "id": pkg_id,
                    "label": pkg_name,
                    "kind": "service" if eco == "helm" else "library",
                    "tier": storage_tier,
                    "domain": "deployments_k8s" if eco == "helm" else "company_org",
                    "summary": pkg_summary,
                    "primary_url": origin_url,
                    "tags": [eco, eff_layer, "git-repo"],
                    "source_system": "git_layers",
                    "metadata": {"source_id": eff_source_id, "layer": eff_layer, "manifest": rel_posix, "repo": root.name},
                })
                _add_edge(repo_node_id, pkg_id, "defines")
            files_scanned += 1
            source_bytes_scanned += fsize
            continue

        # 2. Backstage catalog-info.yaml descriptors (components, APIs, systems, links, dependencies).
        if fname.lower() in {"catalog-info.yaml", "catalog-info.yml"}:
            files_scanned += 1
            source_bytes_scanned += fsize
            try:
                raw_yaml = fpath.read_text(encoding="utf-8", errors="replace")
                if exceeds_yaml_nesting_depth(raw_yaml, max_depth=32):
                    warnings.append(f"{rel_posix}: ignored deeply nested Backstage YAML (>32 levels)")
                    continue
                docs = list(yaml.load_all(raw_yaml, Loader=_NoAliasSafeLoader))
            except (OSError, yaml.YAMLError, RecursionError) as exc:
                warnings.append(f"{rel_posix}: failed to parse Backstage YAML ({exc})")
                continue
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                ent_name = sanitize_untrusted_text(_redact_secrets(str(meta.get("name") or "")), max_len=160)
                if not ent_name:
                    continue
                kind = str(doc.get("kind") or "Component").strip().lower()
                ent_id = f"{kind}:{_slugify(ent_name, fallback='entity')}"
                cp_links: list[dict[str, str]] = []
                for lnk in meta.get("links") or []:
                    if not isinstance(lnk, dict):
                        continue
                    safe_lnk, _ = _sanitize_primary_url(lnk.get("url"))
                    if safe_lnk:
                        cp_links.append({
                            "label": sanitize_untrusted_text(_redact_secrets(str(lnk.get("title") or safe_lnk)), max_len=160),
                            "url": safe_lnk,
                            "system": sanitize_untrusted_text(str(lnk.get("type") or "backstage"), max_len=64) or "backstage",
                        })
                ent_node: dict[str, Any] = {
                    "id": ent_id,
                    "label": sanitize_untrusted_text(_redact_secrets(str(meta.get("title") or ent_name)), max_len=160) or ent_name,
                    "kind": "service" if kind == "component" else kind,
                    "tier": storage_tier,
                    "domain": "deployments_k8s" if kind in {"component", "resource", "api"} else "company_org",
                    "summary": sanitize_untrusted_text(_redact_secrets(str(meta.get("description") or f"Backstage {kind} from {root.name}")), max_len=240),
                    "primary_url": cp_links[0]["url"] if cp_links else origin_url,
                    "tags": _clean_tags(["backstage", eff_layer, *(meta.get("tags") or [])]),
                    "source_system": "git_layers",
                    "metadata": {"source_id": eff_source_id, "layer": eff_layer, "catalog_file": rel_posix, "repo": root.name},
                }
                if cp_links:
                    ent_node["control_plane_urls"] = cp_links
                if ent_id not in repo_children:
                    repo_children.append(ent_id)
                nodes.append(ent_node)
                _add_edge(repo_node_id, ent_id, "defines")
                for dep in spec.get("dependsOn") or []:
                    _add_edge(ent_id, str(dep).strip(), "depends_on")
                if spec.get("owner"):
                    _add_edge(ent_id, f"team:{_slugify(str(spec['owner']))}", "owned_by")
                if spec.get("system"):
                    _add_edge(ent_id, f"system:{_slugify(str(spec['system']))}", "part_of")
            continue

        # 3. SKILL.md files (company/group/personal/project skill precedence + frontmatter-only non_overridable locks).
        if fname.upper() == "SKILL.MD":
            files_scanned += 1
            source_bytes_scanned += fsize
            try:
                parsed_skill = _parse_markdown_note(fpath, rel_posix)
            except (RecursionError, ValueError, OSError) as exc:
                warnings.append(f"{rel_posix}: {_redact_secrets(str(exc))}")
                continue
            warnings.extend(parsed_skill["warnings"])
            locked = bool(parsed_skill.get("non_overridable", False))
            skill_slug = _slugify(fpath.parent.name, fallback="skill")
            skill_id = f"skill:{eff_layer}:{skill_slug}"
            repo_children.append(skill_id)
            skill_node = {
                "id": skill_id, "label": parsed_skill["label"], "kind": "skill", "tier": storage_tier,
                "domain": "processes_workflows", "summary": parsed_skill["summary"],
                "primary_url": parsed_skill["primary_url"] or origin_url, "security_label": parsed_skill["security_label"],
                "tags": _clean_tags(["skill", eff_layer] + (["non_overridable"] if locked else []) + parsed_skill["tags"]),
                "source_system": "git_layers",
                "metadata": {
                    "source_id": eff_source_id, "layer": eff_layer, "skill_slug": skill_slug,
                    "non_overridable": locked, "relative_path": rel_posix, "repo": root.name,
                },
            }
            nodes.append(skill_node)
            skill_records.append(skill_node)
            _add_edge(repo_node_id, skill_id, "provides_skill")
            continue

        # 4. Repository Markdown docs, ADRs, runbooks, and .ai/knowledge notes.
        if _is_repo_doc_markdown(rel_path) and doc_count < max_doc_files:
            files_scanned += 1
            source_bytes_scanned += fsize
            doc_count += 1
            try:
                parsed = _parse_markdown_note(fpath, rel_posix)
            except (RecursionError, ValueError, OSError) as exc:
                warnings.append(f"{rel_posix}: {_redact_secrets(str(exc))}")
                continue
            warnings.extend(parsed["warnings"])
            rel_no_ext = rel_posix[:-3] if rel_posix.lower().endswith(".md") else rel_posix
            doc_id = f"doc:{repo_slug}:{_slugify_rel(rel_no_ext)}"
            if doc_id in doc_nodes_by_rel.values():
                doc_id = f"{doc_id}-{hashlib.sha256(rel_posix.encode('utf-8')).hexdigest()[:6]}"
            doc_nodes_by_rel[rel_posix.lower()] = doc_id
            doc_nodes_by_rel[rel_no_ext.lower()] = doc_id
            doc_nodes_by_abs[fpath] = doc_id
            repo_children.append(doc_id)
            nodes.append({
                "id": doc_id,
                "label": parsed["label"],
                "kind": parsed["kind"],
                "tier": storage_tier,
                "domain": parsed["domain"],
                "summary": parsed["summary"],
                "status": parsed["status"],
                "primary_url": parsed["primary_url"] or origin_url,
                "security_label": parsed["security_label"],
                "tags": _clean_tags([eff_layer, "git-doc"] + parsed["tags"]),
                "source_system": "git_layers",
                "metadata": {
                    "source_id": eff_source_id,
                    "layer": eff_layer,
                    "relative_path": rel_posix,
                    "repo": root.name,
                    "bytes": fsize,
                },
            })
            _add_edge(repo_node_id, doc_id, "documents")
            pending_doc_links.append((doc_id, fpath, parsed["md_links"]))
            for ref_id in parsed["brain_refs"]:
                _add_edge(doc_id, ref_id, "relates_to", {"cross_link": True})

    for doc_id, fpath, md_links in pending_doc_links:
        for ml in md_links:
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
                cand = (fpath.parent / href_clean).resolve()
            except (OSError, ValueError):
                continue
            if cand.is_relative_to(root):
                target_id = doc_nodes_by_abs.get(cand) or doc_nodes_by_abs.get(cand.with_suffix(".md"))
                if target_id:
                    _add_edge(doc_id, target_id, "links_to", {"label": ml["label"]})

    safe_repo_name = sanitize_untrusted_text(_redact_secrets(root.name), max_len=160) or "repo"
    repo_node: dict[str, Any] = {
        "id": repo_node_id, "label": safe_repo_name, "kind": "repo", "tier": storage_tier,
        "domain": "company_org", "level_index": 0, "primary_url": origin_url,
        "summary": (
            f"Git repository '{safe_repo_name}' ({eff_layer} layer): {files_scanned} files "
            f"({source_bytes_scanned} raw bytes) indexed into {len(nodes)} nodes."
        ),
        "tags": ["git-repo", eff_layer], "source_system": "git_layers",
        "drilldown_children": sorted(dict.fromkeys(repo_children)),
        "metadata": {
            "source_id": eff_source_id, "layer": eff_layer, "repo_name": safe_repo_name,
            "files_scanned": files_scanned, "source_bytes_scanned": source_bytes_scanned,
        },
    }
    nodes.insert(0, repo_node)
    nodes.sort(key=lambda item: str(item["id"]))
    edges.sort(key=lambda item: (str(item["source"]), str(item["target"]), str(item["relation"])))

    return {
        "schema_version": "2.0.0", "source_id": eff_source_id, "repo": safe_repo_name,
        "tier": storage_tier, "layer": eff_layer, "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "node_count": len(nodes), "edge_count": len(edges), "warnings": warnings,
        "stats": {
            "files_scanned": files_scanned, "source_bytes_scanned": source_bytes_scanned,
            "docs_indexed": doc_count, "skills_indexed": len(skill_records),
        },
        "nodes": nodes, "edges": edges,
    }


def harvest_four_layer_git_repos(
    layer_paths: dict[str, Path | str | Sequence[Path | str]],
    *,
    source_id: str = "git-layers",
    exclude_dirs: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Harvest the 4-layer Git setup (company < group < personal < project) with override edges."""
    all_nodes: list[dict[str, Any]] = []
    all_edges: list[dict[str, Any]] = []
    warnings: list[str] = []
    total_files = 0
    total_bytes = 0
    per_layer_stats: dict[str, dict[str, Any]] = {}
    skills_by_slug: dict[str, list[dict[str, Any]]] = {}

    for layer in FOUR_LAYER_ORDER:
        raw_val = layer_paths.get(layer)
        if not raw_val:
            continue
        paths = [raw_val] if isinstance(raw_val, (str, Path)) else list(raw_val)
        layer_nodes = 0
        layer_files = 0
        layer_bytes = 0
        for raw_p in paths:
            p_str = str(raw_p).strip()
            if not p_str:
                continue
            reject_unc_or_device_path(p_str)
            repo_path = Path(p_str)
            if repo_path.is_symlink() or is_junction_path_compat(repo_path):
                warnings.append(f"Refused symlink or junction repo path in layer '{layer}': {repo_path}")
                continue
            if not repo_path.is_dir():
                warnings.append(f"Layer '{layer}' repo path not found: {repo_path}")
                continue
            doc = harvest_git_repository(
                repo_path,
                tier=_normalize_storage_tier(layer),
                layer=layer,
                source_id=source_id,
                exclude_dirs=exclude_dirs,
            )
            all_nodes.extend(doc["nodes"])
            all_edges.extend(doc["edges"])
            warnings.extend(doc["warnings"])
            st = doc["stats"]
            layer_nodes += doc["node_count"]
            layer_files += int(st["files_scanned"])
            layer_bytes += int(st["source_bytes_scanned"])
            for node in doc["nodes"]:
                if node.get("kind") == "skill":
                    slug = str((node.get("metadata") or {}).get("skill_slug") or "")
                    if slug:
                        skills_by_slug.setdefault(slug, []).append(node)
        total_files += layer_files
        total_bytes += layer_bytes
        per_layer_stats[layer] = {
            "nodes": layer_nodes,
            "files_scanned": layer_files,
            "source_bytes_scanned": layer_bytes,
        }

    # Emit precedence override / lock edges across matching skills across the 4 Git layers.
    for slug, entries in sorted(skills_by_slug.items()):
        if len(entries) < 2:
            continue
        locked_entry = next((e for e in entries if (e.get("metadata") or {}).get("non_overridable")), None)
        if locked_entry is not None:
            for candidate in entries:
                if candidate["id"] != locked_entry["id"]:
                    all_edges.append({
                        "source": locked_entry["id"],
                        "target": candidate["id"],
                        "relation": "locks_override",
                        "tier": locked_entry["tier"],
                        "metadata": {"source_id": source_id, "skill_slug": slug, "non_overridable": True},
                    })
        else:
            for idx in range(1, len(entries)):
                all_edges.append({
                    "source": entries[idx]["id"],
                    "target": entries[idx - 1]["id"],
                    "relation": "overrides",
                    "tier": entries[idx]["tier"],
                    "metadata": {"source_id": source_id, "skill_slug": slug},
                })

    return {
        "schema_version": "2.0.0", "source_id": source_id, "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(all_nodes, all_edges),
        "node_count": len(all_nodes), "edge_count": len(all_edges), "warnings": warnings,
        "stats": {
            "layers_scanned": sorted(per_layer_stats.keys()), "files_scanned": total_files,
            "source_bytes_scanned": total_bytes, "per_layer": per_layer_stats,
        },
        "nodes": all_nodes, "edges": all_edges,
    }


class GitLayersHarvester(HarvesterPlugin):
    """Harvests the 4-layer Git repository setup (company < group < personal < project)."""

    plugin_id, requires_auth, default_tier, stage = "git_layers", False, "company", "core"
    description = "Harvests 4-layer Git repos (company, group, personal, project .ai/) into unified KG tiers."
    config_schema: dict[str, Any] = {
        "company": "Path (or list) to company baseline Git repo",
        "group": "Path (or list) to team/group override Git repo",
        "personal": "Path (or list) to personal Git repo",
        "project": "Path (or list) to active project repository containing .ai/",
    }

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        opts = ctx.options
        layer_map: dict[str, Any] = {}
        explicit_layers = opts.get("layers") if isinstance(opts.get("layers"), dict) else {}
        for layer in FOUR_LAYER_ORDER:
            if val := (explicit_layers.get(layer) or opts.get(layer)):
                layer_map[layer] = val
        # Auto-discover bound workstation tier repos and active workspace root if not explicitly passed.
        if not layer_map:
            for tier_name, tdir in resolve_workstation_tier_dirs(ctx.options.get("home")).items():
                if tdir.is_dir():
                    layer_map[tier_name] = tdir
            if ctx.workspace_root is not None and Path(ctx.workspace_root).is_dir():
                layer_map["project"] = Path(ctx.workspace_root)
        if not layer_map:
            return HarvestResult(plugin_id=self.plugin_id, status="ok", nodes=[], edges=[])
        try:
            doc = harvest_four_layer_git_repos(
                layer_map, source_id=str(opts.get("source_id") or "git-layers"), exclude_dirs=opts.get("exclude_dirs"),
            )
        except (OSError, ValueError) as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        return HarvestResult(
            plugin_id=self.plugin_id, status="ok", nodes=doc["nodes"], edges=doc["edges"], warnings=doc["warnings"],
            metadata={"source_id": doc["source_id"], "stats": doc["stats"], "graph_revision": doc["graph_revision"]},
        )


class GitRepoHarvester(HarvesterPlugin):
    """Harvests a single Git repository (manifests, Backstage catalog, skills, docs) into a chosen tier."""

    plugin_id, requires_auth, default_tier, stage = "git_repo", False, "company", "core"
    description = "Harvests a local Git repository (polyglot manifests, catalog-info.yaml, skills, docs)."
    config_schema: dict[str, Any] = {
        "path": "Path to local Git repository",
        "tier": "Target tier: company | group | personal",
        "layer": "Optional semantic layer label (company | group | personal | project)",
    }

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        raw_path = ctx.options.get("path") or ctx.workspace_root
        if not raw_path:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=["Missing 'path' for git_repo."])
        try:
            doc = harvest_git_repository(
                raw_path, tier=str(ctx.options.get("tier") or self.default_tier), layer=ctx.options.get("layer"),
                source_id=str(ctx.options.get("source_id") or ""), exclude_dirs=ctx.options.get("exclude_dirs"),
            )
        except (FileNotFoundError, NotADirectoryError, OSError, ValueError) as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        return HarvestResult(
            plugin_id=self.plugin_id, status="ok", nodes=doc["nodes"], edges=doc["edges"], warnings=doc["warnings"],
            metadata={"source_id": doc["source_id"], "tier": doc["tier"], "stats": doc["stats"]},
        )
