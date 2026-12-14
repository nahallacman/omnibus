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
    _parse_markdown_note,
    _redact_secrets,
    _slugify,
    _slugify_rel,
)
from omnibus_engine.harvesters.registry import HarvestContext, HarvesterPlugin, HarvestResult
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.platform.tier_storage import resolve_workstation_tier_dirs
from omnibus_engine.security.boundary_linter import sanitize_git_url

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
_SKILL_FM_LOCK_RE = re.compile(r"(?im)^non_overridable\s*:\s*true\b")
_MAX_SCAN_FILE_BYTES = 512 * 1024


def _read_origin_web_url(repo_root: Path) -> str:
    """Extract a credential-free HTTPS repository URL from ``.git/config`` if present."""
    git_entry = repo_root / ".git"
    cfg_path = git_entry / "config" if git_entry.is_dir() else None
    if cfg_path is None and git_entry.is_file():
        # Handle git worktree ``.git`` pointer files safely without escaping filesystem checks.
        try:
            first_line = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()[0]
            if first_line.lower().startswith("gitdir:"):
                raw_dir = first_line.split(":", 1)[1].strip()
                git_dir = Path(raw_dir) if Path(raw_dir).is_absolute() else (repo_root / raw_dir)
                commondir_file = git_dir / "commondir"
                if commondir_file.is_file():
                    common_rel = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
                    cfg_path = (git_dir / common_rel / "config").resolve()
                else:
                    cfg_path = (git_dir / "config").resolve()
        except (OSError, IndexError):
            cfg_path = None
    if cfg_path is None or not cfg_path.is_file():
        return ""
    try:
        text = cfg_path.read_text(encoding="utf-8", errors="replace")[:32768]
    except OSError:
        return ""
    match = _ORIGIN_URL_RE.search(text)
    if not match:
        return ""
    raw_url = match.group(1).strip()
    ssh_match = _SSH_REMOTE_RE.match(raw_url)
    if ssh_match:
        return f"https://{ssh_match.group(1)}/{ssh_match.group(2)}"
    cleaned = sanitize_git_url(raw_url)
    if cleaned.startswith(("http://", "https://")):
        return cleaned[:-4] if cleaned.endswith(".git") else cleaned
    return ""


def _safe_walk_files(
    root_dir: Path,
    exclude_dirs: frozenset[str],
    warnings: list[str],
    *,
    max_files: int = 1200,
) -> list[Path]:
    """Walk ``root_dir`` safely, refusing symlinks and any path resolving outside ``root_dir``."""
    collected: list[Path] = []
    stack: list[Path] = [root_dir]
    while stack and len(collected) < max_files:
        cur = stack.pop()
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name.lower(), reverse=True)
        except OSError:
            continue
        for entry in entries:
            rel_posix = entry.relative_to(root_dir).as_posix()
            try:
                resolved = None if entry.is_symlink() else entry.resolve(strict=True)
            except OSError:
                resolved = None
            # Refuse symlinks and any resolved path outside the configured repository root.
            if resolved is None or not resolved.is_relative_to(root_dir):
                warnings.append(f"Refused symlink or outside path: {rel_posix}")
                continue
            if entry.is_dir():
                if entry.name in exclude_dirs or rel_posix in exclude_dirs:
                    continue
                if entry.name.startswith(".") and entry.name != ".ai":
                    continue
                stack.append(entry)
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
    raw = manifest.read_text(encoding="utf-8", errors="replace")[:32768]
    if manifest.name == "package.json":
        try:
            data = json.loads(raw)
            name = str(data.get("name") or manifest.parent.name).strip()
            desc = str(data.get("description") or f"Node/TypeScript package ({rel_posix})").strip()
            return name, _redact_secrets(desc)[:220]
        except ValueError:
            return manifest.parent.name, f"JavaScript manifest ({rel_posix})"
    if manifest.name == "pyproject.toml":
        m = _PYPROJECT_NAME_RE.search(raw)
        name = m.group(1).strip() if m else manifest.parent.name
        return name, f"Python package manifest ({rel_posix})"
    if manifest.name == "go.mod":
        m = _GOMOD_RE.search(raw)
        name = m.group(1).strip() if m else manifest.parent.name
        return name, f"Go module ({rel_posix})"
    if manifest.name == "Chart.yaml":
        try:
            data = yaml.safe_load(raw) or {}
            if isinstance(data, dict):
                name = str(data.get("name") or manifest.parent.name).strip()
                desc = str(data.get("description") or f"Helm chart ({rel_posix})").strip()
                return name, _redact_secrets(desc)[:220]
        except yaml.YAMLError:
            pass
    return manifest.parent.name, f"{ecosystem} manifest ({rel_posix})"


def _normalize_storage_tier(tier: str) -> str:
    norm = str(tier or "company").strip().lower()
    return norm if norm in {"company", "group", "personal"} else "personal"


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
    root = Path(repo_path).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Repository path is not a directory: {root}")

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
                docs = list(yaml.safe_load_all(raw_yaml))
            except (OSError, yaml.YAMLError) as exc:
                warnings.append(f"{rel_posix}: failed to parse Backstage YAML ({exc})")
                continue
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                ent_name = str(meta.get("name") or "").strip()
                if not ent_name:
                    continue
                kind = str(doc.get("kind") or "Component").strip().lower()
                ent_id = f"{kind}:{_slugify(ent_name, fallback='entity')}"
                cp_links = [
                    {
                        "label": str(lnk.get("title") or lnk.get("url") or "").strip(),
                        "url": sanitize_git_url(str(lnk.get("url") or "").strip()),
                        "system": str(lnk.get("type") or "backstage").strip(),
                    }
                    for lnk in (meta.get("links") or [])
                    if isinstance(lnk, dict) and str(lnk.get("url") or "").strip().startswith(("http://", "https://"))
                ]
                ent_node: dict[str, Any] = {
                    "id": ent_id,
                    "label": str(meta.get("title") or ent_name),
                    "kind": "service" if kind == "component" else kind,
                    "tier": storage_tier,
                    "domain": "deployments_k8s" if kind in {"component", "resource", "api"} else "company_org",
                    "summary": _redact_secrets(str(meta.get("description") or f"Backstage {kind} from {root.name}"))[:240],
                    "primary_url": cp_links[0]["url"] if cp_links else origin_url,
                    "tags": sorted(set(["backstage", eff_layer] + [str(t).lower() for t in (meta.get("tags") or [])])),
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

        # 3. SKILL.md files (company/group/personal/project skill precedence + non_overridable locks).
        if fname.upper() == "SKILL.MD":
            files_scanned += 1
            source_bytes_scanned += fsize
            raw_skill = fpath.read_text(encoding="utf-8", errors="replace")
            parsed_skill = _parse_markdown_note(fpath, rel_posix)
            locked = bool(_SKILL_FM_LOCK_RE.search(raw_skill[:1024]))
            skill_slug = _slugify(fpath.parent.name, fallback="skill")
            skill_id = f"skill:{eff_layer}:{skill_slug}"
            repo_children.append(skill_id)
            skill_node = {
                "id": skill_id,
                "label": parsed_skill["label"],
                "kind": "skill",
                "tier": storage_tier,
                "domain": "processes_workflows",
                "summary": parsed_skill["summary"],
                "primary_url": parsed_skill["primary_url"] or origin_url,
                "security_label": parsed_skill["security_label"],
                "tags": sorted(set(["skill", eff_layer] + (["non_overridable"] if locked else []) + parsed_skill["tags"])),
                "source_system": "git_layers",
                "metadata": {
                    "source_id": eff_source_id,
                    "layer": eff_layer,
                    "skill_slug": skill_slug,
                    "non_overridable": locked,
                    "relative_path": rel_posix,
                    "repo": root.name,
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
            parsed = _parse_markdown_note(fpath, rel_posix)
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
                "tags": sorted(set([eff_layer, "git-doc"] + parsed["tags"])),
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
            if not href_clean or "\x00" in href_clean or href_clean.startswith(("/", "\\")):
                continue
            try:
                cand = (fpath.parent / href_clean).resolve()
            except (OSError, ValueError):
                continue
            if cand.is_relative_to(root):
                target_id = doc_nodes_by_abs.get(cand) or doc_nodes_by_abs.get(cand.with_suffix(".md"))
                if target_id:
                    _add_edge(doc_id, target_id, "links_to", {"label": ml["label"]})

    repo_node: dict[str, Any] = {
        "id": repo_node_id,
        "label": root.name,
        "kind": "repo",
        "tier": storage_tier,
        "domain": "company_org",
        "level_index": 0,
        "summary": (
            f"Git repository '{root.name}' ({eff_layer} layer): {files_scanned} files "
            f"({source_bytes_scanned} raw bytes) indexed into {len(nodes)} nodes."
        ),
        "primary_url": origin_url,
        "tags": ["git-repo", eff_layer],
        "source_system": "git_layers",
        "drilldown_children": sorted(dict.fromkeys(repo_children)),
        "metadata": {
            "source_id": eff_source_id,
            "layer": eff_layer,
            "repo_name": root.name,
            "files_scanned": files_scanned,
            "source_bytes_scanned": source_bytes_scanned,
        },
    }
    nodes.insert(0, repo_node)
    nodes.sort(key=lambda item: str(item["id"]))
    edges.sort(key=lambda item: (str(item["source"]), str(item["target"]), str(item["relation"])))

    return {
        "schema_version": "2.0.0",
        "source_id": eff_source_id,
        "repo": root.name,
        "tier": storage_tier,
        "layer": eff_layer,
        "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "warnings": warnings,
        "stats": {
            "files_scanned": files_scanned,
            "source_bytes_scanned": source_bytes_scanned,
            "docs_indexed": doc_count,
            "skills_indexed": len(skill_records),
        },
        "nodes": nodes,
        "edges": edges,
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
            repo_path = Path(p_str)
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
        "schema_version": "2.0.0",
        "source_id": source_id,
        "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(all_nodes, all_edges),
        "node_count": len(all_nodes),
        "edge_count": len(all_edges),
        "warnings": warnings,
        "stats": {
            "layers_scanned": sorted(per_layer_stats.keys()),
            "files_scanned": total_files,
            "source_bytes_scanned": total_bytes,
            "per_layer": per_layer_stats,
        },
        "nodes": all_nodes,
        "edges": all_edges,
    }


class GitLayersHarvester(HarvesterPlugin):
    """Harvests the 4-layer Git repository setup (company < group < personal < project)."""

    plugin_id = "git_layers"
    description = "Harvests 4-layer Git repos (company, group, personal, project .ai/) into unified KG tiers."
    requires_auth = False
    default_tier = "company"
    stage = "core"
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
            val = explicit_layers.get(layer) or opts.get(layer)
            if val:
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
                layer_map,
                source_id=str(opts.get("source_id") or "git-layers"),
                exclude_dirs=opts.get("exclude_dirs"),
            )
        except (OSError, ValueError) as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        return HarvestResult(
            plugin_id=self.plugin_id,
            status="ok",
            nodes=doc["nodes"],
            edges=doc["edges"],
            warnings=doc["warnings"],
            metadata={"source_id": doc["source_id"], "stats": doc["stats"], "graph_revision": doc["graph_revision"]},
        )


class GitRepoHarvester(HarvesterPlugin):
    """Harvests a single Git repository (manifests, Backstage catalog, skills, docs) into a chosen tier."""

    plugin_id = "git_repo"
    description = "Harvests a local Git repository (polyglot manifests, catalog-info.yaml, skills, docs)."
    requires_auth = False
    default_tier = "company"
    stage = "core"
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
                raw_path,
                tier=str(ctx.options.get("tier") or self.default_tier),
                layer=ctx.options.get("layer"),
                source_id=str(ctx.options.get("source_id") or ""),
                exclude_dirs=ctx.options.get("exclude_dirs"),
            )
        except (FileNotFoundError, NotADirectoryError, OSError, ValueError) as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        return HarvestResult(
            plugin_id=self.plugin_id,
            status="ok",
            nodes=doc["nodes"],
            edges=doc["edges"],
            warnings=doc["warnings"],
            metadata={"source_id": doc["source_id"], "tier": doc["tier"], "stats": doc["stats"]},
        )
