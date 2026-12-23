# SPDX-License-Identifier: Apache-2.0
"""Deterministic Zero-AI Markdown documentation, ADR, and runbook directory harvester."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from omnibus_engine.harvesters.git_layers import (
    DEFAULT_REPO_EXCLUDE_DIRS,
    _MAX_SCAN_FILE_BYTES,
    _normalize_storage_tier,
    _safe_walk_files,
)
from omnibus_engine.harvesters.obsidian import _parse_markdown_note, _slugify, _slugify_rel
from omnibus_engine.harvesters.registry import HarvestContext, HarvesterPlugin, HarvestResult
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.security.path_and_dlp_guards import (
    is_junction_path_compat,
    redact_sensitive_text,
    reject_unc_or_device_path,
)


def harvest_markdown_directory(
    docs_path: Path | str,
    *,
    tier: str = "company",
    source_id: str = "",
    exclude_dirs: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Harvest any Markdown docs/ADR/runbook directory into a target KG tier with secret redaction."""
    reject_unc_or_device_path(docs_path)
    raw_root = Path(docs_path)
    if raw_root.is_symlink() or is_junction_path_compat(raw_root):
        raise ValueError(f"Refused symlink or junction Markdown docs root: {raw_root}")
    root = raw_root.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Markdown docs path is not a directory: {root}")
    if root == root.parent:
        raise ValueError(f"Refused filesystem root as Markdown docs path: {root}")
    storage_tier = _normalize_storage_tier(tier)
    exclude_set = (
        DEFAULT_REPO_EXCLUDE_DIRS
        if exclude_dirs is None
        else DEFAULT_REPO_EXCLUDE_DIRS | frozenset(str(d).strip() for d in exclude_dirs if str(d).strip())
    )
    warnings: list[str] = []
    files = [p for p in _safe_walk_files(root, exclude_set, warnings) if p.suffix.lower() == ".md"]
    slug = _slugify(root.name, fallback="docs")
    eff_source_id = source_id or f"docs:{slug}"
    root_node_id = f"docs-root:{slug}"
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    total_bytes = 0
    children: list[str] = []

    for fpath in files:
        rel_posix = fpath.relative_to(root).as_posix()
        try:
            fsize = int(fpath.stat().st_size)
        except OSError:
            continue
        if fsize > _MAX_SCAN_FILE_BYTES:
            continue
        total_bytes += fsize
        try:
            parsed = _parse_markdown_note(fpath, rel_posix)
        except (RecursionError, ValueError, OSError) as exc:
            warnings.append(f"{rel_posix}: {redact_sensitive_text(str(exc))[0]}")
            continue
        warnings.extend(parsed["warnings"])
        rel_no_ext = rel_posix[:-3] if rel_posix.lower().endswith(".md") else rel_posix
        nid = f"doc:{slug}:{_slugify_rel(rel_no_ext)}"
        children.append(nid)
        nodes.append({
            "id": nid,
            "label": parsed["label"],
            "kind": parsed["kind"],
            "tier": storage_tier,
            "domain": parsed["domain"],
            "summary": parsed["summary"],
            "status": parsed["status"],
            "primary_url": parsed["primary_url"],
            "security_label": parsed["security_label"],
            "tags": sorted(set(["docs", storage_tier] + parsed["tags"])),
            "source_system": "markdown_docs",
            "metadata": {"source_id": eff_source_id, "relative_path": rel_posix, "bytes": fsize},
        })
        edges.append({
            "source": root_node_id,
            "target": nid,
            "relation": "documents",
            "tier": storage_tier,
            "metadata": {"source_id": eff_source_id},
        })

    nodes.insert(0, {
        "id": root_node_id,
        "label": root.name,
        "kind": "folder",
        "tier": storage_tier,
        "domain": "processes_workflows",
        "summary": f"Markdown documentation source '{root.name}' ({len(files)} files, {total_bytes} raw bytes).",
        "tags": ["docs", storage_tier],
        "source_system": "markdown_docs",
        "drilldown_children": sorted(dict.fromkeys(children)),
        "metadata": {"source_id": eff_source_id, "files_scanned": len(files), "source_bytes_scanned": total_bytes},
    })
    return {
        "schema_version": "2.0.0",
        "source_id": eff_source_id,
        "tier": storage_tier,
        "ai_invoked": False,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "warnings": warnings,
        "stats": {"files_scanned": len(files), "source_bytes_scanned": total_bytes},
        "nodes": nodes,
        "edges": edges,
    }


class MarkdownDocsHarvester(HarvesterPlugin):
    """Harvests any Markdown documentation, ADR, or runbook folder into a target tier."""

    plugin_id = "markdown_docs"
    description = "Harvests Markdown documentation/ADR/runbook directories with automatic secret redaction."
    requires_auth = False
    default_tier = "company"
    stage = "core"
    config_schema: dict[str, Any] = {
        "path": "Path to Markdown docs directory",
        "tier": "Target tier: company | group | personal",
    }

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        raw_path = ctx.options.get("path")
        if not raw_path:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=["Missing 'path' for markdown_docs."])
        try:
            doc = harvest_markdown_directory(
                raw_path,
                tier=str(ctx.options.get("tier") or self.default_tier),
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
