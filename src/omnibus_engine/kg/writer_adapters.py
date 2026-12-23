# SPDX-License-Identifier: Apache-2.0
"""Multi-level, multi-adapter knowledge writers and deterministic Zero-AI ingestion router."""

from __future__ import annotations

from importlib.metadata import entry_points
import os
from pathlib import Path
from typing import Any

from omnibus_engine.harvesters.markdown_docs import harvest_markdown_directory
from omnibus_engine.harvesters.obsidian import _slugify, harvest_obsidian_vault
from omnibus_engine.harvesters.registry import HarvestResult
from omnibus_engine.harvesters.sources import load_sources_registry, merge_source_result_into_tiers, sync_sources
from omnibus_engine.kg.curator import (
    add_curated_edge,
    merge_obsidian_harvest,
    query_unified_knowledge,
    record_jev_observation,
    upsert_curated_node,
)
from omnibus_engine.kg.write_queue import enqueue_kg_write
from omnibus_engine.kg.writer_base import (
    KnowledgeWriterAdapter,
    PROJECT_CATEGORY_BY_KIND,
    SHARED_LEVELS,
    VALID_LEVELS,
    WriteRequest,
    WriteResult,
    check_write_clearance,
    clean_tags,
    clean_text,
    find_matching_source_ids,
    format_markdown_note,
    pick_obsidian_subfolder,
    resolve_configured_obsidian_vault,
    safe_child_target,
    sanitize_cp_urls,
    sanitize_primary_url_or_raise,
    sanitize_subfolder,
    validate_dir_root,
)
from omnibus_engine.platform.tier_storage import assert_external_kg_write_target
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.factory import atomic_write_text

_WRITER_ENTRY_GROUP = "omnibus.writers"
_LOCAL_OVERRIDE_CUES: tuple[str, ...] = ("local override", "project_local", "personal override", "my local")
_PROJECT_CUES: tuple[str, ...] = ("adr", "project", "this repo", "repository", ".ai/knowledge", "design doc")
_COMPANY_CUES: tuple[str, ...] = ("company", "org-wide", "organization", "company-wide", "baseline standard", "enterprise")
_GROUP_CUES: tuple[str, ...] = ("group", "team", "squad", "platform-wide", "shared team")
_LONG_NOTE_KINDS: frozenset[str] = frozenset({"note", "runbook", "decision", "knowledge_article", "concept", "moc"})


class CuratedKGWriterAdapter(KnowledgeWriterAdapter):
    """Writes structured nodes, edges, and observations directly to personal KG (queues shared tiers)."""

    adapter_id = "curated_kg"
    description = "Direct personal-tier KG node/edge/observation writer (auto-queues shared group/company writes)."
    supported_levels = ("personal", "group", "company")
    requires_review_levels = ("group", "company")

    def write(
        self,
        req: WriteRequest,
        *,
        home: Path | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> WriteResult:
        check_write_clearance(req, clearance)
        allow_direct_shared = os.environ.get("OMNIBUS_ALLOW_MCP_DIRECT_SHARED_WRITE", "").strip() == "1"
        if req.level in SHARED_LEVELS and not allow_direct_shared:
            return WriteQueueAdapter().write(req, home=home, clearance=clearance, security_mode=security_mode)
        safe_title = clean_text(req.title, max_len=160)
        node_id = req.id.strip() or f"{_slugify(req.kind, fallback='note')}:{_slugify(safe_title)}"
        safe_url = sanitize_primary_url_or_raise(req.primary_url)
        is_obs = bool(req.symptom.strip() and req.resolution.strip())
        if req.dry_run:
            return WriteResult(
                ok=True, level=req.level, adapter=self.adapter_id,
                action="observe" if is_obs else "add-node", location="kg",
                ids=[node_id], linked_nodes=list(req.links), dry_run=True,
            )
        if is_obs:
            rec = record_jev_observation(
                subject_id=node_id, symptom=clean_text(req.symptom, max_len=500),
                resolution=clean_text(req.resolution, max_len=1000), tier=req.level, home=home,
            )
            return WriteResult(
                ok=True, level=req.level, adapter=self.adapter_id, action="observe", location="kg",
                path=str(rec.get("path") or ""), ids=[str(rec.get("observation_id") or node_id)],
                graph_revision=str(rec.get("graph_revision") or ""), synced=True,
            )
        payload: dict[str, Any] = {
            "id": node_id, "label": safe_title, "kind": req.kind or "service",
            "summary": clean_text(req.summary or req.content, max_len=240),
        }
        if req.domain.strip():
            payload["domain"] = req.domain.strip()
        if safe_url:
            payload["primary_url"] = safe_url
        safe_tags = clean_tags(req.tags)
        if safe_tags:
            payload["tags"] = safe_tags
        cp_urls = sanitize_cp_urls(req.control_plane_urls)
        if cp_urls:
            payload["control_plane_urls"] = cp_urls
        if req.mls_rank > 0 or req.compartments:
            payload["security_label"] = SecurityLabel(
                rank=max(0, min(100, int(req.mls_rank))),
                compartments=frozenset(str(c).strip().lower() for c in req.compartments if str(c).strip()),
            ).to_dict()
        rec = upsert_curated_node(payload, tier=req.level, home=home, clearance=clearance, security_mode=security_mode)
        rev = str(rec.get("graph_revision") or "")
        linked: list[str] = []
        for target_id in dict.fromkeys(str(lk).strip() for lk in req.links if str(lk).strip() and str(lk).strip() != node_id):
            edge_rec = add_curated_edge(node_id, target_id, "links_to", tier=req.level, home=home)
            rev = str(edge_rec.get("graph_revision") or rev)
            linked.append(target_id)
        return WriteResult(
            ok=True, level=req.level, adapter=self.adapter_id, action=str(rec.get("action") or "upserted"),
            location="kg", path=str(rec.get("path") or ""), ids=[node_id],
            graph_revision=rev, linked_nodes=linked, synced=True,
        )


class WriteQueueAdapter(KnowledgeWriterAdapter):
    """Enqueues shared company/group (or reviewed personal) mutations with conflict & MLS checks."""

    adapter_id = "write_queue"
    description = "Asymmetric review queue writer for shared company/group tiers with conflict checks."
    supported_levels = ("personal", "group", "company")
    requires_review_levels = ("company", "group", "personal")

    def write(
        self,
        req: WriteRequest,
        *,
        home: Path | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> WriteResult:
        del security_mode
        check_write_clearance(req, clearance)
        safe_title = clean_text(req.title, max_len=160)
        node_id = req.id.strip() or f"{_slugify(req.kind, fallback='note')}:{_slugify(safe_title)}"
        is_obs = bool(req.symptom.strip() and req.resolution.strip())
        op = "observe" if is_obs else "add-node"
        if is_obs:
            payload: dict[str, Any] = {
                "tier": req.level, "subject": node_id,
                "symptom": clean_text(req.symptom, max_len=500),
                "resolution": clean_text(req.resolution, max_len=1000),
            }
        else:
            payload = {
                "tier": req.level, "id": node_id, "label": safe_title,
                "kind": req.kind or "service", "summary": clean_text(req.summary or req.content, max_len=240),
            }
            if req.domain.strip():
                payload["domain"] = req.domain.strip()
            if req.primary_url.strip():
                payload["primary_url"] = req.primary_url.strip()
            if req.tags:
                payload["tags"] = clean_tags(req.tags)
            if req.control_plane_urls:
                payload["control_plane_urls"] = sanitize_cp_urls(req.control_plane_urls)
        if req.dry_run:
            return WriteResult(
                ok=True, level=req.level, adapter=self.adapter_id, action="enqueue",
                location="queue", ids=[node_id], linked_nodes=list(req.links), dry_run=True,
            )
        rec = enqueue_kg_write(
            op, payload,
            rationale=clean_text(req.rationale or f"Ingested via omnibus writer ({safe_title})", max_len=300),
            proposed_by=clean_text(req.proposed_by or "omnibus-curator", max_len=80),
            home=home, clearance=clearance,
        )
        return WriteResult(
            ok=True, level=req.level, adapter=self.adapter_id, action="enqueue",
            location="queue", ids=[node_id], queue_id=str(rec.get("queue_id") or ""), synced=False,
        )


class ObsidianVaultWriterAdapter(KnowledgeWriterAdapter):
    """Writes frontmatter Markdown notes into a local Obsidian vault (strictly personal tier)."""

    adapter_id = "obsidian_vault"
    description = "Personal-tier Obsidian Markdown note writer with frontmatter, secret redaction, and auto-harvest."
    supported_levels = ("personal",)

    def write(
        self,
        req: WriteRequest,
        *,
        home: Path | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> WriteResult:
        del security_mode
        check_write_clearance(req, clearance)
        if req.level != "personal":
            raise ValueError(f"OBSIDIAN_TIER_BOUNDARY: Obsidian notes are restricted to 'personal' tier (got '{req.level}').")
        vault_root = resolve_configured_obsidian_vault(req.vault, home=home)
        if vault_root is None:
            raise ValueError("No Obsidian vault configured. Pass 'vault' or register an obsidian_vault source.")
        safe_title = clean_text(req.title, max_len=160)
        subfolder = pick_obsidian_subfolder(vault_root, req)
        slug = _slugify(req.id.split(":")[-1] if req.id.strip() else safe_title, fallback="note")
        rel_parts = (*tuple(subfolder.split("/") if subfolder else ()), f"{slug}.md")
        target = safe_child_target(vault_root, rel_parts)
        note_md = format_markdown_note(
            req, safe_title=safe_title, safe_body=clean_text(req.content or req.summary),
            safe_tags=clean_tags(req.tags), safe_links=list(req.links),
            safe_url=sanitize_primary_url_or_raise(req.primary_url),
        )
        rel_str = "/".join(rel_parts)
        if req.dry_run:
            return WriteResult(
                ok=True, level="personal", adapter=self.adapter_id, action="write-note",
                location="obsidian-vault", path=str(target), ids=[rel_str], linked_nodes=list(req.links), dry_run=True,
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(target, note_md)
        synced, rev = False, ""
        if req.auto_sync:
            matched_ids = find_matching_source_ids(vault_root, frozenset({"obsidian_vault"}), home=home)
            if matched_ids:
                sres = sync_sources(source_id=matched_ids[0], home=home)
                synced = bool(sres.get("ok"))
                rev = str((((sres.get("results") or [{}])[0].get("tiers") or {}).get("personal") or {}).get("graph_revision") or "")
            else:
                saved = merge_obsidian_harvest(harvest_obsidian_vault(vault_root), home=home)
                synced, rev = True, str(saved.get("graph_revision") or "")
        return WriteResult(
            ok=True, level="personal", adapter=self.adapter_id, action="write-note",
            location="obsidian-vault", path=str(target), ids=[rel_str],
            graph_revision=rev, linked_nodes=list(req.links), synced=synced,
        )


class ProjectAIWriterAdapter(KnowledgeWriterAdapter):
    """Writes repo-native Markdown knowledge under ``.ai/knowledge/`` or ``.ai/local/knowledge/``."""

    adapter_id = "project_ai"
    description = "Project-layer writer targeting <workspace>/.ai/knowledge/ or .ai/local/knowledge/."
    supported_levels = ("project", "project_local")

    def write(
        self,
        req: WriteRequest,
        *,
        home: Path | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> WriteResult:
        del security_mode
        check_write_clearance(req, clearance)
        ws_root = validate_dir_root(req.workspace, "workspace")
        safe_title = clean_text(req.title, max_len=160)
        slug = _slugify(req.id.split(":")[-1] if req.id.strip() else safe_title, fallback="note")
        if req.level == "project_local":
            rel_parts = (".ai", "local", "knowledge", f"{slug}.md")
        else:
            cat = sanitize_subfolder(req.subfolder) if req.subfolder.strip() else PROJECT_CATEGORY_BY_KIND.get(req.kind.strip().lower(), "notes")
            rel_parts = (".ai", "knowledge", *tuple(cat.split("/")), f"{slug}.md")
        target = safe_child_target(ws_root, rel_parts)
        note_md = format_markdown_note(
            req, safe_title=safe_title, safe_body=clean_text(req.content or req.summary),
            safe_tags=clean_tags(req.tags), safe_links=list(req.links),
            safe_url=sanitize_primary_url_or_raise(req.primary_url),
        )
        rel_str = "/".join(rel_parts)
        if req.dry_run:
            return WriteResult(
                ok=True, level=req.level, adapter=self.adapter_id, action="write-project-doc",
                location="repo-ai-knowledge", path=str(target), ids=[rel_str], linked_nodes=list(req.links), dry_run=True,
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(target, note_md)
        synced, rev = False, ""
        if req.auto_sync:
            matched_ids = find_matching_source_ids(ws_root, frozenset({"git_repo", "git_layers"}), home=home)
            if matched_ids:
                sres = sync_sources(source_id=matched_ids[0], home=home)
                synced = bool(sres.get("ok"))
                tiers_map = (sres.get("results") or [{}])[0].get("tiers") or {}
                rev = str((next(iter(tiers_map.values()), {}) if isinstance(tiers_map, dict) else {}).get("graph_revision") or "")
        return WriteResult(
            ok=True, level=req.level, adapter=self.adapter_id, action="write-project-doc",
            location="repo-ai-knowledge", path=str(target), ids=[rel_str],
            graph_revision=rev, linked_nodes=list(req.links), synced=synced,
        )


class MarkdownDocsWriterAdapter(KnowledgeWriterAdapter):
    """Writes frontmatter Markdown docs into any configured docs directory and re-syncs if registered."""

    adapter_id = "markdown_docs"
    description = "Markdown docs/ADR/runbook folder writer with secret redaction and source re-sync."
    supported_levels = ("personal", "group", "company")

    def _resolve_docs_dir(self, req: WriteRequest, *, home: Path | None) -> tuple[Path, str]:
        if req.docs_path.strip():
            return validate_dir_root(req.docs_path, "markdown_docs"), req.source_id.strip()
        for src in load_sources_registry(home=home).get("sources", []):
            if src.get("type") != "markdown_docs" or not bool(src.get("enabled", True)):
                continue
            if req.source_id.strip() and str(src.get("id")) != req.source_id.strip():
                continue
            raw_path = str((src.get("config") or {}).get("path") or "").strip()
            if raw_path and Path(raw_path).is_dir():
                return validate_dir_root(raw_path, "markdown_docs"), str(src.get("id"))
        raise ValueError("No docs directory resolved. Pass 'docs_path' or register a markdown_docs source.")

    def write(
        self,
        req: WriteRequest,
        *,
        home: Path | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> WriteResult:
        del security_mode
        check_write_clearance(req, clearance)
        docs_root, src_id = self._resolve_docs_dir(req, home=home)
        assert_external_kg_write_target(docs_root / "curated-graph.json")
        safe_title = clean_text(req.title, max_len=160)
        sub = sanitize_subfolder(req.subfolder) if req.subfolder.strip() else ""
        slug = _slugify(req.id.split(":")[-1] if req.id.strip() else safe_title, fallback="doc")
        rel_parts = (*tuple(sub.split("/") if sub else ()), f"{slug}.md")
        target = safe_child_target(docs_root, rel_parts)
        note_md = format_markdown_note(
            req, safe_title=safe_title, safe_body=clean_text(req.content or req.summary),
            safe_tags=clean_tags(req.tags), safe_links=list(req.links),
            safe_url=sanitize_primary_url_or_raise(req.primary_url),
        )
        rel_str = "/".join(rel_parts)
        if req.dry_run:
            return WriteResult(
                ok=True, level=req.level, adapter=self.adapter_id, action="write-doc",
                location="markdown-docs", path=str(target), ids=[rel_str], linked_nodes=list(req.links), dry_run=True,
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(target, note_md)
        synced, rev = False, ""
        if req.auto_sync:
            eff_ids = [src_id] if src_id else find_matching_source_ids(docs_root, frozenset({"markdown_docs"}), home=home)
            if eff_ids:
                sres = sync_sources(source_id=eff_ids[0], home=home)
                synced = bool(sres.get("ok"))
                rev = str((((sres.get("results") or [{}])[0].get("tiers") or {}).get(req.level) or {}).get("graph_revision") or "")
            else:
                doc = harvest_markdown_directory(docs_root, tier=req.level, source_id=f"docs:{docs_root.name}")
                hres = HarvestResult(
                    plugin_id="markdown_docs", status="ok",
                    nodes=doc["nodes"], edges=doc["edges"], warnings=doc["warnings"], metadata={"stats": doc["stats"]},
                )
                receipts = merge_source_result_into_tiers(
                    doc["source_id"], hres, source_type="markdown_docs", default_tier=req.level, home=home,
                )
                synced, rev = True, str((receipts.get(req.level) or {}).get("graph_revision") or "")
        return WriteResult(
            ok=True, level=req.level, adapter=self.adapter_id, action="write-doc",
            location="markdown-docs", path=str(target), ids=[rel_str],
            graph_revision=rev, linked_nodes=list(req.links), synced=synced,
        )


class WriterRegistry:
    """Registry holding built-in and entry-point knowledge writer adapters."""

    def __init__(self) -> None:
        self._adapters: dict[str, KnowledgeWriterAdapter] = {}

    def register(self, adapter: KnowledgeWriterAdapter) -> None:
        self._adapters[adapter.adapter_id] = adapter

    def get(self, adapter_id: str) -> KnowledgeWriterAdapter | None:
        return self._adapters.get(str(adapter_id or "").strip().lower())

    def list_adapters(self) -> list[dict[str, Any]]:
        return [self._adapters[k].describe() for k in sorted(self._adapters.keys())]


def load_writer_registry(*, include_entry_points: bool = True) -> WriterRegistry:
    reg = WriterRegistry()
    for adapter in (
        CuratedKGWriterAdapter(),
        ObsidianVaultWriterAdapter(),
        ProjectAIWriterAdapter(),
        MarkdownDocsWriterAdapter(),
        WriteQueueAdapter(),
    ):
        reg.register(adapter)
    if include_entry_points:
        try:
            eps = entry_points(group=_WRITER_ENTRY_GROUP)
        except Exception:
            eps = ()
        for ep in eps:
            try:
                loaded = ep.load()
                inst = loaded() if isinstance(loaded, type) else loaded
                if isinstance(inst, KnowledgeWriterAdapter):
                    reg.register(inst)
            except Exception:
                continue
    return reg


def list_writer_adapters(*, include_entry_points: bool = True) -> list[dict[str, Any]]:
    return load_writer_registry(include_entry_points=include_entry_points).list_adapters()


def _has_obsidian_vault(*, home: Path | None = None) -> bool:
    try:
        return resolve_configured_obsidian_vault("", home=home) is not None
    except ValueError:
        return False


def classify_knowledge_target(req: WriteRequest, *, home: Path | None = None) -> tuple[str, str, str]:
    """Deterministically route ``req`` to ``(level, adapter_id, reason)`` with zero LLM calls."""
    blob = " ".join([req.title, req.summary, req.content[:400], " ".join(req.tags)]).lower()
    raw_level = str(req.level or "auto").strip().lower()
    raw_adapter = str(req.adapter or "auto").strip().lower()
    reasons: list[str] = []

    if raw_level not in ("", "auto"):
        if raw_level not in VALID_LEVELS:
            raise ValueError(f"Unsupported knowledge level '{req.level}'. Choose from {VALID_LEVELS}.")
        level = raw_level
        reasons.append(f"explicit level={level}")
    elif req.workspace.strip() and any(cue in blob for cue in _LOCAL_OVERRIDE_CUES):
        level, reasons = "project_local", [*reasons, "workspace + local-override cue"]
    elif req.workspace.strip() and (raw_adapter == "project_ai" or any(cue in blob for cue in _PROJECT_CUES)):
        level, reasons = "project", [*reasons, "workspace + project cue"]
    elif any(cue in blob for cue in _COMPANY_CUES):
        level, reasons = "company", [*reasons, "company-scope cue"]
    elif any(cue in blob for cue in _GROUP_CUES):
        level, reasons = "group", [*reasons, "group-scope cue"]
    else:
        level, reasons = "personal", [*reasons, "default personal scope"]

    if raw_adapter not in ("", "auto"):
        adapter_id = raw_adapter
        reasons.append(f"explicit adapter={adapter_id}")
    elif level in {"project", "project_local"}:
        adapter_id = "project_ai"
        reasons.append("project levels route to project_ai")
    elif level in SHARED_LEVELS:
        has_docs = bool(req.docs_path.strip()) or (
            bool(req.source_id.strip())
            and any(s.get("id") == req.source_id.strip() and s.get("type") == "markdown_docs" for s in load_sources_registry(home=home).get("sources", []))
        )
        adapter_id = "markdown_docs" if has_docs else "write_queue"
        reasons.append("shared markdown_docs target" if has_docs else "shared tier routes through review queue")
    elif req.symptom.strip() and req.resolution.strip():
        adapter_id = "curated_kg"
        reasons.append("observation routes to curated_kg")
    elif req.vault.strip() or ((len(req.content) >= 200 or req.kind.strip().lower() in _LONG_NOTE_KINDS) and _has_obsidian_vault(home=home)):
        adapter_id = "obsidian_vault"
        reasons.append("long-form personal note routes to obsidian_vault")
    elif req.docs_path.strip():
        adapter_id = "markdown_docs"
        reasons.append("explicit docs_path routes to markdown_docs")
    else:
        adapter_id = "curated_kg"
        reasons.append("structured personal entry routes to curated_kg")
    return level, adapter_id, "; ".join(reasons)


def ingest_knowledge(
    req: WriteRequest,
    *,
    home: Path | None = None,
    clearance: SecurityLabel | None = None,
    security_mode: str | None = None,
    registry: WriterRegistry | None = None,
) -> dict[str, Any]:
    """Classify, auto-link, persist, and write-through sync knowledge in one call."""
    if not str(req.title or "").strip():
        raise ValueError("Knowledge write requires a non-empty 'title'.")
    check_write_clearance(req, clearance)
    level, adapter_id, reason = classify_knowledge_target(req, home=home)
    reg = registry or load_writer_registry(include_entry_points=True)
    adapter = reg.get(adapter_id)
    if adapter is None:
        raise ValueError(f"Unknown writer adapter '{adapter_id}'. Available: {[a['adapter_id'] for a in reg.list_adapters()]}")
    if adapter_id == "obsidian_vault" and level != "personal":
        raise ValueError(f"OBSIDIAN_TIER_BOUNDARY: Obsidian notes are restricted to 'personal' tier (got '{level}').")
    if level not in adapter.supported_levels:
        raise ValueError(f"Adapter '{adapter_id}' does not support level '{level}' (supports {adapter.supported_levels}).")
    links = list(dict.fromkeys(str(lk).strip() for lk in req.links if str(lk).strip()))
    if req.auto_link and len(links) < 3 and req.title.strip():
        try:
            for node in query_unified_knowledge(req.title, limit=4, clearance=clearance).get("matched_nodes") or []:
                nid = str(node.get("id") or "").strip()
                if nid and nid != req.id.strip() and nid not in links:
                    links.append(nid)
                    if len(links) >= 3:
                        break
        except Exception:
            pass
    eff_req = WriteRequest(**{**req.__dict__, "level": level, "adapter": adapter_id, "links": tuple(links)})
    result = adapter.write(eff_req, home=home, clearance=clearance, security_mode=security_mode)
    result.routing_reason = reason
    return result.to_dict()
