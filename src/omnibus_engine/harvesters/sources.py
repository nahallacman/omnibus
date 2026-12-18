# SPDX-License-Identifier: Apache-2.0
"""Declarative multi-source registry, idempotent tier sync, and corpus byte tracking."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Callable

from omnibus_engine.harvesters.registry import (
    HarvestContext,
    HarvesterRegistry,
    HarvestResult,
    load_harvester_pipeline,
)
from omnibus_engine.kg.curator import VALID_TIERS, load_tier_graph, resolve_tier_graph_path
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.kg.mr_stager import should_stage_mr, stage_tier_file_mutation_mr
from omnibus_engine.mcp.metrics import MetricsLedger, resolve_metrics_path
from omnibus_engine.platform.keystore import omnibus_home, write_private_bytes
from omnibus_engine.platform.tier_storage import assert_external_kg_write_target
from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate, scan_git_remote_credentials
from omnibus_engine.security.capsules import scan_payload_for_dlp
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

SOURCES_ENV = "OMNIBUS_SOURCES_FILE"
_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")
_FORBIDDEN_SECRET_KEYS = frozenset({
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "bearer",
    "client_secret",
    "gitlab_token",
    "k8s_token",
    "access_token",
    "refresh_token",
    "auth",
    "authorization",
    "dsn",
    "database_url",
    "connection_string",
    "credential",
    "credentials",
    "x-api-key",
    "proxy-authorization",
    "cookie",
})


def resolve_sources_file(home: Path | None = None) -> Path:
    """Resolve the persistent per-workstation ``sources.json`` registry path."""
    env_path = os.environ.get(SOURCES_ENV, "").strip()
    if env_path:
        return Path(env_path)
    base = Path(home) if home is not None else omnibus_home()
    return base / "sources.json"


def _validate_source_config_no_secrets(config: Any, prefix: str = "") -> None:
    """Fail closed if a source config embeds raw credentials instead of ``token_env`` names."""
    if isinstance(config, dict):
        for key, val in config.items():
            low = str(key).strip().lower()
            dotted = f"{prefix}.{key}" if prefix else str(key)
            # Allow *_env indirection keys while blocking literal secret/token fields in sources.json.
            if low in _FORBIDDEN_SECRET_KEYS and not low.endswith("_env"):
                raise ValueError(
                    f"SOURCE_SECRET_REJECTED: Do not store raw credentials in '{dotted}'; "
                    "use a 'token_env' environment variable reference instead."
                )
            _validate_source_config_no_secrets(val, prefix=dotted)
    elif isinstance(config, (list, tuple)):
        for idx, item in enumerate(config):
            _validate_source_config_no_secrets(item, prefix=f"{prefix}[{idx}]")
    elif isinstance(config, str):
        if scan_payload_for_dlp(config) or scan_git_remote_credentials(config):
            raise ValueError(
                f"SOURCE_SECRET_REJECTED: Detected embedded credential or secret pattern in '{prefix or 'config'}'; "
                "use a 'token_env' environment variable reference instead."
            )


def _normalize_source_id(raw_id: str) -> str:
    cleaned = str(raw_id or "").strip().lower()
    if not _SOURCE_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid source id '{raw_id}'. Use lowercase letters, digits, '.', '_', or '-'.")
    return cleaned


def list_harvester_types(registry: HarvesterRegistry | None = None) -> list[dict[str, Any]]:
    """List all built-in and entry-point extensible harvester plugin types."""
    reg = registry or load_harvester_pipeline(include_connectors=True)
    items = reg.list_plugins()
    items.sort(key=lambda item: (0 if item.get("stage") == "core" else 1, str(item.get("plugin_id") or "")))
    return items


def load_sources_registry(*, home: Path | None = None) -> dict[str, Any]:
    """Load the workstation multi-source registry document."""
    path = resolve_sources_file(home=home)
    raw = read_json_safe(path, None)
    if not isinstance(raw, dict):
        return {"schema_version": "2.0.0", "path": str(path), "sources": []}
    sources = [dict(s) for s in (raw.get("sources") or []) if isinstance(s, dict) and s.get("id")]
    return {
        "schema_version": str(raw.get("schema_version") or "2.0.0"),
        "path": str(path),
        "updated_at": str(raw.get("updated_at") or ""),
        "sources": sources,
    }


def _save_sources_registry(sources: list[dict[str, Any]], *, home: Path | None = None) -> Path:
    path = resolve_sources_file(home=home)
    payload = {
        "schema_version": "2.0.0",
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": sorted(sources, key=lambda item: str(item.get("id") or "")),
    }
    write_private_bytes(path, (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    return path


def register_source(
    *,
    source_id: str,
    source_type: str,
    config: dict[str, Any] | None = None,
    tier: str | None = None,
    enabled: bool = True,
    home: Path | None = None,
    registry: HarvesterRegistry | None = None,
) -> dict[str, Any]:
    """Register or update an extensible data source in ``sources.json`` (no plaintext secrets)."""
    sid = _normalize_source_id(source_id)
    stype = str(source_type or "").strip().lower()
    reg = registry or load_harvester_pipeline(include_connectors=True)
    known = {item["plugin_id"]: item for item in reg.list_plugins()}
    if stype not in known:
        raise ValueError(f"Unknown harvester type '{source_type}'. Registered types: {sorted(known.keys())}.")

    cfg = dict(config or {})
    _validate_source_config_no_secrets(cfg)

    default_tier = str(known[stype].get("default_tier") or "company")
    eff_tier = "personal" if stype == "obsidian_vault" else str(tier or default_tier).strip().lower()
    if eff_tier not in VALID_TIERS:
        raise ValueError(f"Unsupported tier '{eff_tier}'. Expected one of {VALID_TIERS}.")

    doc = load_sources_registry(home=home)
    sources = list(doc["sources"])
    existing = next((s for s in sources if str(s.get("id")) == sid), None)
    entry: dict[str, Any] = {
        "id": sid,
        "type": stype,
        "tier": eff_tier,
        "stage": str(known[stype].get("stage") or "core"),
        "requires_auth": bool(known[stype].get("requires_auth", False)),
        "enabled": bool(enabled),
        "config": cfg,
        "last_sync_at": str((existing or {}).get("last_sync_at") or ""),
        "last_status": str((existing or {}).get("last_status") or "pending"),
        "last_stats": dict((existing or {}).get("last_stats") or {}),
    }
    updated = [s for s in sources if str(s.get("id")) != sid]
    updated.append(entry)
    path = _save_sources_registry(updated, home=home)
    return {"ok": True, "action": "updated" if existing else "registered", "path": str(path), "source": entry}


def remove_source(source_id: str, *, home: Path | None = None) -> dict[str, Any]:
    """Remove a registered source from ``sources.json``."""
    sid = _normalize_source_id(source_id)
    doc = load_sources_registry(home=home)
    before = len(doc["sources"])
    remaining = [s for s in doc["sources"] if str(s.get("id")) != sid]
    path = _save_sources_registry(remaining, home=home)
    return {"ok": True, "removed": len(remaining) < before, "id": sid, "path": str(path)}


def merge_source_result_into_tiers(
    source_id: str,
    result: HarvestResult,
    *,
    source_type: str,
    default_tier: str = "company",
    home: Path | None = None,
) -> dict[str, Any]:
    """Idempotently merge a source's harvested nodes/edges into external tier KG files."""
    by_tier_nodes: dict[str, list[dict[str, Any]]] = {}
    by_tier_edges: dict[str, list[dict[str, Any]]] = {}

    for raw_node in result.nodes:
        if not isinstance(raw_node, dict) or not raw_node.get("id"):
            continue
        node = dict(raw_node)
        raw_tier = "personal" if source_type == "obsidian_vault" else str(node.get("tier") or default_tier).strip().lower()
        target_tier = raw_tier if raw_tier in VALID_TIERS else "personal"
        node["tier"] = target_tier
        node.setdefault("provenance_tier", target_tier)
        meta = dict(node.get("metadata") or {}) if isinstance(node.get("metadata"), dict) else {}
        meta["source_id"] = source_id
        meta.setdefault("source_type", source_type)
        node["metadata"] = meta
        by_tier_nodes.setdefault(target_tier, []).append(node)

    for raw_edge in result.edges:
        if not isinstance(raw_edge, dict):
            continue
        edge = dict(raw_edge)
        raw_tier = "personal" if source_type == "obsidian_vault" else str(edge.get("tier") or default_tier).strip().lower()
        target_tier = raw_tier if raw_tier in VALID_TIERS else "personal"
        edge["tier"] = target_tier
        meta = dict(edge.get("metadata") or {}) if isinstance(edge.get("metadata"), dict) else {}
        meta["source_id"] = source_id
        edge["metadata"] = meta
        by_tier_edges.setdefault(target_tier, []).append(edge)

    touched_tiers = sorted(set(by_tier_nodes.keys()) | set(by_tier_edges.keys()))
    receipts: dict[str, Any] = {}
    for tier in touched_tiers:
        kg_path = resolve_tier_graph_path(tier, home=home)
        will_stage = should_stage_mr(tier, kg_path)
        assert_external_kg_write_target(kg_path, allow_worktree_staging=will_stage, home=home)
        doc = load_tier_graph(tier, explicit_path=kg_path, home=home)
        kept_nodes = [
            n
            for n in doc.get("nodes", [])
            if isinstance(n, dict) and str((n.get("metadata") or {}).get("source_id") or "") != source_id
        ]
        kept_nodes.extend(by_tier_nodes.get(tier, []))
        kept_edges = [
            e
            for e in doc.get("edges", [])
            if isinstance(e, dict) and str((e.get("metadata") or {}).get("source_id") or "") != source_id
        ]
        kept_edges.extend(by_tier_edges.get(tier, []))
        doc["nodes"] = sorted(kept_nodes, key=lambda item: str(item.get("id") or ""))
        doc["edges"] = kept_edges
        enforce_graph_boundary_gate(doc, target_tier=tier)
        doc["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc["graph_revision"] = compute_graph_revision(doc["nodes"], doc["edges"])
        if will_stage:
            staged = stage_tier_file_mutation_mr(
                tier=tier,
                target_path=kg_path,
                payload=doc,
                verb="sync",
                slug=source_id,
                added_or_updated_nodes=by_tier_nodes.get(tier, []),
                added_edges=by_tier_edges.get(tier, []),
                home=home,
            )
            receipts[tier] = {
                **staged,
                "nodes_written": len(by_tier_nodes.get(tier, [])),
                "edges_written": len(by_tier_edges.get(tier, [])),
            }
        else:
            write_json_atomic(kg_path, doc)
            receipts[tier] = {
                "path": str(kg_path),
                "nodes_written": len(by_tier_nodes.get(tier, [])),
                "edges_written": len(by_tier_edges.get(tier, [])),
                "graph_revision": doc["graph_revision"],
            }
    return receipts


def _resolve_delegated_tokens(cfg: dict[str, Any], explicit: dict[str, str] | None) -> dict[str, str]:
    tokens = dict(explicit or {})
    token_env = str(cfg.get("token_env") or "").strip()
    if token_env:
        env_val = os.environ.get(token_env, "").strip()
        if env_val:
            tokens.setdefault("gitlab", env_val)
            tokens.setdefault("kubernetes", env_val)
            tokens.setdefault("harbor", env_val)
            tokens.setdefault("backstage", env_val)
    return tokens


def sync_sources(
    *,
    source_id: str | None = None,
    home: Path | None = None,
    data_dir: Path | str | None = None,
    registry: HarvesterRegistry | None = None,
    delegated_tokens: dict[str, str] | None = None,
    http_fetcher: Callable[[str, dict[str, str]], tuple[int, bytes]] | None = None,
) -> dict[str, Any]:
    """Run deterministic Zero-AI harvest across one or all enabled sources and persist into tiers."""
    started_all = time.perf_counter()
    reg = registry or load_harvester_pipeline(include_connectors=True)
    doc = load_sources_registry(home=home)
    sources = list(doc["sources"])

    target_id = _normalize_source_id(source_id) if source_id else None
    selected = [
        s for s in sources
        if (target_id is None and bool(s.get("enabled", True))) or (target_id is not None and str(s.get("id")) == target_id)
    ]
    if target_id is not None and not selected:
        raise KeyError(f"Source '{source_id}' is not registered in {doc['path']}.")

    ledger = MetricsLedger(resolve_metrics_path(data_dir if data_dir is not None else (Path(home) / "data" if home else None)))
    results_out: list[dict[str, Any]] = []
    updated_by_id = {str(s["id"]): dict(s) for s in sources}

    for src in selected:
        sid = str(src["id"])
        stype = str(src["type"])
        stier = str(src.get("tier") or "company")
        scfg = dict(src.get("config") or {})
        t0 = time.perf_counter()

        plugin = reg.get(stype)
        if plugin is None:
            results_out.append({"id": sid, "type": stype, "status": "error", "warnings": [f"Plugin '{stype}' not loaded."]})
            continue

        options = dict(scfg)
        options["source_id"] = sid
        options["tier"] = stier
        if home is not None:
            options["home"] = home
        ws_root = Path(str(scfg["path"])) if stype in {"workspace_ast", "backstage_catalog"} and scfg.get("path") else None
        ctx = HarvestContext(
            workspace_root=ws_root,
            delegated_tokens=_resolve_delegated_tokens(scfg, delegated_tokens),
            options=options,
            http_fetcher=http_fetcher,
        )
        try:
            res = plugin.harvest(ctx)
        except Exception as exc:  # noqa: BLE001
            res = HarvestResult(plugin_id=stype, status="error", warnings=[str(exc)])

        tier_receipts: dict[str, Any] = {}
        if res.status == "ok" and (res.nodes or res.edges):
            tier_receipts = merge_source_result_into_tiers(
                sid,
                res,
                source_type=stype,
                default_tier=stier,
                home=home,
            )

        raw_stats = dict((res.metadata or {}).get("stats") or {})
        files_scanned = int(raw_stats.get("files_scanned", len(res.nodes)) or 0)
        bytes_scanned = int(raw_stats.get("source_bytes_scanned", 0) or 0)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        stats_summary = {
            "nodes": len(res.nodes),
            "edges": len(res.edges),
            "files_scanned": files_scanned,
            "source_bytes_scanned": bytes_scanned,
            "latency_ms": elapsed_ms,
        }
        entry = updated_by_id[sid]
        entry["last_sync_at"] = now_iso
        entry["last_status"] = res.status
        entry["last_stats"] = stats_summary

        ledger.record(
            "source_sync",
            source_id=sid,
            source_type=stype,
            tier=stier,
            status=res.status,
            nodes_indexed=len(res.nodes),
            edges_indexed=len(res.edges),
            files_scanned=files_scanned,
            source_bytes_scanned=bytes_scanned,
            latency_ms=elapsed_ms,
        )
        results_out.append({
            "id": sid,
            "type": stype,
            "tier": stier,
            "status": res.status,
            "stats": stats_summary,
            "tiers": tier_receipts,
            "warnings": list(res.warnings),
        })

    _save_sources_registry(list(updated_by_id.values()), home=home)
    corpus = summarize_indexed_corpus(home=home)
    return {
        "ok": all(r["status"] in {"ok", "auth_required"} for r in results_out),
        "synced_count": len(results_out),
        "elapsed_ms": round((time.perf_counter() - started_all) * 1000.0, 2),
        "results": results_out,
        "corpus": corpus,
    }


def summarize_indexed_corpus(*, home: Path | None = None) -> dict[str, Any]:
    """Summarize total files and raw corpus bytes indexed across all registered sources."""
    doc = load_sources_registry(home=home)
    sources = doc["sources"]
    total_files = 0
    total_bytes = 0
    total_nodes = 0
    synced = 0
    types_active: set[str] = set()
    for src in sources:
        if not bool(src.get("enabled", True)):
            continue
        st = src.get("last_stats") if isinstance(src.get("last_stats"), dict) else {}
        if src.get("last_status") == "ok":
            synced += 1
            types_active.add(str(src.get("type") or ""))
        total_files += int(st.get("files_scanned", 0) or 0)
        total_bytes += int(st.get("source_bytes_scanned", 0) or 0)
        total_nodes += int(st.get("nodes", 0) or 0)
    return {
        "sources_file": doc["path"],
        "sources_registered": len(sources),
        "sources_synced": synced,
        "types_active": sorted(t for t in types_active if t),
        "files_indexed": total_files,
        "corpus_bytes_indexed": total_bytes,
        "estimated_corpus_tokens": total_bytes // 4,
        "nodes_indexed": total_nodes,
    }
