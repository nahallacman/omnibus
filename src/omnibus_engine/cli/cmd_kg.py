# SPDX-License-Identifier: Apache-2.0
"""Knowledge Graph CLI commands: status, query, add-node, add-edge, observe, validate, backstage, harvest-obsidian."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.cli.cmd_kg_admin import (
    add_write_governance_flags,
    extract_mr_kwargs,
    register_kg_admin_commands,
)
from omnibus_engine.harvesters.obsidian import (
    DEFAULT_OBSIDIAN_EXCLUDE_DIRS,
    _sanitize_primary_url,
    harvest_obsidian_vault,
)
from omnibus_engine.harvesters.vault_browser import discover_obsidian_vaults, remember_obsidian_vault
from omnibus_engine.kg.backstage_export import dump_backstage_yaml, export_backstage_entities
from omnibus_engine.kg.curator import (
    add_curated_edge,
    ask_unified_knowledge,
    curator_status,
    merge_obsidian_harvest,
    query_unified_knowledge,
    record_jev_observation,
    remove_curated_node,
    traverse_relations,
    upsert_curated_node,
    validate_all_tiers,
)
from omnibus_engine.kg.opscryer_view import VALID_OPSCRYER_VIEWS, build_opscryer_deep_link
from omnibus_engine.mcp.metrics import MetricsLedger
from omnibus_engine.store.factory import write_json_atomic


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_kg_commands(subparsers: Any) -> None:
    p_kg = subparsers.add_parser("kg", help="Query, curate, validate, and export the Knowledge Graph.")
    kg_sub = p_kg.add_subparsers(dest="kg_action", required=True)

    p_st = kg_sub.add_parser("status", help="Show KG tier counts and graph revisions.")
    p_st.set_defaults(handler=_cmd_kg_status)

    p_q = kg_sub.add_parser("query", help="Query unified company/group/personal KG.")
    p_q.add_argument("query", nargs="?", default="")
    p_q.add_argument("--limit", type=int, default=25)
    p_q.add_argument("--opscryer-url", default=None, help="Optional OpsCryer base URL for deep links.")
    p_q.add_argument("--no-jev", action="store_true", help="Omit legacy Jev hints when querying.")
    p_q.set_defaults(handler=_cmd_kg_query)

    p_ask = kg_sub.add_parser(
        "ask",
        help="Ask a natural-language question using the calibrated System-1 Decision Tree (0 LLM tokens).",
    )
    p_ask.add_argument("question", help="Natural-language operational or architecture question.")
    p_ask.add_argument("--limit", type=int, default=8)
    p_ask.add_argument("--workspace", default=None, help="Optional repo path for live .ai/skills override resolution.")
    p_ask.add_argument("--opscryer-url", default=None, help="Optional OpsCryer base URL for deep links.")
    p_ask.set_defaults(handler=_cmd_kg_ask)

    p_rel = kg_sub.add_parser(
        "relations",
        help="Traverse N-hop relations around a node and emit clickable OpsCryer deep links.",
    )
    p_rel.add_argument("node", help="Node ID or search label to delve into.")
    p_rel.add_argument("--depth", type=int, default=2, help="Neighborhood hop depth (1-4, default 2).")
    p_rel.add_argument("--direction", choices=("both", "inbound", "outbound"), default="both")
    p_rel.add_argument("--relation", default="", help="Optional edge relation filter (e.g. references, contains).")
    p_rel.add_argument("--limit", type=int, default=40)
    p_rel.add_argument("--opscryer-url", default=None, help="Optional OpsCryer base URL override.")
    p_rel.add_argument("--open", action="store_true", help="Open the focused node in OpsCryer in your browser.")
    p_rel.set_defaults(handler=_cmd_kg_relations)

    p_lnk = kg_sub.add_parser(
        "link",
        help="Build (and optionally open) an OpsCryer deep link focused on a node or path.",
    )
    p_lnk.add_argument("node", nargs="?", default="", help="Node ID or search label to focus in OpsCryer.")
    p_lnk.add_argument("--view", choices=sorted(VALID_OPSCRYER_VIEWS), default="local_links")
    p_lnk.add_argument("--depth", type=int, default=2)
    p_lnk.add_argument("--relation", default="")
    p_lnk.add_argument("--path-to", default="", help="Optional target node ID to trace shortest path to.")
    p_lnk.add_argument("--opscryer-url", default=None)
    p_lnk.add_argument("--open", action="store_true", help="Launch the OpsCryer deep link in your browser.")
    p_lnk.set_defaults(handler=_cmd_kg_link)

    for add_alias in ("add-node", "upsert-node"):
        p_add = kg_sub.add_parser(add_alias, help="Upsert a node into a KG tier (or enqueue with --queue).")
        p_add.add_argument("--id", required=True)
        p_add.add_argument("--label", default="")
        p_add.add_argument("--kind", default="service")
        p_add.add_argument("--domain", default=None)
        p_add.add_argument("--tier", default="personal")
        p_add.add_argument("--summary", default="")
        p_add.add_argument("--url", default="", help="Primary HTTPS/HTTP URL (Backstage, Grafana, GitLab, runbook).")
        p_add.add_argument("--link", action="append", default=[], help="Repeatable control-plane deep link ('Label=https://...').")
        p_add.add_argument("--tags", default="", help="Comma-separated tags.")
        p_add.add_argument("--rank", type=int, default=None, help="Optional MLS classification rank (0-100).")
        p_add.add_argument("--compartments", default="", help="Optional comma-separated MLS compartments.")
        p_add.add_argument("--file", default=None)
        add_write_governance_flags(p_add)
        p_add.set_defaults(handler=_cmd_kg_add_node)

    p_edge = kg_sub.add_parser("add-edge", help="Add a directed edge to a KG tier (or enqueue with --queue).")
    p_edge.add_argument("--source", required=True)
    p_edge.add_argument("--target", required=True)
    p_edge.add_argument("--relation", default="depends_on")
    p_edge.add_argument("--tier", default="personal")
    p_edge.add_argument("--file", default=None)
    add_write_governance_flags(p_edge)
    p_edge.set_defaults(handler=_cmd_kg_add_edge)

    p_rm = kg_sub.add_parser("remove-node", help="Remove a node from a KG tier (or enqueue with --queue).")
    p_rm.add_argument("--id", required=True)
    p_rm.add_argument("--tier", default="personal")
    p_rm.add_argument("--file", default=None)
    add_write_governance_flags(p_rm)
    p_rm.set_defaults(handler=_cmd_kg_remove_node)

    p_obs = kg_sub.add_parser("observe", help="Record a structured operational observation (or enqueue with --queue).")
    p_obs.add_argument("--subject", required=True)
    p_obs.add_argument("--symptom", required=True)
    p_obs.add_argument("--resolution", required=True)
    p_obs.add_argument("--tier", default="personal")
    p_obs.add_argument("--file", default=None)
    add_write_governance_flags(p_obs)
    p_obs.set_defaults(handler=_cmd_kg_observe)

    p_val = kg_sub.add_parser("validate", help="Run boundary linter validation across all tiers.")
    p_val.set_defaults(handler=_cmd_kg_validate)

    p_bs = kg_sub.add_parser("backstage", help="Export Zero-AI Backstage v1alpha1 entities.")
    p_bs.add_argument("--format", choices=("json", "yaml"), default="json")
    p_bs.add_argument("--namespace", default="default")
    p_bs.set_defaults(handler=_cmd_kg_backstage)

    p_obs_vault = kg_sub.add_parser(
        "harvest-obsidian",
        help="Harvest a local Obsidian vault into a personal-tier Knowledge Graph.",
    )
    p_obs_vault.add_argument("--vault", required=True, help="Path to local Obsidian vault directory.")
    p_obs_vault.add_argument("--output", default=None, help="Optional standalone JSON file path instead of personal KG.")
    p_obs_vault.add_argument(
        "--no-persist",
        action="store_true",
        help="Preview harvest counts without merging into the personal-tier Knowledge Graph.",
    )
    p_obs_vault.add_argument(
        "--exclude",
        default=None,
        help="Comma-separated directory names to exclude in addition to default exclusions.",
    )
    p_obs_vault.set_defaults(handler=_cmd_kg_harvest_obsidian)

    p_vaults = kg_sub.add_parser("vaults", help="Auto-discover local Obsidian vaults and remembered vault paths.")
    p_vaults.set_defaults(handler=_cmd_kg_vaults)

    p_writers = kg_sub.add_parser("writers", help="List built-in and entry-point multi-level knowledge writer adapters.")
    p_writers.set_defaults(handler=_cmd_kg_writers)

    p_ing = kg_sub.add_parser("ingest", help="Classify, auto-link, secret-redact, and persist knowledge across levels and adapters.")
    p_ing.add_argument("--title", default="", help="Short title or entity label (optional with --from-text).")
    p_ing.add_argument("--from-text", default="", help="Unstructured natural-language text for zero-schema or local-model ingestion.")
    p_ing.add_argument("--local-llm-url", default="", help="Optional strictly-loopback local LLM endpoint (http://127.0.0.1:11434).")
    p_ing.add_argument("--local-llm-model", default="", help="Optional local model name (default: qwen2.5-coder:1.5b).")
    p_ing.add_argument("--content", default="", help="Full Markdown body for notes/runbooks/ADRs.")
    p_ing.add_argument("--summary", default="", help="Concise 1-2 line summary.")
    p_ing.add_argument("--level", default="auto", choices=("auto", "company", "group", "personal", "project", "project_local"))
    p_ing.add_argument("--adapter", default="auto", help="Writer adapter ID (auto, curated_kg, obsidian_vault, project_ai, markdown_docs, write_queue).")
    p_ing.add_argument("--kind", default="note")
    p_ing.add_argument("--domain", default="")
    p_ing.add_argument("--id", default="")
    p_ing.add_argument("--tags", default="", help="Comma-separated tags.")
    p_ing.add_argument("--links", default="", help="Comma-separated related node IDs or note names.")
    p_ing.add_argument("--url", default="", help="Primary HTTP/HTTPS URL.")
    p_ing.add_argument("--symptom", default="")
    p_ing.add_argument("--resolution", default="")
    p_ing.add_argument("--workspace", default="", help="Project repository root (for project / project_local levels).")
    p_ing.add_argument("--vault", default="", help="Obsidian vault path override.")
    p_ing.add_argument("--docs-path", default="", help="Markdown docs directory override.")
    p_ing.add_argument("--source-id", default="", help="Optional registered source ID.")
    p_ing.add_argument("--subfolder", default="", help="Optional target subfolder override.")
    p_ing.add_argument("--rank", type=int, default=0, help="MLS classification rank (0-100).")
    p_ing.add_argument("--compartments", default="", help="Comma-separated MLS compartments.")
    p_ing.add_argument("--rationale", default="", help="Rationale when routed to review queue.")
    p_ing.add_argument("--proposed-by", default="", help="Proposer model/agent identifier.")
    p_ing.add_argument("--dry-run", action="store_true", help="Preview target level/adapter/path without writing.")
    p_ing.add_argument("--no-sync", action="store_true", help="Skip immediate write-through source sync.")
    p_ing.add_argument("--no-link", action="store_true", help="Skip automatic related-node linking.")
    p_ing.set_defaults(handler=_cmd_kg_ingest)

    register_kg_admin_commands(kg_sub)


def _cmd_kg_status(_args: argparse.Namespace) -> int:
    return _emit(curator_status())


def _cmd_kg_query(args: argparse.Namespace) -> int:
    return _emit(query_unified_knowledge(args.query, limit=args.limit, opscryer_base_url=args.opscryer_url))


def _cmd_kg_ask(args: argparse.Namespace) -> int:
    from omnibus_engine.mcp.server import resolve_tier_overrides

    overrides_summary: dict[str, Any] | None = None
    q_low = str(args.question or "").lower()
    if args.workspace or any(kw in q_low for kw in ("override", "precedence", "locked", "skill", "policy", "floor")):
        try:
            overrides_summary = resolve_tier_overrides(workspace=args.workspace)
        except Exception:
            overrides_summary = None
    return _emit(
        ask_unified_knowledge(
            args.question,
            limit=args.limit,
            opscryer_base_url=args.opscryer_url,
            overrides_summary=overrides_summary,
        )
    )


def _cmd_kg_relations(args: argparse.Namespace) -> int:
    import webbrowser

    payload = traverse_relations(
        args.node,
        depth=args.depth,
        direction=args.direction,
        relation=args.relation,
        limit=args.limit,
        opscryer_base_url=args.opscryer_url,
    )
    if args.open and payload.get("opscryer_url"):
        webbrowser.open(str(payload["opscryer_url"]))
        payload["opened_in_browser"] = True
    _emit(payload)
    return 0 if payload.get("found") else 2


def _cmd_kg_link(args: argparse.Namespace) -> int:
    import webbrowser

    node_id = str(args.node or "").strip()
    resolved_label = ""
    if node_id:
        rel = traverse_relations(node_id, depth=1, opscryer_base_url=args.opscryer_url)
        if rel.get("found") and isinstance(rel.get("focus"), dict):
            node_id = str(rel["focus"]["id"])
            resolved_label = str(rel["focus"].get("label") or node_id)
    url = build_opscryer_deep_link(
        node_id,
        base_url=args.opscryer_url,
        view=args.view,
        depth=args.depth,
        relation=args.relation,
        path_to=args.path_to,
    )
    if args.open:
        webbrowser.open(url)
    return _emit({"node_id": node_id, "label": resolved_label, "view": args.view, "depth": args.depth, "opscryer_url": url})


def _parse_control_plane_links(raw_links: list[str]) -> list[dict[str, str]]:
    parsed: list[dict[str, str]] = []
    for item in raw_links:
        text = str(item or "").strip()
        if "=" not in text:
            continue
        left, raw_url = text.split("=", 1)
        clean_url, warn = _sanitize_primary_url(raw_url)
        if warn or not clean_url:
            raise ValueError(f"Invalid --link URL '{raw_url}': {warn or 'must be http(s)'}")
        if "|" in left:
            label, system = left.split("|", 1)
        else:
            label, system = left, "web"
        parsed.append({"label": label.strip() or clean_url, "url": clean_url, "system": system.strip() or "web"})
    return parsed


def _cmd_kg_add_node(args: argparse.Namespace) -> int:
    explicit = Path(args.file) if args.file else None
    node: dict[str, Any] = {
        "id": args.id,
        "label": args.label or args.id,
        "kind": args.kind,
        "summary": args.summary,
    }
    if getattr(args, "domain", None):
        node["domain"] = str(args.domain).strip()
    raw_url = str(getattr(args, "url", "") or "").strip()
    if raw_url:
        clean_url, warn = _sanitize_primary_url(raw_url)
        if warn or not clean_url:
            _emit({"ok": False, "error": f"Invalid --url: {warn or 'must be http(s)'}"})
            return 2
        node["primary_url"] = clean_url
    raw_links = list(getattr(args, "link", None) or [])
    if raw_links:
        try:
            cp_links = _parse_control_plane_links(raw_links)
        except ValueError as exc:
            _emit({"ok": False, "error": str(exc)})
            return 2
        if cp_links:
            node["control_plane_urls"] = cp_links
    raw_tags = str(getattr(args, "tags", "") or "").strip()
    if raw_tags:
        node["tags"] = sorted({t.strip().lower() for t in raw_tags.split(",") if t.strip()})
    if getattr(args, "queue", False):
        from omnibus_engine.kg.write_queue import enqueue_kg_write

        qfile = Path(args.queue_file) if getattr(args, "queue_file", None) else None
        return _emit(enqueue_kg_write(
            "add-node", {**node, "tier": args.tier},
            rationale=args.rationale, proposed_by=args.proposed_by, queue_path=qfile,
        ))
    if explicit is None and str(args.tier).strip().lower() in ("company", "group"):
        from omnibus_engine.api.central_sync import CentralSyncError
        from omnibus_engine.kg.central_mode import central_upsert_node, load_central_mode_settings
        from omnibus_engine.security.mls_lattice import SecurityLabel

        central_cfg = load_central_mode_settings()
        if central_cfg is not None:
            comps = frozenset(c.strip().lower() for c in str(getattr(args, "compartments", "") or "").split(",") if c.strip())
            cls_label = SecurityLabel(int(args.rank), comps) if getattr(args, "rank", None) is not None else None
            attrs = {k: v for k, v in node.items() if k != "id"}
            try:
                return _emit(central_upsert_node(central_cfg, node_id=args.id, tier=args.tier, attrs=attrs, classification=cls_label))
            except (CentralSyncError, ValueError, PermissionError) as exc:
                import sys

                print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
                return 2
    return _emit(upsert_curated_node(node, tier=args.tier, explicit_path=explicit, **extract_mr_kwargs(args)))


def _cmd_kg_add_edge(args: argparse.Namespace) -> int:
    if getattr(args, "queue", False):
        from omnibus_engine.kg.write_queue import enqueue_kg_write

        qfile = Path(args.queue_file) if getattr(args, "queue_file", None) else None
        return _emit(enqueue_kg_write(
            "add-edge", {"tier": args.tier, "source": args.source, "target": args.target, "relation": args.relation},
            rationale=args.rationale, proposed_by=args.proposed_by, queue_path=qfile,
        ))
    explicit = Path(args.file) if args.file else None
    if explicit is None and str(args.tier).strip().lower() in ("company", "group"):
        from omnibus_engine.api.central_sync import CentralSyncError
        from omnibus_engine.kg.central_mode import central_add_edge, load_central_mode_settings

        central_cfg = load_central_mode_settings()
        if central_cfg is not None:
            try:
                return _emit(central_add_edge(central_cfg, source=args.source, target=args.target, relation=args.relation))
            except (CentralSyncError, ValueError, PermissionError) as exc:
                import sys

                print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
                return 2
    return _emit(add_curated_edge(args.source, args.target, args.relation, tier=args.tier, explicit_path=explicit, **extract_mr_kwargs(args)))


def _cmd_kg_remove_node(args: argparse.Namespace) -> int:
    if getattr(args, "queue", False):
        from omnibus_engine.kg.write_queue import enqueue_kg_write

        qfile = Path(args.queue_file) if getattr(args, "queue_file", None) else None
        return _emit(enqueue_kg_write(
            "remove-node", {"tier": args.tier, "id": args.id},
            rationale=args.rationale, proposed_by=args.proposed_by, queue_path=qfile,
        ))
    explicit = Path(args.file) if args.file else None
    if explicit is None and str(args.tier).strip().lower() in ("company", "group"):
        from omnibus_engine.api.central_sync import CentralSyncError
        from omnibus_engine.kg.central_mode import central_remove_node, load_central_mode_settings

        central_cfg = load_central_mode_settings()
        if central_cfg is not None:
            try:
                return _emit(central_remove_node(central_cfg, node_id=args.id))
            except (CentralSyncError, ValueError, PermissionError) as exc:
                import sys

                print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
                return 2
    return _emit(remove_curated_node(args.id, tier=args.tier, explicit_path=explicit, **extract_mr_kwargs(args)))


def _cmd_kg_observe(args: argparse.Namespace) -> int:
    if getattr(args, "queue", False):
        from omnibus_engine.kg.write_queue import enqueue_kg_write

        qfile = Path(args.queue_file) if getattr(args, "queue_file", None) else None
        return _emit(enqueue_kg_write(
            "observe", {"tier": args.tier, "subject": args.subject, "symptom": args.symptom, "resolution": args.resolution},
            rationale=args.rationale, proposed_by=args.proposed_by, queue_path=qfile,
        ))
    explicit = Path(args.file) if args.file else None
    return _emit(
        record_jev_observation(
            subject_id=args.subject,
            symptom=args.symptom,
            resolution=args.resolution,
            tier=args.tier,
            explicit_path=explicit,
        )
    )


def _cmd_kg_validate(_args: argparse.Namespace) -> int:
    report = validate_all_tiers()
    _emit(report)
    return 0 if report["ok"] else 1


def _cmd_kg_backstage(args: argparse.Namespace) -> int:
    unified = query_unified_knowledge("", limit=1000)
    graph = {"nodes": unified["matched_nodes"], "edges": unified["matched_edges"]}
    if args.format == "yaml":
        print(dump_backstage_yaml(graph, namespace=args.namespace), end="")
        return 0
    return _emit({"entities": export_backstage_entities(graph, namespace=args.namespace)})


def _cmd_kg_harvest_obsidian(args: argparse.Namespace) -> int:
    import hashlib
    import time

    exclude_dirs: frozenset[str] = DEFAULT_OBSIDIAN_EXCLUDE_DIRS
    if args.exclude:
        extra = {part.strip() for part in str(args.exclude).split(",") if part.strip()}
        exclude_dirs = exclude_dirs | extra
    started = time.perf_counter()
    try:
        payload = harvest_obsidian_vault(Path(args.vault), exclude_dirs=exclude_dirs)
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True, ensure_ascii=False))
        return 2

    all_nodes = payload.get("nodes", [])
    note_nodes = [n for n in all_nodes if str(n.get("id") or "").startswith("obsidian-note:")]
    redacted = sum(1 for n in note_nodes if "[REDACTED" in str(n.get("summary") or ""))
    receipt: dict[str, Any] = {
        "ok": True,
        "vault": payload["vault"],
        "tier": "personal",
        "notes_indexed": len(note_nodes),
        "node_count": payload["node_count"],
        "edge_count": payload["edge_count"],
        "secrets_redacted": redacted,
        "graph_revision": payload["graph_revision"],
    }
    if payload["warnings"]:
        receipt["warnings"] = payload["warnings"]
    if args.output:
        out_path = Path(args.output)
        write_json_atomic(out_path, payload)
        receipt["output_path"] = str(out_path)
    elif not bool(getattr(args, "no_persist", False)):
        saved = merge_obsidian_harvest(payload)
        remember_obsidian_vault(args.vault)
        receipt["persisted_to"] = saved["path"]
        receipt["personal_graph_revision"] = saved["graph_revision"]
        vault_hash = hashlib.sha256(str(Path(args.vault).resolve()).encode("utf-8")).hexdigest()[:12]
        MetricsLedger().record(
            "obsidian_harvest",
            vault_hash=vault_hash,
            notes_indexed=len(note_nodes),
            edges_indexed=len(payload.get("edges", [])),
            secrets_redacted=redacted,
            latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )
    return _emit(receipt)


def _cmd_kg_vaults(_args: argparse.Namespace) -> int:
    vaults = discover_obsidian_vaults()
    return _emit({"count": len(vaults), "vaults": vaults})


def _cmd_kg_writers(_args: argparse.Namespace) -> int:
    from omnibus_engine.kg.writer_adapters import list_writer_adapters

    adapters = list_writer_adapters()
    return _emit({"count": len(adapters), "adapters": adapters})


def _cmd_kg_ingest(args: argparse.Namespace) -> int:
    from omnibus_engine.kg.writer_adapters import WriteRequest, ingest_knowledge

    tags = tuple(t.strip() for t in str(args.tags or "").split(",") if t.strip())
    links = tuple(lk.strip() for lk in str(args.links or "").split(",") if lk.strip())
    compartments = tuple(c.strip() for c in str(args.compartments or "").split(",") if c.strip())
    from_text = str(getattr(args, "from_text", "") or "").strip()
    if from_text:
        from omnibus_engine.workflows.local_kg_ingest import ingest_from_text

        try:
            res = ingest_from_text(
                from_text,
                title=args.title,
                content=args.content,
                summary=args.summary,
                level=args.level,
                adapter=args.adapter,
                kind=args.kind if args.kind != "note" else "",
                domain=args.domain,
                tags=tags,
                links=links,
                primary_url=args.url,
                symptom=args.symptom,
                resolution=args.resolution,
                workspace=args.workspace,
                vault=args.vault,
                docs_path=args.docs_path,
                source_id=args.source_id,
                subfolder=args.subfolder,
                mls_rank=int(args.rank or 0),
                compartments=compartments,
                rationale=args.rationale,
                proposed_by=args.proposed_by,
                auto_sync=not bool(args.no_sync),
                auto_link=not bool(args.no_link),
                dry_run=bool(args.dry_run),
                local_llm_url=str(getattr(args, "local_llm_url", "") or "").strip() or None,
                local_llm_model=str(getattr(args, "local_llm_model", "") or "").strip() or None,
            )
        except (FileNotFoundError, NotADirectoryError, PermissionError, ValueError) as exc:
            _emit({"ok": False, "error": str(exc)})
            return 2
        _emit(res)
        return 0 if res.get("ok") else 1
    if not str(args.title or "").strip():
        _emit({"ok": False, "error": "Either --title or --from-text is required."})
        return 2
    req = WriteRequest(
        title=args.title,
        content=args.content,
        summary=args.summary,
        level=args.level,
        adapter=args.adapter,
        kind=args.kind,
        domain=args.domain,
        id=args.id,
        tags=tags,
        links=links,
        primary_url=args.url,
        symptom=args.symptom,
        resolution=args.resolution,
        workspace=args.workspace,
        vault=args.vault,
        docs_path=args.docs_path,
        source_id=args.source_id,
        subfolder=args.subfolder,
        mls_rank=int(args.rank or 0),
        compartments=compartments,
        rationale=args.rationale,
        proposed_by=args.proposed_by,
        auto_sync=not bool(args.no_sync),
        auto_link=not bool(args.no_link),
        dry_run=bool(args.dry_run),
    )
    try:
        res = ingest_knowledge(req)
    except (FileNotFoundError, NotADirectoryError, PermissionError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    _emit(res)
    return 0 if res.get("ok") else 1
