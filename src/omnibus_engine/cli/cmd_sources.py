# SPDX-License-Identifier: Apache-2.0
"""Multi-source harvester CLI commands (``omnibus sources types|list|add|remove|sync``)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from omnibus_engine.harvesters.sources import (
    list_harvester_types,
    load_sources_registry,
    register_source,
    remove_source,
    summarize_indexed_corpus,
    sync_sources,
)


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_sources_commands(subparsers: Any) -> None:
    p_src = subparsers.add_parser(
        "sources",
        help="Manage extensible multi-source harvesters (4-layer Git repos, Obsidian, K8s, GitLab, plugins).",
    )
    src_sub = p_src.add_subparsers(dest="sources_action", required=True)

    p_types = src_sub.add_parser("types", help="List built-in and entry-point extensible harvester plugin types.")
    p_types.set_defaults(handler=_cmd_sources_types)

    p_list = src_sub.add_parser("list", help="List registered sources and aggregate raw corpus bytes indexed.")
    p_list.set_defaults(handler=_cmd_sources_list)

    p_add = src_sub.add_parser("add", help="Register or update a data source (no plaintext secrets stored).")
    p_add.add_argument("--id", required=True, help="Unique source slug (e.g. work-4layer-git, my-obsidian).")
    p_add.add_argument("--type", required=True, dest="source_type", help="Harvester plugin ID (see `omnibus sources types`).")
    p_add.add_argument("--tier", default=None, choices=("company", "group", "personal"), help="Default target tier.")
    p_add.add_argument("--path", default=None, help="Local directory/repo/vault path (for git_repo, obsidian_vault, markdown_docs).")
    p_add.add_argument("--company", default=None, help="Company layer Git repo path (for git_layers).")
    p_add.add_argument("--group", default=None, help="Group/team layer Git repo path (for git_layers).")
    p_add.add_argument("--personal", default=None, help="Personal layer Git repo path (for git_layers).")
    p_add.add_argument("--project", default=None, help="Project .ai/ repo path (for git_layers).")
    p_add.add_argument("--url", default=None, help="Remote API base URL (for gitlab_direct, kubernetes_live, etc.).")
    p_add.add_argument("--namespace", default=None, help="Kubernetes namespace (for kubernetes_live).")
    p_add.add_argument("--token-env", default=None, help="Environment variable name holding a read-only token.")
    p_add.add_argument("--config-json", default=None, help="Optional extra JSON object merged into source config.")
    p_add.add_argument("--disabled", action="store_true", help="Register the source in disabled state.")
    p_add.set_defaults(handler=_cmd_sources_add)

    p_rm = src_sub.add_parser("remove", help="Remove a registered source by ID.")
    p_rm.add_argument("--id", required=True, help="Source ID to remove.")
    p_rm.set_defaults(handler=_cmd_sources_remove)

    p_sync = src_sub.add_parser("sync", help="Run Zero-AI harvest across one or all enabled sources.")
    p_sync.add_argument("--id", default=None, help="Optional single source ID to sync (defaults to all enabled).")
    p_sync.add_argument("--if-changed", action="store_true", help="Only re-sync sources whose fingerprint changed since last run.")
    p_sync.set_defaults(handler=_cmd_sources_sync)

    p_watch = src_sub.add_parser("watch", help="Continuously sync changed sources using Zero-LLM fingerprint polling.")
    p_watch.add_argument("--id", default=None, help="Optional single source ID to watch.")
    p_watch.add_argument("--interval", type=float, default=120.0, help="Polling interval in seconds (default: 120).")
    p_watch.add_argument("--once", action="store_true", help="Run a single fingerprint-gated tick and exit.")
    p_watch.set_defaults(handler=_cmd_sources_watch)


def _cmd_sources_types(_args: argparse.Namespace) -> int:
    types = list_harvester_types()
    return _emit({"count": len(types), "types": types})


def _cmd_sources_list(_args: argparse.Namespace) -> int:
    reg = load_sources_registry()
    corpus = summarize_indexed_corpus()
    return _emit({**reg, "corpus": corpus})


def _cmd_sources_add(args: argparse.Namespace) -> int:
    cfg: dict[str, Any] = {}
    if args.config_json:
        parsed = json.loads(str(args.config_json))
        if not isinstance(parsed, dict):
            raise ValueError("--config-json must be a JSON object.")
        cfg.update(parsed)

    stype = str(args.source_type).strip().lower()
    if args.path:
        if stype == "obsidian_vault":
            cfg["vault"] = str(Path(args.path))
        else:
            cfg["path"] = str(Path(args.path))
    for layer_key in ("company", "group", "personal", "project"):
        val = getattr(args, layer_key, None)
        if val:
            cfg[layer_key] = str(Path(val))
    if args.url:
        if stype == "kubernetes_live":
            cfg["k8s_api_server"] = str(args.url).strip()
        elif stype in {"gitlab_direct", "backstage_gitlab"}:
            cfg["gitlab_url"] = str(args.url).strip()
        else:
            cfg["url"] = str(args.url).strip()
    if args.namespace:
        cfg["k8s_namespace"] = str(args.namespace).strip()
    if args.token_env:
        cfg["token_env"] = str(args.token_env).strip()

    try:
        res = register_source(
            source_id=args.id,
            source_type=stype,
            config=cfg,
            tier=args.tier,
            enabled=not bool(args.disabled),
        )
    except ValueError as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    return _emit(res)


def _cmd_sources_remove(args: argparse.Namespace) -> int:
    return _emit(remove_source(args.id))


def _cmd_sources_sync(args: argparse.Namespace) -> int:
    try:
        if bool(getattr(args, "if_changed", False)):
            from omnibus_engine.harvesters.continuous_sync import sync_sources_if_changed

            res = sync_sources_if_changed(source_id=args.id)
        else:
            res = sync_sources(source_id=args.id)
    except (KeyError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    _emit(res)
    return 0 if res.get("ok") else 1


def _cmd_sources_watch(args: argparse.Namespace) -> int:
    from omnibus_engine.harvesters.continuous_sync import watch_sources

    max_ticks = 1 if bool(args.once) else None
    try:
        reports = watch_sources(interval_seconds=float(args.interval), max_ticks=max_ticks, source_id=args.id)
    except (KeyError, ValueError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2
    payload = reports[0] if max_ticks == 1 else {"ok": all(r.get("ok") for r in reports), "ticks": len(reports), "reports": reports}
    _emit(payload)
    return 0 if payload.get("ok") else 1
