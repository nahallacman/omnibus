# SPDX-License-Identifier: Apache-2.0
"""Central Omnibus sync server, AEAD client sync/query/cache-status, and FastAPI ASGI commands."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import ssl
import sys
from typing import Any

from omnibus_engine.api.app import serve_api
from omnibus_engine.api.central_server import build_central_server
from omnibus_engine.api.central_sync import (
    CACHE_MANIFEST_FILE,
    CentralOIDCVerifier,
    CentralSyncClient,
    CentralSyncError,
    CentralSyncService,
    DEFAULT_TOKEN_ENV,
    FileGraphStore,
    LEASE_SECRET_ENV,
    LEGACY_LEASE_SECRET_ENV,
    load_aead_local_cache,
    load_central_policy,
    search_central_graph,
    split_central_slice,
    sync_aead_local_cache,
)
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.kg.central_mode import (
    load_central_mode_settings,
    resolve_id_token,
    resolve_local_cache_key,
)
from omnibus_engine.store.factory import create_store
from omnibus_engine.workflows.bootstrap import login_to_central, logout_from_central


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _add_client_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", default="", help="Central Omnibus base URL.")
    parser.add_argument("--token-env", default=DEFAULT_TOKEN_ENV)
    parser.add_argument("--token-file", default="")
    parser.add_argument("--ca-file", default="")
    parser.add_argument("--allow-insecure-http", action="store_true")


def register_central_commands(subparsers: Any) -> None:
    p_cen = subparsers.add_parser("central", help="Central Omnibus MLS sync server, AEAD client cache, and FastAPI server.")
    cen_sub = p_cen.add_subparsers(dest="central_action", required=True)

    p_cfg = cen_sub.add_parser("config", help="Print effective Omnibus policy & backend config.")
    p_cfg.set_defaults(handler=_cmd_central_config)

    p_slice = cen_sub.add_parser("slice", help="Inspect MLS-filtered KG slice from store.")
    p_slice.add_argument("--rank", type=int, default=0)
    p_slice.add_argument("--tier", default=None)
    p_slice.set_defaults(handler=_cmd_central_slice)

    p_serve = cen_sub.add_parser("serve", help="Run Central MLS Sync server (--graph/--policy) or FastAPI ASGI server.")
    p_serve.add_argument("--graph", default="", help="Path to authoritative knowledge graph JSON (MLS sync server mode).")
    p_serve.add_argument("--policy", default="", help="Path to central policy JSON (OIDC + MLS group mappings).")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8091)
    p_serve.add_argument("--workers", type=int, default=1)
    p_serve.add_argument("--tls-cert", default="")
    p_serve.add_argument("--tls-key", default="")
    p_serve.add_argument("--allow-insecure-http", action="store_true")
    p_serve.set_defaults(handler=_cmd_central_serve)

    p_sync = cen_sub.add_parser("sync", help="Pull caller's MLS-filtered slice into the AEAD-encrypted local cache.")
    _add_client_flags(p_sync)
    p_sync.add_argument("--cache-dir", default="")
    p_sync.add_argument("--machine-id", default="")
    p_sync.add_argument("--agent-id", default="omnibus-client")
    p_sync.set_defaults(handler=_cmd_central_sync)

    p_q = cen_sub.add_parser("query", help="Search the encrypted local cache (plus optional --live stream-only nodes).")
    p_q.add_argument("text")
    _add_client_flags(p_q)
    p_q.add_argument("--cache-dir", default="")
    p_q.add_argument("--limit", type=int, default=20)
    p_q.add_argument("--live", action="store_true")
    p_q.add_argument("--machine-id", default="")
    p_q.set_defaults(handler=_cmd_central_query)

    p_st = cen_sub.add_parser("cache-status", help="Show local cache manifest metadata (zero node content).")
    p_st.add_argument("--cache-dir", default="")
    p_st.set_defaults(handler=_cmd_central_cache_status)

    p_li = cen_sub.add_parser("login", help="Log in via OIDC device flow and sync initial filtered slice.")
    p_li.add_argument("--url", default="")
    p_li.add_argument("--issuer", default="")
    p_li.add_argument("--client-id", default="")
    p_li.add_argument("--ca-file", default="")
    p_li.add_argument("--allow-insecure-http", action="store_true")
    p_li.add_argument("--login-hint", default="")
    p_li.add_argument("--no-browser", action="store_true")
    p_li.set_defaults(handler=_cmd_central_login)

    p_lo = cen_sub.add_parser("logout", help="Clear stored OIDC session and local encrypted cache.")
    p_lo.add_argument("--keep-cache", action="store_true")
    p_lo.set_defaults(handler=_cmd_central_logout)


def _cmd_central_config(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(OmnibusAPIService(store).central_config())
    finally:
        store.close()


def _cmd_central_slice(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(OmnibusAPIService(store).central_get_slice(rank=args.rank, tier=args.tier))
    finally:
        store.close()


def _cmd_central_serve(args: argparse.Namespace) -> int:
    if args.graph and args.policy:
        secret = (
            os.environ.get(LEASE_SECRET_ENV) or os.environ.get(LEGACY_LEASE_SECRET_ENV) or ""
        ).encode("utf-8")
        policy = load_central_policy(Path(args.policy))
        verifier = CentralOIDCVerifier(
            policy.issuer,
            policy.audience,
            jwks_uri=policy.jwks_uri,
            allow_insecure_http=policy.allow_insecure_http,
        )
        service = CentralSyncService(policy, verifier, secret, FileGraphStore(Path(args.graph)))
        httpd = build_central_server(
            service,
            host=args.host,
            port=args.port,
            tls_cert=args.tls_cert or None,
            tls_key=args.tls_key or None,
            allow_insecure_http=bool(args.allow_insecure_http),
        )
        scheme = "https" if args.tls_cert else "http"
        print(f"Central Omnibus serving filtered slices on {scheme}://{args.host}:{args.port}", flush=True)
        httpd.serve_forever()
        return 0
    serve_api(host=args.host, port=args.port, workers=args.workers, dsn_or_dir=args.dsn)
    return 0


def _resolve_client_args(args: argparse.Namespace) -> tuple[Any, str, Path, str, str, bool, str]:
    cfg = load_central_mode_settings()
    url = str(getattr(args, "url", "") or (cfg.url if cfg else "")).strip()
    ca_file = str(getattr(args, "ca_file", "") or (cfg.ca_file if cfg else "")).strip()
    allow_http = bool(getattr(args, "allow_insecure_http", False) or (cfg.allow_insecure_http if cfg else False))
    cache_raw = str(getattr(args, "cache_dir", "") or (str(cfg.cache_dir) if cfg else "")).strip()
    cache_dir = Path(cache_raw) if cache_raw else Path()
    machine_id = str(getattr(args, "machine_id", "") or (cfg.machine_id if cfg else "workstation")).strip()
    if getattr(args, "token_file", ""):
        token = Path(args.token_file).read_text(encoding="utf-8").strip()
    else:
        token = os.environ.get(getattr(args, "token_env", DEFAULT_TOKEN_ENV), "").strip()
        if not token and cfg is not None:
            token = resolve_id_token(cfg)
    return cfg, url, cache_dir, ca_file, machine_id, allow_http, token


def _cmd_central_sync(args: argparse.Namespace) -> int:
    try:
        cfg, url, cache_dir, ca_file, machine_id, allow_http, token = _resolve_client_args(args)
        if not url or not str(cache_dir):
            raise ValueError("--url and --cache-dir are required unless initialized via `omnibus init --url ...`")
        ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
        client = CentralSyncClient(url, token, ssl_context=ctx, allow_insecure_http=allow_http)
        res = sync_aead_local_cache(
            client,
            cache_dir,
            resolve_local_cache_key(cfg),
            machine_id=machine_id,
            agent_id=args.agent_id,
        )
        return _emit(res["manifest"])
    except (CentralSyncError, ValueError, OSError, PermissionError, RuntimeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


def _cmd_central_query(args: argparse.Namespace) -> int:
    try:
        cfg, url, cache_dir, ca_file, machine_id, allow_http, token = _resolve_client_args(args)
        if not str(cache_dir):
            raise ValueError("--cache-dir is required unless initialized via `omnibus init --url ...`")
        graph = load_aead_local_cache(cache_dir, resolve_local_cache_key(cfg))
        if args.live:
            if not url:
                raise ValueError("--url is required for --live.")
            ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
            client = CentralSyncClient(url, token, ssl_context=ctx, allow_insecure_http=allow_http)
            live = client.fetch_slice(client.request_lease(machine_id=machine_id))
            _, stream_only = split_central_slice(live)
            graph = {"nodes": {**graph.get("nodes", {}), **stream_only["nodes"]}}
        return _emit(search_central_graph(graph, args.text, args.limit))
    except (CentralSyncError, ValueError, OSError, PermissionError, RuntimeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


def _cmd_central_cache_status(args: argparse.Namespace) -> int:
    cfg = load_central_mode_settings()
    cache_raw = str(args.cache_dir or (str(cfg.cache_dir) if cfg else "")).strip()
    if not cache_raw:
        print(json.dumps({"error": "--cache-dir is required"}), file=sys.stderr)
        return 2
    manifest_path = Path(cache_raw) / CACHE_MANIFEST_FILE
    if not manifest_path.is_file():
        _emit({"synced": False})
        return 1
    print(manifest_path.read_text(encoding="utf-8"), end="")
    return 0


def _cmd_central_login(args: argparse.Namespace) -> int:
    return _emit(
        login_to_central(
            central_url=args.url,
            issuer=args.issuer,
            client_id=args.client_id,
            ca_file=args.ca_file,
            allow_insecure_http=bool(args.allow_insecure_http),
            open_browser=not bool(args.no_browser),
            login_hint=args.login_hint,
        )
    )


def _cmd_central_logout(args: argparse.Namespace) -> int:
    return _emit(logout_from_central(purge_cache=not bool(args.keep_cache)))
