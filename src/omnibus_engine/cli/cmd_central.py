# SPDX-License-Identifier: Apache-2.0
"""Omnibus sync & live ASGI server CLI commands."""

from __future__ import annotations

import argparse
import json
from typing import Any

from omnibus_engine.api.app import serve_api
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.store.factory import create_store


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_central_commands(subparsers: Any) -> None:
    p_cen = subparsers.add_parser("central", help="Omnibus sync inspection and FastAPI server.")
    cen_sub = p_cen.add_subparsers(dest="central_action", required=True)

    p_cfg = cen_sub.add_parser("config", help="Print effective Omnibus policy & backend config.")
    p_cfg.set_defaults(handler=_cmd_central_config)

    p_slice = cen_sub.add_parser("slice", help="Inspect MLS-filtered KG slice from store.")
    p_slice.add_argument("--rank", type=int, default=0)
    p_slice.add_argument("--tier", default=None)
    p_slice.set_defaults(handler=_cmd_central_slice)

    p_serve = cen_sub.add_parser("serve", help="Run the Omnibus v2 FastAPI ASGI server via Uvicorn.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8091)
    p_serve.add_argument("--workers", type=int, default=1)
    p_serve.set_defaults(handler=_cmd_central_serve)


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
    serve_api(host=args.host, port=args.port, workers=args.workers, dsn_or_dir=args.dsn)
    return 0
