# SPDX-License-Identifier: Apache-2.0
"""Operations CLI commands delegating to Meshworks v2, Zero-AI Ask, and NPU probe."""

from __future__ import annotations

import argparse
import json
from typing import Any

from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.integrations import meshworks_client
from omnibus_engine.integrations.npu_probe import probe_local_accelerators
from omnibus_engine.integrations.task_cast import dispatch_task_cast
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.skills.predump import DEFAULT_CAST_MODELS_PATH
from omnibus_engine.store.factory import create_store
from omnibus_engine.workflows.wave_watcher import evaluate_wave_capacity


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_ops_commands(subparsers: Any) -> None:
    p_ops = subparsers.add_parser("ops", help="Model casting, System 1 triage, golf, ask, and accelerator probes.")
    ops_sub = p_ops.add_subparsers(dest="ops_action", required=True)

    p_cast = ops_sub.add_parser("cast", help="Build a safe MLS-clamped Meshworks v2 task cast envelope.")
    p_cast.add_argument("--target", required=True)
    p_cast.add_argument("--prompt", required=True)
    p_cast.add_argument("--tier", default=None)
    p_cast.add_argument("--rank", type=int, default=0)
    p_cast.set_defaults(handler=_cmd_ops_cast)

    p_models = ops_sub.add_parser("models", help="List v2 Meshworks cast model profiles.")
    p_models.set_defaults(handler=_cmd_ops_models)

    p_triage = ops_sub.add_parser("triage", help="Run System 1 incident triage via meshworks.triage.")
    p_triage.add_argument("--incident", required=True)
    p_triage.set_defaults(handler=_cmd_ops_triage)

    p_golf = ops_sub.add_parser("golf", help="Run the Meshworks operational golf benchmark.")
    p_golf.set_defaults(handler=_cmd_ops_golf)

    p_npu = ops_sub.add_parser("probe-npu", help="Probe host CPU/NPU capability and recommended local tier.")
    p_npu.set_defaults(handler=_cmd_ops_probe_npu)

    p_ask = ops_sub.add_parser("ask", help="Run Zero-AI Knowledge Graph Q&A.")
    p_ask.add_argument("question")
    p_ask.add_argument("--limit", type=int, default=8)
    p_ask.set_defaults(handler=_cmd_ops_ask)

    p_cap = ops_sub.add_parser("wave-capacity", help="Check runner pipeline & MR capacity before starting a wave.")
    p_cap.add_argument("--active-pipelines", type=int, default=0)
    p_cap.add_argument("--max-active-pipelines", type=int, default=3)
    p_cap.set_defaults(handler=_cmd_ops_wave_capacity)


def _cmd_ops_cast(args: argparse.Namespace) -> int:
    return _emit(
        dispatch_task_cast(
            target=args.target,
            prompt=args.prompt,
            tier=args.tier,
            security_label=SecurityLabel(args.rank),
            dry_run=True,
        )
    )


def _cmd_ops_models(_args: argparse.Namespace) -> int:
    cfg = DEFAULT_CAST_MODELS_PATH if DEFAULT_CAST_MODELS_PATH.is_file() else None
    return _emit({"models": meshworks_client.list_model_profiles(config_path=cfg)})


def _cmd_ops_triage(args: argparse.Namespace) -> int:
    return _emit(meshworks_client.resolve_incident_triage(args.incident))


def _cmd_ops_golf(_args: argparse.Namespace) -> int:
    return _emit(meshworks_client.run_golf_benchmark())


def _cmd_ops_probe_npu(_args: argparse.Namespace) -> int:
    return _emit(probe_local_accelerators())


def _cmd_ops_ask(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(OmnibusAPIService(store).ask(args.question, limit=args.limit))
    finally:
        store.close()


def _cmd_ops_wave_capacity(args: argparse.Namespace) -> int:
    store = create_store(args.dsn)
    try:
        return _emit(
            evaluate_wave_capacity(
                store,
                active_pipelines=args.active_pipelines,
                max_active_pipelines=args.max_active_pipelines,
            )
        )
    finally:
        store.close()
