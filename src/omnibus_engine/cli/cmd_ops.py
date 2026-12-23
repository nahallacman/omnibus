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
from omnibus_engine.mcp.metrics import MetricsLedger, resolve_metrics_path
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.skills.predump import DEFAULT_CAST_MODELS_PATH
from omnibus_engine.store.factory import create_store
from omnibus_engine.workflows.decision_cascade import LocalSemanticDecisionCache, VALID_TARGET_TIERS, decide_task_route
from omnibus_engine.workflows.local_action_router import ALLOWED_ACTION_IDS, MUTATING_ACTION_IDS, route_local_action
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

    # Top-level air-gapped System-1 local action router CLI (`omnibus route "..."`)
    p_route = subparsers.add_parser(
        "route",
        help="Air-gapped System-1 (Jev + loopback local LLM) allowlisted action router (0 cloud tokens).",
    )
    p_route.add_argument("request", nargs="?", default="", help="Natural-language routine task to route locally.")
    p_route.add_argument("--list-actions", action="store_true", help="Print the hardcoded safe action allowlist.")
    p_route.add_argument("--repo", default=None, help="Target Git repository directory.")
    p_route.add_argument("--allowed-repo", action="append", default=[], help="Allowed repository root (repeatable).")
    p_route.add_argument("--execute", action="store_true", help="Permit executing safe mutating actions like git_pull_ff.")
    p_route.add_argument("--dry-run", action="store_true", help="Preview routed action without executing.")
    p_route.add_argument("--local-llm-url", default=None, help="Loopback Ollama/llama-server URL (http://127.0.0.1:11434).")
    p_route.add_argument("--local-llm-model", default=None, help="Local small model name (default: phi4-mini:3.8b).")
    p_route.add_argument("--no-local-llm", action="store_true", help="Disable Stage-1 local LLM (Stage-0 Jev zero-LLM only).")
    p_route.add_argument("--project-id", default=None, help="Optional CI project slug/ID.")
    p_route.add_argument("--branch", default=None, help="Optional CI branch/ref.")
    p_route.add_argument("--log-file", default=None, help="Optional local CI failure log file to summarize.")
    p_route.set_defaults(handler=_cmd_route)

    # Top-level Tier-0 multi-layer decision cascade CLI (`omnibus decide "..."`)
    p_dec = subparsers.add_parser(
        "decide",
        help="Classify a task across Tier-0 layers (0A governance/MLS -> 0B tree/KG -> 0C cache -> optional 0D local LLM).",
    )
    p_dec.add_argument("request", help="Task or operational request to classify.")
    p_dec.add_argument("--rank", type=int, default=0, help="Task data sensitivity rank (>=30 clamps strictly to local tiers).")
    p_dec.add_argument("--harness-pref", choices=("auto", "awl", "omp", "agy"), default="auto")
    p_dec.add_argument("--cache-path", default=None, help="Optional semantic exemplar cache JSON file.")
    p_dec.add_argument("--no-cache", action="store_true", help="Skip Layer 0C semantic exemplar cache.")
    p_dec.add_argument("--local-llm-url", default=None, help="Optional loopback local classifier endpoint.")
    p_dec.add_argument("--local-llm-model", default=None, help="Optional local classifier model name.")
    p_dec.add_argument("--no-local-llm", action="store_true", help="Skip Layer 0D local classifier.")
    p_dec.add_argument("--record-tier", choices=VALID_TARGET_TIERS, default=None, help="Record this request as a cache exemplar for the given tier.")
    p_dec.set_defaults(handler=_cmd_decide)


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


def _cmd_route(args: argparse.Namespace) -> int:
    if args.list_actions:
        return _emit({
            "allowed_actions": list(ALLOWED_ACTION_IDS),
            "mutating_actions": sorted(MUTATING_ACTION_IDS),
        })
    result = route_local_action(
        args.request,
        repo_path=args.repo,
        allowed_repos=args.allowed_repo or None,
        allow_mutating=bool(args.execute),
        dry_run=bool(args.dry_run),
        enable_local_llm=not bool(args.no_local_llm),
        local_llm_url=args.local_llm_url,
        local_llm_model=args.local_llm_model,
        project_id=args.project_id,
        branch=args.branch,
        log_file=args.log_file,
    )
    saved_toks = int(result.get("estimated_cloud_tokens_saved", 0) or 0)
    if saved_toks > 0:
        try:
            MetricsLedger(resolve_metrics_path()).record(
                "cli_route",
                tool="omnibus_route_local",
                action_id=result.get("action_id"),
                ok=bool(result.get("ok")),
                latency_ms=float(result.get("latency_ms", 0.0)),
                raw_bytes=saved_toks * 4,
                payload_bytes=len(str(result.get("summary") or "").encode("utf-8")),
                bytes_avoided=saved_toks * 4,
            )
        except OSError:
            pass
    _emit(result)
    return 0 if result.get("ok") else 2


def _cmd_decide(args: argparse.Namespace) -> int:
    if args.record_tier:
        cache = LocalSemanticDecisionCache(cache_path=args.cache_path)
        entry = cache.record_exemplar(args.request, args.record_tier)
        return _emit({"recorded": True, "entry": entry})
    receipt = decide_task_route(
        args.request,
        mls_rank=args.rank,
        harness_pref=args.harness_pref,
        cache_path=args.cache_path,
        enable_cache=not bool(args.no_cache),
        enable_local_classifier=not bool(args.no_local_llm),
        local_llm_url=args.local_llm_url,
        local_llm_model=args.local_llm_model,
    )
    saved_toks = int(receipt.get("estimated_cloud_tokens_saved", 0) or 0)
    try:
        MetricsLedger(resolve_metrics_path()).record(
            "cli_decide",
            tool="omnibus_decide",
            ok=not bool(receipt.get("blocked")),
            blocked=bool(receipt.get("blocked")),
            layer_resolved=receipt.get("layer_resolved"),
            target_tier=receipt.get("target_tier"),
            recommended_harness=receipt.get("recommended_harness"),
            mls_clamped=bool(receipt.get("mls_clamped")),
            action_id=receipt.get("action_id"),
            llm_tokens_local=int(receipt.get("llm_tokens_local", 0) or 0),
            cloud_tokens_saved=saved_toks,
            latency_ms=float(receipt.get("latency_ms", 0.0)),
            raw_bytes=saved_toks * 4,
            payload_bytes=len(str(receipt.get("rationale") or "").encode("utf-8")),
            bytes_avoided=saved_toks * 4,
        )
    except OSError:
        pass
    _emit(receipt)
    return 2 if receipt.get("blocked") else 0
