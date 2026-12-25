# SPDX-License-Identifier: Apache-2.0
"""Thin optional adapter delegating execution, triage, golf, and slicing to ``meshworks`` v2."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
from typing import Any

_MW_SUBMODULES: dict[str, str] = {
    "mw_airgap": "meshworks.airgap",
    "mw_cast": "meshworks.cast",
    "mw_decision_cascade": "meshworks.decision_cascade",
    "mw_delegation_guard": "meshworks.delegation_guard",
    "mw_tree": "meshworks.decision_tree",
    "mw_golf": "meshworks.golf",
    "mw_graph": "meshworks.graph",
    "mw_local_executors": "meshworks.local_action_executors",
    "mw_local_router": "meshworks.local_action_router",
    "mw_npu_probe": "meshworks.npu_probe",
    "mw_slicer": "meshworks.graph_slicer",
    "mw_models": "meshworks.models",
    "mw_security": "meshworks.security",
    "mw_task_cast": "meshworks.task_cast",
    "mw_trainer": "meshworks.trainer",
    "mw_triage": "meshworks.triage",
    "mw_workflow": "meshworks.workflow",
}


class MeshworksNotInstalledError(ImportError):
    """Raised when an optional Meshworks capability is invoked without ``meshworks`` installed."""


def has_meshworks() -> bool:
    """Return True iff the optional-but-recommended ``meshworks`` package is importable."""
    try:
        return importlib.util.find_spec("meshworks") is not None
    except (ImportError, ValueError):
        return False


def has_meshworks_submodule(alias: str) -> bool:
    """Return True iff the named optional ``meshworks`` submodule is importable."""
    mod_name = _MW_SUBMODULES.get(alias)
    if not mod_name or not has_meshworks():
        return False
    try:
        return importlib.util.find_spec(mod_name) is not None
    except (ImportError, ValueError, ModuleNotFoundError):
        return False


def meshworks_status() -> dict[str, Any]:
    """Describe Meshworks availability and recommended installation command."""
    installed = has_meshworks()
    return {
        "installed": installed,
        "recommended": True,
        "required_for_core_mcp": False,
        "install_hint": (
            "pip install meshworks "
            "(optional companion package on PyPI; decoupled from core omnibus-engine)"
        ),
        "unlocked_capabilities": [
            "model_casting_and_mls_clamping",
            "system1_incident_triage",
            "operational_golf_benchmarks",
            "graph_prompt_slicing",
            "airgap_socket_trap",
            "tier0_decision_cascade",
            "local_action_routing",
            "hybrid_delegation_guard",
            "npu_accelerator_probe",
        ],
    }


def _require_submodule(alias: str, feature: str) -> Any:
    mod_name = _MW_SUBMODULES[alias]
    try:
        return importlib.import_module(mod_name)
    except ImportError as exc:
        raise MeshworksNotInstalledError(
            f"Optional companion package 'meshworks' (>=2.0) is recommended and required for {feature}. "
            "Core Omnibus MCP, hooks, harvesters, and Knowledge Graph features work standalone. "
            "Install the optional companion via `pip install meshworks` "
            "(see https://pypi.org/project/meshworks/ or https://github.com/nahallacman/meshworks/releases)."
        ) from exc


def __getattr__(name: str) -> Any:
    if name in _MW_SUBMODULES:
        return _require_submodule(name, f"'{_MW_SUBMODULES[name]}'")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def list_model_profiles(config_path: Path | None = None) -> list[dict[str, Any]]:
    """Return available v2 cast model profiles from ``meshworks.models``."""
    mw_models = _require_submodule("mw_models", "model profile listing")
    listing = mw_models.list_cast_model_profiles(models_config_path=config_path)
    return list(listing.get("tiers") or [])


def resolve_model_profile(
    tier: str | None = None,
    *,
    config_path: Path | None = None,
    classification_rank: int = 0,
    env_zone: str | None = None,
) -> dict[str, Any]:
    """Resolve a single model profile from ``meshworks.models`` with MLS clamping."""
    mw_models = _require_submodule("mw_models", "model profile resolution")
    return mw_models.resolve_cast_model_profile(
        model_tier=tier,
        models_config_path=config_path,
        classification_rank=classification_rank,
        env_zone=env_zone,
    )


def cast_task(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Build a Meshworks cast envelope."""
    return _require_submodule("mw_cast", "task casting").cast_task(*args, **kwargs)


def execute_cast(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Execute a Meshworks cast envelope."""
    return _require_submodule("mw_cast", "task cast execution").execute_cast(*args, **kwargs)


def spin_off_tasks(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Fan out a Meshworks spinoff batch."""
    return _require_submodule("mw_cast", "parallel task spinoff").spin_off_tasks(*args, **kwargs)


def resolve_incident_triage(
    query: str,
    *,
    enable_live_probes: bool = False,
    **kwargs: Any,
) -> dict[str, Any]:
    """Run deterministic System 1 / tiered incident triage via ``meshworks.triage``."""
    mw_triage = _require_submodule("mw_triage", "System 1 incident triage")
    return mw_triage.resolve_incident_triage(query, enable_live_probes=enable_live_probes, **kwargs)


def run_workflow(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Execute a Meshworks workflow definition."""
    return _require_submodule("mw_workflow", "workflow execution").run_workflow(*args, **kwargs)


def score_golf(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Score an operational turn using ``meshworks.golf``."""
    return _require_submodule("mw_golf", "operational golf scoring").score_golf(*args, **kwargs)


def run_golf_benchmark(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Run the built-in Meshworks operational golf benchmark."""
    return _require_submodule("mw_golf", "operational golf benchmark").run_operational_golf_course_benchmark(
        *args, **kwargs
    )


def build_graph_brief(*args: Any, **kwargs: Any) -> Any:
    """Slice a Knowledge Graph into a bounded prompt brief via ``meshworks.graph_slicer``."""
    return _require_submodule("mw_slicer", "graph prompt slicing").build_graph_brief(*args, **kwargs)


def get_node_slice(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Extract a bounded neighborhood around a node via ``meshworks.graph_slicer``."""
    return _require_submodule("mw_slicer", "graph node slicing").get_node_slice(*args, **kwargs)


def recommend_tier_for_archetype(*args: Any, **kwargs: Any) -> Any:
    """Recommend an optimal model tier via ``meshworks.trainer``."""
    return _require_submodule("mw_trainer", "tier recommendation").recommend_tier_for_archetype(*args, **kwargs)


def route_decision_tree(tree_doc: dict[str, Any], task_query: str, **kwargs: Any) -> dict[str, Any]:
    """Route a task through a pre-dumped decision tree via ``meshworks.decision_tree``."""
    mw_tree = _require_submodule("mw_tree", "decision-tree routing")
    return mw_tree.route_predumped_decision_tree(tree_doc, task_query=task_query, **kwargs)


def probe_local_accelerators(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Probe local NPU / GPU / CPU inference capabilities via ``meshworks.npu_probe``."""
    return _require_submodule("mw_npu_probe", "local accelerator probe").probe_local_accelerators(*args, **kwargs)


def select_safe_cast_tier(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Select an MLS-safe cast tier via ``meshworks.task_cast``."""
    return _require_submodule("mw_task_cast", "safe cast tier selection").select_safe_cast_tier(*args, **kwargs)


def dispatch_task_cast(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Build and optionally execute a cast envelope via ``meshworks.task_cast``."""
    return _require_submodule("mw_task_cast", "task cast dispatch").dispatch_task_cast(*args, **kwargs)


def decide_task_route(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Run the Tier-0 decision cascade via ``meshworks.decision_cascade``."""
    return _require_submodule("mw_decision_cascade", "Tier-0 decision cascade").decide_task_route(*args, **kwargs)


def route_local_action(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Route a local allowlisted operational action via ``meshworks.local_action_router``."""
    return _require_submodule("mw_local_router", "local action routing").route_local_action(*args, **kwargs)


def execute_allowlisted_action(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Execute one allowlisted local action via ``meshworks.local_action_executors``."""
    return _require_submodule("mw_local_executors", "allowlisted action execution").execute_allowlisted_action(
        *args, **kwargs
    )


def evaluate_pre_invocation(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Evaluate PreInvocation delegation guard via ``meshworks.delegation_guard``."""
    return _require_submodule("mw_delegation_guard", "delegation guard").evaluate_pre_invocation(*args, **kwargs)


def evaluate_delegation_pre_tool_use(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Evaluate PreToolUse delegation guard via ``meshworks.delegation_guard``."""
    return _require_submodule("mw_delegation_guard", "delegation guard").evaluate_delegation_pre_tool_use(
        *args, **kwargs
    )


def evaluate_delegation_post_tool_use(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Evaluate PostToolUse delegation guard via ``meshworks.delegation_guard``."""
    return _require_submodule("mw_delegation_guard", "delegation guard").evaluate_delegation_post_tool_use(
        *args, **kwargs
    )


def evaluate_stop(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Evaluate Stop delegation guard via ``meshworks.delegation_guard``."""
    return _require_submodule("mw_delegation_guard", "delegation guard").evaluate_stop(*args, **kwargs)


__all__ = [
    "MeshworksNotInstalledError",
    "build_graph_brief",
    "cast_task",
    "decide_task_route",
    "dispatch_task_cast",
    "evaluate_delegation_post_tool_use",
    "evaluate_delegation_pre_tool_use",
    "evaluate_pre_invocation",
    "evaluate_stop",
    "execute_allowlisted_action",
    "execute_cast",
    "get_node_slice",
    "has_meshworks",
    "has_meshworks_submodule",
    "list_model_profiles",
    "meshworks_status",
    "probe_local_accelerators",
    "recommend_tier_for_archetype",
    "resolve_incident_triage",
    "resolve_model_profile",
    "route_decision_tree",
    "route_local_action",
    "run_golf_benchmark",
    "run_workflow",
    "score_golf",
    "select_safe_cast_tier",
    "spin_off_tasks",
]
