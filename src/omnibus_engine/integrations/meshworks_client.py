# SPDX-License-Identifier: Apache-2.0
"""Thin adapter delegating execution, triage, golf, and slicing to ``meshworks`` v2."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from meshworks import airgap as mw_airgap
from meshworks import cast as mw_cast
from meshworks import decision_tree as mw_tree
from meshworks import golf as mw_golf
from meshworks import graph as mw_graph
from meshworks import graph_slicer as mw_slicer
from meshworks import models as mw_models
from meshworks import security as mw_security
from meshworks import trainer as mw_trainer
from meshworks import triage as mw_triage
from meshworks import workflow as mw_workflow


def list_model_profiles(config_path: Path | None = None) -> list[dict[str, Any]]:
    """Return available v2 cast model profiles from ``meshworks.models``."""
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
    return mw_models.resolve_cast_model_profile(
        model_tier=tier,
        models_config_path=config_path,
        classification_rank=classification_rank,
        env_zone=env_zone,
    )


def cast_task(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Build a Meshworks cast envelope."""
    return mw_cast.cast_task(*args, **kwargs)


def execute_cast(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Execute a Meshworks cast envelope."""
    return mw_cast.execute_cast(*args, **kwargs)


def spin_off_tasks(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Fan out a Meshworks spinoff batch."""
    return mw_cast.spin_off_tasks(*args, **kwargs)


def resolve_incident_triage(
    query: str,
    *,
    enable_live_probes: bool = False,
    **kwargs: Any,
) -> dict[str, Any]:
    """Run deterministic System 1 / tiered incident triage via ``meshworks.triage``."""
    return mw_triage.resolve_incident_triage(query, enable_live_probes=enable_live_probes, **kwargs)


def run_workflow(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Execute a Meshworks workflow definition."""
    return mw_workflow.run_workflow(*args, **kwargs)


def score_golf(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Score an operational turn using ``meshworks.golf``."""
    return mw_golf.score_golf(*args, **kwargs)


def run_golf_benchmark(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Run the built-in Meshworks operational golf benchmark."""
    return mw_golf.run_operational_golf_course_benchmark(*args, **kwargs)


def build_graph_brief(*args: Any, **kwargs: Any) -> Any:
    """Slice a Knowledge Graph into a bounded prompt brief via ``meshworks.graph_slicer``."""
    return mw_slicer.build_graph_brief(*args, **kwargs)


def get_node_slice(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Extract a bounded neighborhood around a node via ``meshworks.graph_slicer``."""
    return mw_slicer.get_node_slice(*args, **kwargs)


def recommend_tier_for_archetype(*args: Any, **kwargs: Any) -> Any:
    """Recommend an optimal model tier via ``meshworks.trainer``."""
    return mw_trainer.recommend_tier_for_archetype(*args, **kwargs)


def route_decision_tree(tree_doc: dict[str, Any], task_query: str, **kwargs: Any) -> dict[str, Any]:
    """Route a task through a pre-dumped decision tree via ``meshworks.decision_tree``."""
    return mw_tree.route_predumped_decision_tree(tree_doc, task_query=task_query, **kwargs)


__all__ = [
    "build_graph_brief",
    "cast_task",
    "execute_cast",
    "get_node_slice",
    "list_model_profiles",
    "mw_airgap",
    "mw_cast",
    "mw_golf",
    "mw_graph",
    "mw_models",
    "mw_security",
    "mw_slicer",
    "mw_trainer",
    "mw_tree",
    "mw_triage",
    "mw_workflow",
    "recommend_tier_for_archetype",
    "resolve_incident_triage",
    "resolve_model_profile",
    "route_decision_tree",
    "run_golf_benchmark",
    "run_workflow",
    "score_golf",
    "spin_off_tasks",
]
