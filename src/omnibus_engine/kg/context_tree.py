# SPDX-License-Identifier: Apache-2.0
"""Context decision tree compiler and Meshworks v2 decision-tree adapter."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.store.factory import write_json_atomic


def _load_mw_decision_tree() -> Any:
    try:
        from meshworks import decision_tree as mw_dt

        return mw_dt
    except ImportError as exc:
        from omnibus_engine.integrations.meshworks_client import MeshworksNotInstalledError

        raise MeshworksNotInstalledError(
            "Optional companion package 'meshworks' (>=2.0) is required for decision-tree routing. "
            'Install with `pip install "omnibus-engine[meshworks]"`.'
        ) from exc


def extract_task_parameters(task_text: str) -> dict[str, Any]:
    """Extract structured task parameters via ``meshworks.decision_tree`` when installed."""
    return _load_mw_decision_tree().extract_task_parameters(task_text)


def rank_diagnostic_options(*args: Any, **kwargs: Any) -> Any:
    """Rank diagnostic options via ``meshworks.decision_tree`` when installed."""
    return _load_mw_decision_tree().rank_diagnostic_options(*args, **kwargs)


def route_predumped_decision_tree(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Route a pre-dumped decision tree via ``meshworks.decision_tree`` when installed."""
    return _load_mw_decision_tree().route_predumped_decision_tree(*args, **kwargs)

CONTEXT_TREE_SCHEMA = "brain.context-tree.v2"


def build_default_decision_tree(
    *,
    skill_ids: list[str] | None = None,
    default_tier: str = "small_local",
) -> dict[str, Any]:
    """Build a valid Meshworks v2 ``decision-tree.json`` document."""
    skills = list(skill_ids or ["skill-sync"])
    primary_skill = skills[0] if skills else "skill-sync"
    return {
        "schema_version": CONTEXT_TREE_SCHEMA,
        "root_id": "dtree:root",
        "decision_nodes": {
            "dtree:root": {
                "classification": {"rank": 0, "compartments": []},
                "predicates": [
                    {
                        "id": "k8s_ops",
                        "match_any_tokens": ["k8s", "kubernetes", "pod", "deploy", "rollout"],
                        "next_node": "pack:k8s-ops",
                    },
                ],
                "default_next": "pack:general-ops",
            }
        },
        "context_packs": {
            "pack:k8s-ops": {
                "skill_id": primary_skill,
                "playbook": "k8s-deploy-rollout",
                "recommended_agent": "agent:k8s-ops-responder",
                "classification": {"rank": 0, "compartments": []},
                "parameter_defaults": {"target": "cluster-default", "namespace": "default"},
                "commands": ["kubectl get pods -n {namespace}"],
                "summary": "Verify pod status and rollout progress deterministically.",
            },
            "pack:general-ops": {
                "skill_id": primary_skill,
                "playbook": "general-ops-triage",
                "recommended_agent": "agent:general-ops",
                "classification": {"rank": 0, "compartments": []},
                "parameter_defaults": {"target": "workspace-default"},
                "commands": ["python -m omnibus_engine.cli status"],
                "summary": "Inspect Brain status and synced skills.",
            },
        },
        "agents": {
            "agent:k8s-ops-responder": {"default_model_tier": default_tier},
            "agent:general-ops": {"default_model_tier": default_tier},
        },
    }


def validate_context_decision_tree(tree: dict[str, Any]) -> dict[str, Any]:
    """Validate structural integrity of a Meshworks v2 context decision tree."""
    errors: list[str] = []
    if not isinstance(tree, dict):
        return {"ok": False, "errors": ["Tree must be a JSON object."]}
    nodes = tree.get("decision_nodes")
    packs = tree.get("context_packs")
    root_id = str(tree.get("root_id") or "dtree:root")
    if not isinstance(nodes, dict) or root_id not in nodes:
        errors.append(f"Tree requires 'decision_nodes' containing root '{root_id}'.")
    if not isinstance(packs, dict) or not packs:
        errors.append("Tree requires non-empty 'context_packs' mapping.")
    return {"ok": len(errors) == 0, "errors": errors}


def evaluate_decision_tree(
    tree: dict[str, Any],
    task_text: str,
    *,
    target: str = "",
    clearance_rank: int | None = None,
) -> dict[str, Any]:
    """Route ``task_text`` through ``tree`` using ``meshworks.decision_tree``."""
    return route_predumped_decision_tree(
        tree,
        task_query=task_text,
        target=target,
        clearance_rank=clearance_rank,
    )


def export_predumped_decision_tree(tree: dict[str, Any], output_path: Path) -> dict[str, Any]:
    """Validate and atomically write a pre-dumped decision tree JSON bundle."""
    check = validate_context_decision_tree(tree)
    if not check["ok"]:
        raise ValueError(f"INVALID_CONTEXT_TREE: {check['errors']}")
    doc = dict(tree)
    doc.setdefault("schema_version", CONTEXT_TREE_SCHEMA)
    doc["exported_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json_atomic(Path(output_path), doc)
    return doc


def compile_tailored_agent_context(
    *,
    task_text: str,
    tree: dict[str, Any],
    skills: list[dict[str, Any]] | None = None,
    kg_nodes: list[dict[str, Any]] | None = None,
    max_skills: int = 8,
) -> dict[str, Any]:
    """Compile a bounded, deterministic context bundle for an agent task."""
    params = extract_task_parameters(task_text)
    routed = evaluate_decision_tree(tree, task_text)
    routed_skill = str((routed.get("context_pack") or {}).get("skill_id") or "")
    tokens = {t.lower() for t in task_text.split() if len(t) >= 3}

    selected_skills: list[dict[str, Any]] = []
    for skill in skills or []:
        sid = str(skill.get("id") or skill.get("name") or "")
        desc = str(skill.get("description") or "").lower()
        if sid == routed_skill or any(tok in sid.lower() or tok in desc for tok in tokens):
            selected_skills.append(skill)

    selected_nodes: list[dict[str, Any]] = []
    for node in kg_nodes or []:
        nid = str(node.get("id") or "")
        text = f"{nid} {node.get('label', '')} {node.get('summary', '')}".lower()
        if any(tok in text for tok in tokens):
            selected_nodes.append(node)

    return {
        "schema_version": CONTEXT_TREE_SCHEMA,
        "task": task_text,
        "parameters": params,
        "route": routed,
        "selected_skills": selected_skills[:max_skills],
        "selected_nodes": selected_nodes[:12],
    }


__all__ = [
    "CONTEXT_TREE_SCHEMA",
    "build_default_decision_tree",
    "compile_tailored_agent_context",
    "evaluate_decision_tree",
    "export_predumped_decision_tree",
    "extract_task_parameters",
    "rank_diagnostic_options",
    "route_predumped_decision_tree",
    "validate_context_decision_tree",
]
