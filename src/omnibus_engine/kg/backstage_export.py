# SPDX-License-Identifier: Apache-2.0
"""Zero-AI Backstage (backstage.io/v1alpha1) JSON and PyYAML catalog exporter."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

from omnibus_engine.security.boundary_linter import scrub_graph_credentials
from omnibus_engine.security.capsules import scan_payload_for_dlp
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel

BACKSTAGE_API_VERSION = "backstage.io/v1alpha1"
_SAFE_NAME_RE = re.compile(r"[^a-z0-9\-_.]")
_POLICY_REGISTRY = ClassificationPolicyRegistry()
_MLS_CARRIER_KEYS: tuple[str, ...] = ("security_label", "mls_label", "mls", "classification")


def _resolve_node_mls_label(node: dict[str, Any]) -> SecurityLabel:
    label = SecurityLabel(0)
    for key in _MLS_CARRIER_KEYS:
        if key not in node or node.get(key) is None:
            continue
        try:
            label = label.join(_POLICY_REGISTRY.resolve_label(node.get(key)))
        except (ValueError, TypeError):
            # Fail closed on malformed MLS carriers so they are excluded from Backstage export.
            return SecurityLabel(100, label.compartments)
    return label

_KIND_MAP: dict[str, tuple[str, str]] = {
    "service": ("Component", "service"),
    "microservice": ("Component", "service"),
    "project": ("Component", "service"),
    "repo": ("Component", "library"),
    "library": ("Component", "library"),
    "website": ("Component", "website"),
    "api": ("API", "openapi"),
    "database": ("Resource", "database"),
    "datastore": ("Resource", "database"),
    "cluster": ("Resource", "kubernetes-cluster"),
    "system": ("System", "platform"),
    "domain": ("Domain", "engineering"),
    "concept": ("Component", "documentation"),
}


def _sanitize_entity_name(raw_id: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("-", str(raw_id or "unnamed").strip().lower().replace(":", "-").replace("/", "-"))
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-.")
    return (cleaned or "entity")[:63]


def _resolve_backstage_kind(node: dict[str, Any]) -> tuple[str, str]:
    raw_kind = str(node.get("kind") or node.get("type") or "service").strip().lower()
    return _KIND_MAP.get(raw_kind, ("Component", raw_kind or "service"))


def export_backstage_entities(
    graph: dict[str, Any],
    *,
    namespace: str = "default",
    default_owner: str = "group:default/platform",
    clearance: SecurityLabel | None = None,
) -> list[dict[str, Any]]:
    """Deterministically convert KG nodes and edges into ``backstage.io/v1alpha1`` entities."""
    nodes: list[dict[str, Any]] = []
    for raw in graph.get("nodes") or []:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        tier_val = str(raw.get("tier") or "").strip().lower()
        prov_val = str(raw.get("provenance_tier") or "").strip().lower()
        # Never export personal-tier nodes to shared Backstage catalogs.
        if tier_val == "personal" or prov_val == "personal":
            continue
        label = _resolve_node_mls_label(raw)
        # Filter out restricted/secret/top_secret (rank >= 30) and any nodes above caller clearance.
        if label.rank >= 30 or (clearance is not None and not clearance.dominates(label)):
            continue
        nodes.append(raw)
    edges = [e for e in (graph.get("edges") or []) if isinstance(e, dict)]

    ref_by_id: dict[str, str] = {}
    for node in nodes:
        bs_kind, _ = _resolve_backstage_kind(node)
        name = _sanitize_entity_name(str(node["id"]))
        ref_by_id[str(node["id"])] = f"{bs_kind.lower()}:{namespace}/{name}"

    depends_map: dict[str, list[str]] = {}
    provides_map: dict[str, list[str]] = {}
    for edge in edges:
        src = str(edge.get("source") or edge.get("from") or "")
        dst = str(edge.get("target") or edge.get("to") or "")
        rel = str(edge.get("relation") or edge.get("type") or "depends_on").lower()
        target_ref = ref_by_id.get(dst)
        if not src or not target_ref:
            continue
        if rel in {"provides", "exposes", "serves"}:
            provides_map.setdefault(src, []).append(target_ref)
        else:
            depends_map.setdefault(src, []).append(target_ref)

    entities: list[dict[str, Any]] = []
    for node in sorted(nodes, key=lambda item: str(item["id"])):
        node_id = str(node["id"])
        bs_kind, spec_type = _resolve_backstage_kind(node)
        name = _sanitize_entity_name(node_id)
        tags = sorted({
            _sanitize_entity_name(str(t))
            for t in (node.get("tags") or [])
            if str(t).strip()
        })
        annotations = {
            "omnibus-engine/node-id": node_id,
            "omnibus-engine/tier": str(node.get("tier") or "company"),
            "omnibus-engine/ai-invoked": "false",
        }
        metadata: dict[str, Any] = {
            "name": name,
            "namespace": namespace,
            "title": str(node.get("label") or node.get("name") or name),
            "description": str(node.get("summary") or node.get("description") or f"Catalog entity for {node_id}"),
            "annotations": annotations,
        }
        if tags:
            metadata["tags"] = tags

        spec: dict[str, Any] = {"owner": str(node.get("owner") or default_owner)}
        if bs_kind in {"Component", "API", "Resource"}:
            spec["type"] = spec_type
            spec["lifecycle"] = str(node.get("lifecycle") or "production")
        if bs_kind == "API":
            spec["definition"] = str(node.get("definition") or "openapi: 3.1.0")
        deps = sorted(set(depends_map.get(node_id, [])))
        if deps and bs_kind == "Component":
            spec["dependsOn"] = deps
        provides = sorted(set(provides_map.get(node_id, [])))
        if provides and bs_kind == "Component":
            spec["providesApis"] = provides

        entities.append({
            "apiVersion": BACKSTAGE_API_VERSION,
            "kind": bs_kind,
            "metadata": metadata,
            "spec": spec,
        })

    scrubbed = scrub_graph_credentials(entities)
    dlp_hits = scan_payload_for_dlp(json.dumps(scrubbed, sort_keys=True, ensure_ascii=False))
    if dlp_hits:
        raise ValueError(f"BACKSTAGE_DLP_BLOCKED: Exported entities contain sensitive credentials ({dlp_hits}).")
    return scrubbed


def dump_backstage_yaml(
    graph: dict[str, Any],
    *,
    namespace: str = "default",
    default_owner: str = "group:default/platform",
    clearance: SecurityLabel | None = None,
) -> str:
    """Serialize Backstage entities to a multi-document YAML stream via PyYAML."""
    entities = export_backstage_entities(
        graph,
        namespace=namespace,
        default_owner=default_owner,
        clearance=clearance,
    )
    if not entities:
        return ""
    return yaml.safe_dump_all(entities, sort_keys=False, allow_unicode=True)
