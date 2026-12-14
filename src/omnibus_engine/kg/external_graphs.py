# SPDX-License-Identifier: Apache-2.0
"""External read-only knowledge graph registry and built-in AI foundations reference graph."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.store.factory import read_json_safe, write_json_atomic


@dataclass(frozen=True)
class ExternalGraphSourceSpec:
    """Declarative read-only external graph source."""

    source_id: str
    title: str
    kind: str  # "builtin" | "file" | "http" | "obsidian"
    location: str = ""
    description: str = ""


DEFAULT_AI_FOUNDATIONS_SPEC = ExternalGraphSourceSpec(
    source_id="ai-foundations",
    title="AI & Distributed Systems Foundations Reference Graph",
    kind="builtin",
    description="Curated zero-AI conceptual topology covering LLM systems, RAG, MLS security, and GitOps.",
)


def build_ai_foundations_graph() -> dict[str, Any]:
    """Construct the deterministic built-in AI & platform engineering foundations graph."""
    nodes = [
        {"id": "concept:mls-lattice", "label": "Bell-LaPadula MLS Lattice", "kind": "concept", "tier": "company", "tags": ["security", "mls"]},
        {"id": "concept:aead-envelope", "label": "AES-256-GCM HKDF Envelopes", "kind": "concept", "tier": "company", "tags": ["security", "crypto"]},
        {"id": "concept:knowledge-graph", "label": "Tiered Knowledge Graph", "kind": "concept", "tier": "company", "tags": ["kg", "graph"]},
        {"id": "concept:model-casting", "label": "Tiered Model Casting", "kind": "concept", "tier": "company", "tags": ["llm", "meshworks"]},
        {"id": "concept:system1-triage", "label": "Zero-LLM System 1 Triage", "kind": "concept", "tier": "company", "tags": ["triage", "jev"]},
        {"id": "concept:gitops-review", "label": "Human-Approved GitOps MR", "kind": "concept", "tier": "company", "tags": ["gitops", "governance"]},
    ]
    edges = [
        {"source": "concept:mls-lattice", "target": "concept:aead-envelope", "relation": "enforces"},
        {"source": "concept:mls-lattice", "target": "concept:knowledge-graph", "relation": "governs"},
        {"source": "concept:knowledge-graph", "target": "concept:model-casting", "relation": "grounds"},
        {"source": "concept:knowledge-graph", "target": "concept:system1-triage", "relation": "powers"},
        {"source": "concept:knowledge-graph", "target": "concept:gitops-review", "relation": "stages_via"},
    ]
    return {
        "schema_version": "2.0.0",
        "source_id": DEFAULT_AI_FOUNDATIONS_SPEC.source_id,
        "title": DEFAULT_AI_FOUNDATIONS_SPEC.title,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "nodes": nodes,
        "edges": edges,
    }


def validate_external_graph(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate structure of an external graph document."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return {"ok": False, "errors": ["External graph payload must be a JSON object."]}
    nodes = payload.get("nodes")
    edges = payload.get("edges")
    if not isinstance(nodes, list):
        errors.append("Missing list 'nodes'.")
    if not isinstance(edges, list):
        errors.append("Missing list 'edges'.")
    node_ids: set[str] = set()
    if isinstance(nodes, list):
        for idx, n in enumerate(nodes):
            if not isinstance(n, dict) or not n.get("id"):
                errors.append(f"Node #{idx} missing 'id'.")
            else:
                node_ids.add(str(n["id"]))
    if isinstance(edges, list):
        for idx, e in enumerate(edges):
            if not isinstance(e, dict):
                errors.append(f"Edge #{idx} must be a dict.")
                continue
            src = str(e.get("source") or e.get("from") or "")
            dst = str(e.get("target") or e.get("to") or "")
            if not src or not dst:
                errors.append(f"Edge #{idx} missing source/target.")
    return {"ok": len(errors) == 0, "node_count": len(node_ids), "errors": errors}


def validate_ai_foundations_graph(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate the built-in AI foundations graph."""
    return validate_external_graph(payload if payload is not None else build_ai_foundations_graph())


class ExternalGraphRegistry:
    """Manages registered external read-only graph sources with ETag caching and SSRF checks."""

    def __init__(self, cache_dir: Path | None = None, *, egress_guard: GitAndEgressGuard | None = None) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._egress_guard = egress_guard or GitAndEgressGuard()
        self._specs: dict[str, ExternalGraphSourceSpec] = {
            DEFAULT_AI_FOUNDATIONS_SPEC.source_id: DEFAULT_AI_FOUNDATIONS_SPEC,
        }
        self._etags: dict[str, str] = {}
        self._obsidian_caches: dict[str, dict[str, Any]] = {}

    def register(self, spec: ExternalGraphSourceSpec) -> None:
        self._specs[spec.source_id] = spec

    def list_sources(self) -> list[dict[str, Any]]:
        return [
            {
                "source_id": spec.source_id,
                "title": spec.title,
                "kind": spec.kind,
                "location": spec.location,
                "description": spec.description,
            }
            for spec in self._specs.values()
        ]

    def load_source(self, source_id: str, *, force_refresh: bool = False) -> dict[str, Any]:
        spec = self._specs.get(source_id)
        if spec is None:
            raise KeyError(f"Unknown external graph source '{source_id}'.")
        if spec.kind == "builtin":
            return build_ai_foundations_graph()
        if spec.kind == "file":
            doc = read_json_safe(Path(spec.location), None)
            if not isinstance(doc, dict):
                raise FileNotFoundError(f"External graph file '{spec.location}' not found or invalid.")
            verdict = validate_external_graph(doc)
            if not verdict["ok"]:
                raise ValueError(f"Invalid external graph '{source_id}': {verdict['errors']}")
            return doc
        if spec.kind == "http":
            self._egress_guard.validate_outbound_url(spec.location)
            headers = {"Accept": "application/json"}
            if not force_refresh and source_id in self._etags:
                headers["If-None-Match"] = self._etags[source_id]
            req = Request(spec.location, headers=headers)
            with urlopen(req, timeout=15) as resp:  # noqa: S310
                etag = resp.headers.get("ETag")
                if etag:
                    self._etags[source_id] = etag
                doc = json.loads(resp.read().decode("utf-8"))
            verdict = validate_external_graph(doc)
            if not verdict["ok"]:
                raise ValueError(f"Invalid remote external graph '{source_id}': {verdict['errors']}")
            if self.cache_dir is not None:
                write_json_atomic(self.cache_dir / f"{source_id}.json", doc)
            return doc
        if spec.kind == "obsidian":
            from omnibus_engine.harvesters.obsidian import harvest_obsidian_vault

            if force_refresh:
                self._obsidian_caches.pop(source_id, None)
            cache = self._obsidian_caches.setdefault(source_id, {})
            doc = harvest_obsidian_vault(Path(spec.location), cache=cache)
            doc["source_id"] = spec.source_id
            if spec.title:
                doc["title"] = spec.title
            verdict = validate_external_graph(doc)
            if not verdict["ok"]:
                raise ValueError(f"Invalid obsidian external graph '{source_id}': {verdict['errors']}")
            return doc
        raise ValueError(f"Unsupported external graph source kind '{spec.kind}'.")
