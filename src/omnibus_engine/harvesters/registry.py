# SPDX-License-Identifier: Apache-2.0
"""Pluggable Zero-AI Knowledge Graph harvester registry and core built-in harvesters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib.metadata import entry_points
import json
import os
from pathlib import Path
import ssl
from typing import Any, Callable, Sequence
from urllib.error import URLError
from urllib.request import Request

import yaml

from omnibus_engine.kg.curator import query_unified_knowledge
from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.security.mls_lattice import SecurityLabel


@dataclass
class HarvestContext:
    """Execution context supplied to each harvester plugin."""

    workspace_root: Path | None = None
    delegated_tokens: dict[str, str] = field(default_factory=dict)
    clearance: SecurityLabel = field(default_factory=lambda: SecurityLabel(0))
    options: dict[str, Any] = field(default_factory=dict)
    http_fetcher: Callable[[str, dict[str, str]], tuple[int, bytes]] | None = None


@dataclass
class HarvestResult:
    """Normalized output returned by a single harvester plugin."""

    plugin_id: str
    status: str = "ok"  # "ok" | "auth_required" | "degraded" | "error"
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "status": self.status,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "warnings": list(self.warnings),
            "metadata": dict(self.metadata),
        }


def build_harvester_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS >= 1.2 SSLContext honoring corporate CA bundles (``SSL_CERT_FILE`` / ``REQUESTS_CA_BUNDLE``)."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    for env_key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        ca_path = os.environ.get(env_key, "").strip()
        if ca_path and Path(ca_path).is_file():
            ctx.load_verify_locations(cafile=ca_path)
            break
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


class HarvesterPlugin(ABC):
    """Base contract for deterministic Zero-AI topology/telemetry harvesters."""

    plugin_id: str = "base"
    description: str = ""
    requires_auth: bool = False
    default_tier: str = "company"
    stage: str = "core"
    config_schema: dict[str, Any] = {}

    @abstractmethod
    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        """Collect nodes and edges deterministically without invoking LLMs."""


class OmnibusCuratedKGHarvester(HarvesterPlugin):
    """Harvests Omnibus's curated 3-tier Knowledge Graph."""

    plugin_id = "brain_curated_kg"
    description = "Loads curated company, group, and personal Knowledge Graph nodes."

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        tier_paths = ctx.options.get("tier_paths")
        home = ctx.options.get("home")
        res = query_unified_knowledge("", tier_paths=tier_paths, home=home, limit=500, clearance=ctx.clearance)
        return HarvestResult(
            plugin_id=self.plugin_id,
            nodes=list(res.get("matched_nodes", [])),
            edges=list(res.get("matched_edges", [])),
            metadata={"graph_revision": res.get("graph_revision", "")},
        )


class WorkspaceAstHarvester(HarvesterPlugin):
    """Harvests repository Python packages & manifests inside ``ctx.workspace_root``."""

    plugin_id = "workspace_ast"
    description = "Scans local workspace directories for Python packages and project manifests."

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        if ctx.workspace_root is None or not Path(ctx.workspace_root).is_dir():
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=["No workspace_root provided."])
        root = Path(ctx.workspace_root).resolve()
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        root_id = f"repo:{root.name}"
        nodes.append({"id": root_id, "label": root.name, "kind": "repo", "tier": "personal"})
        for manifest in sorted(root.glob("pyproject.toml")):
            pkg_id = f"pkg:{root.name}"
            nodes.append({
                "id": pkg_id,
                "label": root.name,
                "kind": "library",
                "tier": "personal",
                "metadata": {"manifest": manifest.name},
            })
            edges.append({"source": root_id, "target": pkg_id, "relation": "defines"})
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes, edges=edges)


class BackstageCatalogHarvester(HarvesterPlugin):
    """Parses local ``catalog-info.yaml`` files into KG nodes and edges."""

    plugin_id = "backstage_catalog"
    description = "Ingests Backstage catalog-info.yaml descriptors from workspace."

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        if ctx.workspace_root is None or not Path(ctx.workspace_root).is_dir():
            return HarvestResult(plugin_id=self.plugin_id, nodes=[], edges=[])
        root = Path(ctx.workspace_root).resolve()
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        for catalog_file in sorted(root.rglob("catalog-info.yaml")):
            text = catalog_file.read_text(encoding="utf-8", errors="replace")
            for doc in yaml.safe_load_all(text):
                if not isinstance(doc, dict):
                    continue
                meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                name = str(meta.get("name") or "").strip()
                if not name:
                    continue
                kind = str(doc.get("kind") or "Component").lower()
                nid = f"{kind}:{name}"
                nodes.append({
                    "id": nid,
                    "label": str(meta.get("title") or name),
                    "kind": kind,
                    "tier": "company",
                    "summary": str(meta.get("description") or ""),
                    "tags": list(meta.get("tags") or []),
                })
                for dep in spec.get("dependsOn") or []:
                    edges.append({"source": nid, "target": str(dep), "relation": "depends_on"})
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes, edges=edges)


class HttpProbesHarvester(HarvesterPlugin):
    """Performs SSRF-guarded HTTP health probes against configured endpoints."""

    plugin_id = "http_probes"
    description = "Checks HTTP health endpoints with SSRF egress validation."

    def __init__(
        self,
        endpoints: Sequence[dict[str, str]] | None = None,
        allowed_egress_hosts: Sequence[str] | None = None,
        allow_private_ips: bool = False,
    ) -> None:
        self._endpoints = list(endpoints or [])
        self._allowed_egress_hosts = frozenset(
            str(h).strip().lower() for h in (allowed_egress_hosts or ()) if str(h).strip()
        )
        self._allow_private_ips = bool(allow_private_ips)
        self._guard = GitAndEgressGuard(
            allowed_egress_hosts=self._allowed_egress_hosts,
            allow_all_when_empty=False,
            allow_private_ips=self._allow_private_ips,
        )

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        from omnibus_engine.api.central_sync import build_no_redirect_opener

        targets = list(ctx.options.get("http_probes") or self._endpoints)
        raw_hosts = ctx.options.get("allowed_egress_hosts")
        if raw_hosts is not None:
            host_items = [raw_hosts] if isinstance(raw_hosts, str) else list(raw_hosts)
            eff_hosts = frozenset(str(h).strip().lower() for h in host_items if str(h).strip())
        else:
            eff_hosts = self._allowed_egress_hosts
        guard = GitAndEgressGuard(
            allowed_egress_hosts=eff_hosts,
            allow_all_when_empty=False,
            allow_private_ips=bool(ctx.options.get("allow_private_ips", self._allow_private_ips)),
        )
        nodes: list[dict[str, Any]] = []
        warnings: list[str] = []
        for item in targets:
            url = str(item.get("url") or "").strip()
            name = str(item.get("name") or url)
            if not url:
                continue
            try:
                guard.validate_outbound_url(url)
                if ctx.http_fetcher is not None:
                    code, _ = ctx.http_fetcher(url, {})
                else:
                    req = Request(url, headers={"User-Agent": "omnibus-engine/2.0"})
                    with build_no_redirect_opener(build_harvester_ssl_context()).open(req, timeout=5) as resp:  # noqa: S310
                        code = int(getattr(resp, "status", 200))
                status = "healthy" if 200 <= code < 400 else "degraded"
            except (URLError, OSError, PermissionError) as exc:
                code = 0
                status = "unreachable"
                warnings.append(f"{name}: {exc}")
            nodes.append({
                "id": f"probe:{name}",
                "label": name,
                "kind": "service",
                "status": status,
                "metadata": {"url": url, "http_status": code},
            })
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes, warnings=warnings)


def merge_harvest_results(results: Sequence[HarvestResult]) -> dict[str, Any]:
    """Merge harvester outputs using MLS fail-closed label join on node collisions."""
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edge_keys: set[tuple[str, str, str]] = set()
    edges: list[dict[str, Any]] = []
    warnings: list[str] = []
    plugin_summaries: list[dict[str, Any]] = []

    for res in results:
        plugin_summaries.append(res.to_dict())
        warnings.extend(res.warnings)
        for node in res.nodes:
            nid = str(node.get("id") or "").strip()
            if not nid:
                continue
            existing = nodes_by_id.get(nid)
            if existing is None:
                nodes_by_id[nid] = dict(node)
            else:
                merged = dict(existing)
                merged.update(node)
                # Fail-closed MLS join: keep the higher security label across colliding plugins.
                lbl_a = SecurityLabel.from_dict(existing.get("security_label"))
                lbl_b = SecurityLabel.from_dict(node.get("security_label"))
                merged["security_label"] = lbl_a.join(lbl_b).to_dict()
                nodes_by_id[nid] = merged

        for edge in res.edges:
            src = str(edge.get("source") or edge.get("from") or "").strip()
            dst = str(edge.get("target") or edge.get("to") or "").strip()
            rel = str(edge.get("relation") or edge.get("type") or "depends_on").strip()
            key = (src, dst, rel)
            if src and dst and key not in edge_keys:
                edge_keys.add(key)
                edges.append({"source": src, "target": dst, "relation": rel, "metadata": dict(edge.get("metadata") or {})})

    return {
        "schema_version": "2.0.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ai_invoked": False,
        "plugins": plugin_summaries,
        "warnings": warnings,
        "nodes": [nodes_by_id[k] for k in sorted(nodes_by_id)],
        "edges": edges,
    }


class HarvesterRegistry:
    """Registry managing Zero-AI harvester plugins."""

    def __init__(self) -> None:
        self._plugins: dict[str, HarvesterPlugin] = {}

    def register(self, plugin: HarvesterPlugin) -> None:
        self._plugins[plugin.plugin_id] = plugin

    def get(self, plugin_id: str) -> HarvesterPlugin | None:
        return self._plugins.get(str(plugin_id or "").strip().lower())

    def load_entry_points(
        self,
        groups: Sequence[str] = ("omnibus.harvesters", "brain.harvesters"),
    ) -> list[str]:
        """Discover and register third-party ``HarvesterPlugin`` implementations from Python entry points."""
        loaded: list[str] = []
        for group in groups:
            try:
                eps = entry_points(group=group)
            except TypeError:  # pragma: no cover - defensive fallback
                continue
            for ep in eps:
                try:
                    factory = ep.load()
                    plugin = factory() if isinstance(factory, type) else factory
                    if isinstance(plugin, HarvesterPlugin):
                        self.register(plugin)
                        loaded.append(plugin.plugin_id)
                except Exception:  # noqa: BLE001 - isolate broken third-party plugins
                    continue
        return loaded

    def list_plugins(self) -> list[dict[str, Any]]:
        return [
            {
                "plugin_id": p.plugin_id,
                "description": p.description,
                "requires_auth": p.requires_auth,
                "default_tier": getattr(p, "default_tier", "company"),
                "stage": getattr(p, "stage", "core"),
                "config_schema": dict(getattr(p, "config_schema", {}) or {}),
            }
            for p in self._plugins.values()
        ]

    def run_all(self, ctx: HarvestContext, *, plugin_ids: Sequence[str] | None = None) -> dict[str, Any]:
        selected = (
            [self._plugins[pid] for pid in plugin_ids if pid in self._plugins]
            if plugin_ids is not None
            else list(self._plugins.values())
        )
        results: list[HarvestResult] = []
        for plugin in selected:
            try:
                results.append(plugin.harvest(ctx))
            except Exception as exc:  # noqa: BLE001
                results.append(HarvestResult(plugin_id=plugin.plugin_id, status="error", warnings=[str(exc)]))
        return merge_harvest_results(results)


def load_harvester_pipeline(
    extra_plugins: Sequence[HarvesterPlugin] | None = None,
    *,
    include_connectors: bool = True,
    include_entry_points: bool = False,
) -> HarvesterRegistry:
    """Create a HarvesterRegistry preloaded with core, connector, and entry-point plugins."""
    from omnibus_engine.harvesters.git_layers import GitLayersHarvester, GitRepoHarvester
    from omnibus_engine.harvesters.markdown_docs import MarkdownDocsHarvester
    from omnibus_engine.harvesters.obsidian import ObsidianVaultHarvester

    registry = HarvesterRegistry()
    # Core local/zero-auth harvesters (start here: 4-layer Git repos, Obsidian, Markdown docs, Backstage YAML).
    registry.register(GitLayersHarvester())
    registry.register(GitRepoHarvester())
    registry.register(ObsidianVaultHarvester())
    registry.register(MarkdownDocsHarvester())
    registry.register(OmnibusCuratedKGHarvester())
    registry.register(WorkspaceAstHarvester())
    registry.register(BackstageCatalogHarvester())
    registry.register(HttpProbesHarvester())

    if include_connectors:
        from omnibus_engine.harvesters.gitlab import BackstageGitLabHarvester, GitLabDirectHarvester
        from omnibus_engine.harvesters.kubernetes import KubernetesLiveHarvester
        from omnibus_engine.harvesters.oci_registry import HarborRegistryHarvester
        from omnibus_engine.harvesters.prometheus import PrometheusMetricsHarvester

        for connector in (
            KubernetesLiveHarvester(),
            GitLabDirectHarvester(),
            BackstageGitLabHarvester(),
            HarborRegistryHarvester(),
            PrometheusMetricsHarvester(),
        ):
            registry.register(connector)

    if include_entry_points:
        registry.load_entry_points()
    for plugin in extra_plugins or ():
        registry.register(plugin)
    return registry


def run_harvester_pipeline(
    ctx: HarvestContext,
    *,
    registry: HarvesterRegistry | None = None,
    plugin_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Execute the configured harvester pipeline and merge outputs."""
    reg = registry or load_harvester_pipeline()
    return reg.run_all(ctx, plugin_ids=plugin_ids)


def parse_json_bytes(raw: bytes) -> Any:
    """Decode JSON bytes safely for harvester HTTP responses."""
    return json.loads(raw.decode("utf-8"))
