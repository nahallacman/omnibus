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
import stat
from typing import Any, Callable, Sequence
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request

import yaml

from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.kg.curator import query_unified_knowledge
from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import (
    exceeds_yaml_nesting_depth,
    is_junction_path_compat,
    is_reserved_device_name,
    redact_sensitive_text,
    reject_unc_or_device_path,
    sanitize_untrusted_text,
)

_MAX_BACKSTAGE_CATALOG_BYTES = 512 * 1024
_MAX_CATALOG_WALK_DEPTH = 32
_MAX_CATALOG_FILES = 1000


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that rejects anchor/alias expansion bombs in Backstage catalogs."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not permitted in Backstage catalog files.")
        return super().compose_node(parent, index)


def _safe_walk_catalog_files(root: Path, warnings: list[str]) -> list[Path]:
    """Walk ``root`` for catalog-info.yaml files while refusing symlinks, junctions, devices, and deep trees."""
    collected: list[Path] = []
    visited_dirs: set[Path] = {root}
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack and len(collected) < _MAX_CATALOG_FILES:
        cur_dir, depth = stack.pop()
        try:
            entries = sorted(cur_dir.iterdir(), key=lambda p: p.name.lower(), reverse=True)
        except OSError as exc:
            warnings.append(f"Skipped unreadable directory '{cur_dir.relative_to(root).as_posix()}': {exc}")
            continue
        for entry in entries:
            rel_posix = entry.relative_to(root).as_posix()
            if is_reserved_device_name(entry.name):
                warnings.append(f"Refused reserved device filename: {rel_posix}")
                continue
            try:
                # Refuse symlinks, NTFS directory junctions, and resolved targets escaping workspace root.
                if entry.is_symlink() or is_junction_path_compat(entry):
                    resolved = None
                else:
                    resolved = entry.resolve(strict=True)
            except OSError:
                resolved = None
            if resolved is None or not resolved.is_relative_to(root):
                warnings.append(f"Refused symlink or workspace escape path: {rel_posix}")
                continue
            if entry.is_dir():
                if entry.name.startswith(".") and entry.name.lower() != ".ai":
                    continue
                if depth >= _MAX_CATALOG_WALK_DEPTH:
                    warnings.append(f"Refused directory exceeding max depth ({_MAX_CATALOG_WALK_DEPTH}): {rel_posix}")
                    continue
                if resolved in visited_dirs:
                    warnings.append(f"Refused cyclic directory path: {rel_posix}")
                    continue
                visited_dirs.add(resolved)
                stack.append((entry, depth + 1))
            elif entry.is_file() and entry.name.lower() in {"catalog-info.yaml", "catalog-info.yml"}:
                collected.append(resolved)
                if len(collected) >= _MAX_CATALOG_FILES:
                    break
    collected.sort(key=lambda p: p.relative_to(root).as_posix().lower())
    return collected


def _read_bounded_catalog_text(catalog_file: Path) -> str:
    """Read a regular UTF-8 Backstage catalog file strictly bounded to 512 KiB."""
    reject_unc_or_device_path(catalog_file)
    st = os.lstat(catalog_file)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refused non-regular catalog file: {catalog_file.name}")
    if st.st_size > _MAX_BACKSTAGE_CATALOG_BYTES:
        raise ValueError(
            f"Backstage catalog exceeds size limit ({st.st_size} > {_MAX_BACKSTAGE_CATALOG_BYTES} bytes): "
            f"{catalog_file.name}"
        )
    open_flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(catalog_file, open_flags)
    try:
        f_st = os.fstat(fd)
        if not stat.S_ISREG(f_st.st_mode):
            raise ValueError(f"Refused non-regular catalog descriptor: {catalog_file.name}")
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_BACKSTAGE_CATALOG_BYTES:
            chunk = os.read(fd, min(65536, _MAX_BACKSTAGE_CATALOG_BYTES - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > _MAX_BACKSTAGE_CATALOG_BYTES:
        raise ValueError(f"Backstage catalog exceeds size limit ({len(raw)} > {_MAX_BACKSTAGE_CATALOG_BYTES} bytes).")
    return raw.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class ConnectorEgressCapability:
    """Immutable capability pinning a connector provider, approved host, base URL, and token."""

    provider: str
    approved_host: str
    base_url: str
    token: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        norm_provider = str(self.provider or "").strip().lower()
        norm_host = str(self.approved_host or "").strip().lower().strip("[]").rstrip(".")
        norm_base_url = str(self.base_url or "").strip().rstrip("/")
        norm_token = str(self.token or "").strip()
        if not norm_provider:
            raise ValueError("CAPABILITY_PROVIDER_MISSING: ConnectorEgressCapability requires a non-empty provider.")
        if not norm_host:
            raise ValueError("CAPABILITY_HOST_MISSING: ConnectorEgressCapability requires a non-empty approved_host.")
        object.__setattr__(self, "provider", norm_provider)
        object.__setattr__(self, "approved_host", norm_host)
        object.__setattr__(self, "base_url", norm_base_url)
        object.__setattr__(self, "token", norm_token)
        if norm_base_url:
            url_host = (urlparse(norm_base_url).hostname or "").strip().lower().strip("[]").rstrip(".")
            if url_host != norm_host:
                raise PermissionError(
                    f"CAPABILITY_HOST_MISMATCH: base_url host '{url_host}' does not match approved_host '{norm_host}'."
                )
            self.egress_guard().validate_outbound_url(norm_base_url)

    def egress_guard(self) -> GitAndEgressGuard:
        """Return a ``GitAndEgressGuard`` strictly pinned to ``self.approved_host``."""
        return GitAndEgressGuard(allowed_egress_hosts=frozenset({self.approved_host}))

    def assert_provider(self, expected_provider: str) -> None:
        """Fail closed if this capability belongs to a different connector provider."""
        expected = str(expected_provider or "").strip().lower()
        if self.provider != expected:
            raise PermissionError(
                f"CAPABILITY_PROVIDER_MISMATCH: capability for '{self.provider}' cannot be used by '{expected}'."
            )

    def assert_url_allowed(self, url: str) -> GitAndEgressGuard:
        """Validate ``url`` against the pinned egress guard and exact approved host."""
        guard = self.egress_guard()
        guard.validate_outbound_url(url)
        host = (urlparse(str(url or "").strip()).hostname or "").strip().lower().strip("[]").rstrip(".")
        if host != self.approved_host:
            raise PermissionError(
                f"CAPABILITY_HOST_MISMATCH: URL host '{host}' does not match approved_host '{self.approved_host}'."
            )
        return guard


@dataclass
class HarvestContext:
    """Execution context supplied to each harvester plugin."""

    workspace_root: Path | None = None
    delegated_tokens: dict[str, str] = field(default_factory=dict)
    clearance: SecurityLabel = field(default_factory=lambda: SecurityLabel(0))
    options: dict[str, Any] = field(default_factory=dict)
    http_fetcher: Callable[[str, dict[str, str]], tuple[int, bytes]] | None = None
    egress_capability: ConnectorEgressCapability | None = None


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
        res = query_unified_knowledge("", tier_paths=tier_paths, home=home, limit=500)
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
        if ctx.workspace_root is None:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=["No workspace_root provided."])
        try:
            reject_unc_or_device_path(ctx.workspace_root)
        except ValueError as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        raw_root = Path(ctx.workspace_root)
        if raw_root.is_symlink() or is_junction_path_compat(raw_root):
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="error",
                warnings=[f"Refused symlink or junction workspace_root: {raw_root}"],
            )
        if not raw_root.is_dir():
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=["No workspace_root provided."])
        root = raw_root.resolve(strict=True)
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        root_id = f"repo:{root.name}"
        nodes.append({"id": root_id, "label": root.name, "kind": "repo", "tier": "personal"})
        for manifest in sorted(root.glob("pyproject.toml")):
            if manifest.is_symlink() or is_junction_path_compat(manifest):
                continue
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
        if ctx.workspace_root is None:
            return HarvestResult(plugin_id=self.plugin_id, nodes=[], edges=[])
        try:
            reject_unc_or_device_path(ctx.workspace_root)
        except ValueError as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="error", warnings=[str(exc)])
        raw_root = Path(ctx.workspace_root)
        if raw_root.is_symlink() or is_junction_path_compat(raw_root):
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="error",
                warnings=[f"Refused symlink or junction Backstage workspace_root: {raw_root}"],
            )
        if not raw_root.is_dir():
            return HarvestResult(plugin_id=self.plugin_id, nodes=[], edges=[])
        root = raw_root.resolve(strict=True)
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        warnings: list[str] = []
        for catalog_file in _safe_walk_catalog_files(root, warnings):
            rel_posix = catalog_file.relative_to(root).as_posix()
            try:
                text = _read_bounded_catalog_text(catalog_file)
                if exceeds_yaml_nesting_depth(text, max_depth=32):
                    warnings.append(f"{rel_posix}: Ignored deeply nested Backstage YAML (>32 levels).")
                    continue
                docs = list(yaml.load_all(text, Loader=_NoAliasSafeLoader))
            except (OSError, ValueError, yaml.YAMLError, RecursionError) as exc:
                warnings.append(f"{rel_posix}: {redact_sensitive_text(str(exc))[0]}")
                continue
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
                spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
                raw_name = str(meta.get("name") or "").strip()
                if not raw_name:
                    continue
                clean_name = sanitize_untrusted_text(redact_sensitive_text(raw_name)[0], max_len=160)
                if not clean_name:
                    continue
                kind = sanitize_untrusted_text(str(doc.get("kind") or "Component").lower(), max_len=64) or "component"
                nid = f"{kind}:{clean_name}"
                clean_label = sanitize_untrusted_text(
                    redact_sensitive_text(str(meta.get("title") or raw_name))[0],
                    max_len=160,
                ) or clean_name
                clean_summary = sanitize_untrusted_text(
                    redact_sensitive_text(str(meta.get("description") or ""))[0],
                    max_len=240,
                )
                clean_tags: list[str] = []
                for raw_tag in meta.get("tags") or []:
                    red_t, hits = redact_sensitive_text(str(raw_tag or ""))
                    san_t = sanitize_untrusted_text(red_t if hits else str(raw_tag or "").lower(), max_len=64)
                    if san_t:
                        clean_tags.append(san_t)
                nodes.append({
                    "id": nid,
                    "label": clean_label,
                    "kind": kind,
                    "tier": "company",
                    "summary": clean_summary,
                    "tags": sorted(set(clean_tags))[:32],
                })
                for dep in spec.get("dependsOn") or []:
                    clean_dep = sanitize_untrusted_text(redact_sensitive_text(str(dep or ""))[0], max_len=160)
                    if clean_dep:
                        edges.append({"source": nid, "target": clean_dep, "relation": "depends_on"})
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes, edges=edges, warnings=warnings)


class HttpProbesHarvester(HarvesterPlugin):
    """Performs SSRF-guarded HTTP health probes against configured endpoints."""

    plugin_id = "http_probes"
    description = "Checks HTTP health endpoints with SSRF egress validation."

    def __init__(self, endpoints: Sequence[dict[str, str]] | None = None) -> None:
        self._endpoints = list(endpoints or [])
        self._guard = GitAndEgressGuard()

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        targets = list(ctx.options.get("http_probes") or self._endpoints)
        nodes: list[dict[str, Any]] = []
        warnings: list[str] = []
        for item in targets:
            url = str(item.get("url") or "").strip()
            name = str(item.get("name") or url)
            if not url:
                continue
            try:
                self._guard.validate_outbound_url(url)
                if ctx.http_fetcher is not None:
                    code, _ = ctx.http_fetcher(url, {})
                else:
                    req = Request(url, headers={"User-Agent": "omnibus-engine/2.0"})
                    code, _ = guarded_urlopen(
                        req,
                        guard=self._guard,
                        timeout=5.0,
                        ssl_context=build_harvester_ssl_context(),
                    )
                status = "healthy" if 200 <= code < 400 else "degraded"
            except (URLError, OSError, PermissionError, ValueError) as exc:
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
    include_entry_points: bool = True,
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
