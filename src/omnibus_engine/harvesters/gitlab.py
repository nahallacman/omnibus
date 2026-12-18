# SPDX-License-Identifier: Apache-2.0
"""GitLab direct and Backstage-catalog harvesters with 401/403 skeleton suppression."""

from __future__ import annotations

import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request

from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.harvesters.registry import (
    HarvestContext,
    HarvesterPlugin,
    HarvestResult,
    build_harvester_ssl_context,
)
from omnibus_engine.security.harness_guard import GitAndEgressGuard


def _host_allowlist(url: str) -> frozenset[str]:
    host = (urlparse(str(url or "").strip()).hostname or "").strip().lower().rstrip(".")
    return frozenset({host}) if host else frozenset()


class _BaseGitLabHarvester(HarvesterPlugin):
    """Shared authenticated GitLab API v4 client with fail-closed 401/403 suppression."""

    requires_auth = True
    default_tier = "company"
    stage = "connector"
    config_schema: dict[str, Any] = {
        "gitlab_url": "GitLab instance base URL (e.g. https://gitlab.company.example.org)",
        "token_env": "Environment variable holding a read-only GitLab PAT",
    }

    def __init__(self, base_url: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self._guard = GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(self.base_url))

    def _resolve_base_url(self, ctx: HarvestContext) -> str:
        return str(ctx.options.get("gitlab_url") or self.base_url).rstrip("/")

    def _resolve_token(self, ctx: HarvestContext) -> str:
        return str(ctx.delegated_tokens.get("gitlab") or ctx.options.get("gitlab_token") or "").strip()

    def _get_json(self, ctx: HarvestContext, path: str) -> tuple[int, Any]:
        base = self._resolve_base_url(ctx)
        token = self._resolve_token(ctx)
        url = f"{base}{path}"
        guard = GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(base))
        guard.validate_outbound_url(url)
        headers = {"Accept": "application/json", "PRIVATE-TOKEN": token}
        if ctx.http_fetcher is not None:
            status, body = ctx.http_fetcher(url, headers)
            return status, (json.loads(body.decode("utf-8")) if body else [])
        req = Request(url, headers=headers)
        try:
            status, body = guarded_urlopen(
                req,
                guard=guard,
                timeout=10.0,
                ssl_context=build_harvester_ssl_context(),
            )
            return status, (json.loads(body.decode("utf-8")) if body else [])
        except HTTPError as exc:
            return int(exc.code), None
        except URLError as exc:
            return 0, str(exc)


class GitLabDirectHarvester(_BaseGitLabHarvester):
    """Harvests GitLab projects and recent MRs without emitting skeleton nodes on 401/403."""

    plugin_id = "gitlab_direct"
    description = "Harvests GitLab projects via authenticated GitLab REST API v4."

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        base = self._resolve_base_url(ctx)
        token = self._resolve_token(ctx)
        if not base or not token:
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="auth_required",
                warnings=["GitLab URL or delegated token not supplied."],
            )
        status, payload = self._get_json(ctx, "/api/v4/projects?membership=true&per_page=50")
        # Suppress placeholder/skeleton graph nodes when upstream rejects authentication.
        if status in {401, 403}:
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="auth_required",
                nodes=[],
                edges=[],
                warnings=[f"GitLab returned HTTP {status}; suppressed unauthenticated nodes."],
            )
        if status < 200 or status >= 300 or not isinstance(payload, list):
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="degraded",
                warnings=[f"GitLab harvest failed with status {status}."],
            )

        nodes: list[dict[str, Any]] = []
        for proj in payload:
            if not isinstance(proj, dict):
                continue
            path_ns = str(proj.get("path_with_namespace") or proj.get("name") or "")
            if not path_ns:
                continue
            nodes.append({
                "id": f"gitlab:{path_ns}",
                "label": str(proj.get("name") or path_ns),
                "kind": "repo",
                "tier": "company",
                "summary": str(proj.get("description") or ""),
                "metadata": {
                    "project_id": proj.get("id"),
                    "default_branch": proj.get("default_branch", "main"),
                    "web_url": proj.get("web_url", ""),
                },
            })
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes)


class BackstageGitLabHarvester(_BaseGitLabHarvester):
    """Harvests GitLab repositories that advertise ``catalog-info.yaml`` descriptors."""

    plugin_id = "backstage_gitlab"
    description = "Discovers Backstage entities backed by GitLab repositories."

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        base = self._resolve_base_url(ctx)
        token = self._resolve_token(ctx)
        if not base or not token:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required")
        status, payload = self._get_json(ctx, "/api/v4/projects?topic=backstage&per_page=50")
        if status in {401, 403}:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required", nodes=[], edges=[])
        if status < 200 or status >= 300 or not isinstance(payload, list):
            return HarvestResult(plugin_id=self.plugin_id, status="degraded")
        nodes = [
            {
                "id": f"component:{p.get('path_with_namespace', p.get('name', 'unknown'))}",
                "label": str(p.get("name") or "component"),
                "kind": "service",
                "tier": "company",
                "tags": ["backstage", "gitlab"],
            }
            for p in payload
            if isinstance(p, dict)
        ]
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes)
