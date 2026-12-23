# SPDX-License-Identifier: Apache-2.0
"""GitLab direct and Backstage-catalog harvesters with 401/403 skeleton suppression."""

from __future__ import annotations

import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request

from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.harvesters.registry import (
    HarvestContext,
    HarvesterPlugin,
    HarvestResult,
    build_harvester_ssl_context,
)
from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.security.path_and_dlp_guards import redact_sensitive_text, sanitize_untrusted_text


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
        self._guard = GitAndEgressGuard()

    def _resolve_base_url(self, ctx: HarvestContext) -> str:
        if ctx.egress_capability is not None:
            ctx.egress_capability.assert_provider("gitlab")
            return ctx.egress_capability.base_url
        return str(ctx.options.get("gitlab_url") or self.base_url).rstrip("/")

    def _resolve_token(self, ctx: HarvestContext) -> str:
        if ctx.egress_capability is not None:
            ctx.egress_capability.assert_provider("gitlab")
            return ctx.egress_capability.token
        return str(ctx.delegated_tokens.get("gitlab") or ctx.options.get("gitlab_token") or "").strip()

    def _effective_guard(self, ctx: HarvestContext) -> GitAndEgressGuard:
        if ctx.egress_capability is not None:
            ctx.egress_capability.assert_provider("gitlab")
            return ctx.egress_capability.egress_guard()
        approved = str(ctx.options.get("_approved_egress_host") or "").strip().lower().rstrip(".")
        if approved:
            return GitAndEgressGuard(allowed_egress_hosts=frozenset({approved}))
        return self._guard

    def _get_json(self, ctx: HarvestContext, path: str) -> tuple[int, Any]:
        cap = ctx.egress_capability
        if cap is not None:
            cap.assert_provider("gitlab")
            base = cap.base_url
            token = cap.token
            url = f"{base}{path}"
            guard = cap.assert_url_allowed(url)
        else:
            base = self._resolve_base_url(ctx)
            token = self._resolve_token(ctx)
            url = f"{base}{path}"
            guard = self._effective_guard(ctx)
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
            red_lbl, _ = redact_sensitive_text(str(proj.get("name") or path_ns))
            clean_lbl = sanitize_untrusted_text(red_lbl, max_len=160) or path_ns
            red_desc, _ = redact_sensitive_text(str(proj.get("description") or ""))
            clean_desc = sanitize_untrusted_text(red_desc, max_len=240)
            nodes.append({
                "id": f"gitlab:{path_ns}",
                "label": clean_lbl,
                "kind": "repo",
                "tier": "company",
                "summary": clean_desc,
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
                "label": sanitize_untrusted_text(redact_sensitive_text(str(p.get("name") or "component"))[0], max_len=160) or "component",
                "kind": "service",
                "tier": "company",
                "tags": ["backstage", "gitlab"],
            }
            for p in payload
            if isinstance(p, dict)
        ]
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes)
