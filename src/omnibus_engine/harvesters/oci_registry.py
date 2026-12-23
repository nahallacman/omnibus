# SPDX-License-Identifier: Apache-2.0
"""OCI / Harbor container registry harvester."""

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


class HarborRegistryHarvester(HarvesterPlugin):
    """Harvests OCI / Harbor registry projects and image repositories."""

    plugin_id = "harbor_registry"
    description = "Harvests OCI container registry projects via Harbor API v2."
    requires_auth = True

    def __init__(self, base_url: str = "") -> None:
        self.base_url = base_url.rstrip("/")
        self._guard = GitAndEgressGuard()

    def _effective_guard(self, ctx: HarvestContext) -> GitAndEgressGuard:
        approved = str(ctx.options.get("_approved_egress_host") or "").strip().lower().rstrip(".")
        if approved:
            return GitAndEgressGuard(allowed_egress_hosts=frozenset({approved}))
        return self._guard

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        cap = ctx.egress_capability
        if cap is not None:
            cap.assert_provider("harbor")
            base = cap.base_url
            token = cap.token
        else:
            base = str(ctx.options.get("harbor_url") or self.base_url).rstrip("/")
            token = str(ctx.delegated_tokens.get("harbor") or ctx.options.get("harbor_token") or "").strip()
        if not base or not token:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required")

        url = f"{base}/api/v2.0/projects?page_size=50"
        if cap is not None:
            guard = cap.assert_url_allowed(url)
        else:
            guard = self._effective_guard(ctx)
            guard.validate_outbound_url(url)
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        health_ok = True
        try:
            if ctx.http_fetcher is not None:
                status, raw = ctx.http_fetcher(url, headers)
                payload: Any = json.loads(raw.decode("utf-8")) if raw else []
            else:
                req = Request(url, headers=headers)
                status, raw_body = guarded_urlopen(
                    req,
                    guard=guard,
                    timeout=8.0,
                    ssl_context=build_harvester_ssl_context(),
                )
                payload = json.loads(raw_body.decode("utf-8")) if raw_body else []
        except HTTPError as exc:
            status = int(exc.code)
            payload = []
            health_ok = False
        except URLError as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=[str(exc)])

        if status in {401, 403}:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required", nodes=[], edges=[])
        if status < 200 or status >= 300 or not isinstance(payload, list):
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=[f"Harbor HTTP {status}"])

        nodes = [
            {
                "id": f"oci:{p.get('name', 'project')}",
                "label": str(p.get("name") or "project"),
                "kind": "datastore",
                "tier": "company",
                "status": "healthy" if health_ok else "offline",
                "metadata": {"repo_count": int(p.get("repo_count", 0)), "healthy": health_ok},
            }
            for p in payload
            if isinstance(p, dict) and p.get("name")
        ]
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes)
