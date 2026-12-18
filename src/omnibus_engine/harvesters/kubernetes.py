# SPDX-License-Identifier: Apache-2.0
"""Kubernetes live topology harvester (services, deployments, and namespace edges)."""

from __future__ import annotations

import json
import re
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

_RFC1123_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _host_allowlist(url: str) -> frozenset[str]:
    host = (urlparse(str(url or "").strip()).hostname or "").strip().lower().rstrip(".")
    return frozenset({host}) if host else frozenset()


class KubernetesLiveHarvester(HarvesterPlugin):
    """Harvests Kubernetes namespaces and workloads using a read-only bearer token."""

    plugin_id = "kubernetes_live"
    description = "Harvests Kubernetes Deployments and Services via Kubernetes API."
    requires_auth = True
    default_tier = "company"
    stage = "connector"
    config_schema: dict[str, Any] = {
        "k8s_api_server": "Kubernetes API server HTTPS URL",
        "k8s_namespace": "Target namespace (default: default)",
        "token_env": "Environment variable holding a read-only K8s bearer token",
    }

    def __init__(self, api_server: str = "") -> None:
        self.api_server = api_server.rstrip("/")
        self._guard = GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(self.api_server))

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        api_server = str(ctx.options.get("k8s_api_server") or self.api_server).rstrip("/")
        token = str(ctx.delegated_tokens.get("kubernetes") or ctx.options.get("k8s_token") or "").strip()
        raw_ns = ctx.options.get("k8s_namespace")
        namespace = "default" if raw_ns is None or raw_ns == "" else str(raw_ns).strip(" ")
        if not api_server or not token:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required")

        parsed_api = urlparse(api_server)
        # Reject query strings, fragments, or params on api_server base URL before constructing API paths.
        if parsed_api.query or parsed_api.fragment or parsed_api.params:
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="error",
                warnings=["Invalid k8s_api_server URL: query or fragment is not allowed."],
            )
        # Enforce strict RFC-1123 DNS label format on namespace to prevent path traversal/SSRF injection.
        if not _RFC1123_LABEL_RE.fullmatch(namespace):
            return HarvestResult(
                plugin_id=self.plugin_id,
                status="error",
                warnings=[f"Invalid Kubernetes namespace '{namespace}'."],
            )

        guard = GitAndEgressGuard(allowed_egress_hosts=_host_allowlist(api_server))
        guard.validate_outbound_url(api_server)
        url = f"{api_server}/apis/apps/v1/namespaces/{namespace}/deployments"
        guard.validate_outbound_url(url)
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        try:
            if ctx.http_fetcher is not None:
                status, raw = ctx.http_fetcher(url, headers)
                payload: Any = json.loads(raw.decode("utf-8")) if raw else {}
            else:
                req = Request(url, headers=headers)
                status, raw_body = guarded_urlopen(
                    req,
                    guard=guard,
                    timeout=10.0,
                    ssl_context=build_harvester_ssl_context(),
                )
                payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except HTTPError as exc:
            status = int(exc.code)
            payload = {}
        except URLError as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=[str(exc)])

        if status in {401, 403}:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required", nodes=[], edges=[])
        if status < 200 or status >= 300 or not isinstance(payload, dict):
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=[f"K8s HTTP {status}"])

        ns_id = f"k8s-ns:{namespace}"
        nodes: list[dict[str, Any]] = [{"id": ns_id, "label": namespace, "kind": "system", "tier": "company"}]
        edges: list[dict[str, Any]] = []
        for item in payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            spec = item.get("spec") if isinstance(item.get("spec"), dict) else {}
            st = item.get("status") if isinstance(item.get("status"), dict) else {}
            name = str(meta.get("name") or "").strip()
            if not name:
                continue
            desired = int(spec.get("replicas", 1))
            ready = int(st.get("readyReplicas", 0))
            dep_id = f"k8s-deploy:{namespace}/{name}"
            nodes.append({
                "id": dep_id,
                "label": name,
                "kind": "service",
                "tier": "company",
                "status": "healthy" if ready >= desired and desired > 0 else "degraded",
                "metadata": {"namespace": namespace, "replicas": desired, "ready_replicas": ready},
            })
            edges.append({"source": ns_id, "target": dep_id, "relation": "contains"})
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes, edges=edges)
