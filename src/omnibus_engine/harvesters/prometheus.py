# SPDX-License-Identifier: Apache-2.0
"""Prometheus live target/metric health harvester."""

from __future__ import annotations

import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request

from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.harvesters.registry import (
    HarvestContext,
    HarvesterPlugin,
    HarvestResult,
    build_harvester_ssl_context,
)
from omnibus_engine.security.harness_guard import GitAndEgressGuard


class PrometheusMetricsHarvester(HarvesterPlugin):
    """Queries Prometheus ``up`` series to attach live health status to service nodes."""

    plugin_id = "prometheus_metrics"
    description = "Queries Prometheus instant API for scrape target health."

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
            cap.assert_provider("prometheus")
            base = cap.base_url
            token = cap.token
        else:
            base = str(ctx.options.get("prometheus_url") or self.base_url).rstrip("/")
            token = str(ctx.delegated_tokens.get("prometheus") or "").strip()
        if not base:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=["No prometheus_url set."])
        promql = str(ctx.options.get("promql") or "up")
        url = f"{base}/api/v1/query?query={quote(promql)}"
        if cap is not None:
            guard = cap.assert_url_allowed(url)
        else:
            guard = self._effective_guard(ctx)
            guard.validate_outbound_url(url)
        headers: dict[str, str] = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        try:
            if ctx.http_fetcher is not None:
                status, raw = ctx.http_fetcher(url, headers)
                payload: Any = json.loads(raw.decode("utf-8")) if raw else {}
            else:
                req = Request(url, headers=headers)
                status, raw_body = guarded_urlopen(
                    req,
                    guard=guard,
                    timeout=8.0,
                    ssl_context=build_harvester_ssl_context(),
                )
                payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except HTTPError as exc:
            status = int(exc.code)
            payload = {}
        except URLError as exc:
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=[str(exc)])

        if status in {401, 403}:
            return HarvestResult(plugin_id=self.plugin_id, status="auth_required")
        if status < 200 or status >= 300 or not isinstance(payload, dict):
            return HarvestResult(plugin_id=self.plugin_id, status="degraded", warnings=[f"Prometheus HTTP {status}"])

        results = payload.get("data", {}).get("result", []) if isinstance(payload.get("data"), dict) else []
        nodes: list[dict[str, Any]] = []
        for series in results:
            if not isinstance(series, dict):
                continue
            metric = series.get("metric") if isinstance(series.get("metric"), dict) else {}
            value = series.get("value") if isinstance(series.get("value"), list) else [0, "0"]
            job = str(metric.get("job") or metric.get("service") or "unknown")
            instance = str(metric.get("instance") or job)
            is_up = str(value[1]) == "1" if len(value) > 1 else False
            nodes.append({
                "id": f"prom:{job}:{instance}",
                "label": job,
                "kind": "service",
                "status": "healthy" if is_up else "down",
                "metadata": {"job": job, "instance": instance, "up": is_up},
            })
        return HarvestResult(plugin_id=self.plugin_id, nodes=nodes)
