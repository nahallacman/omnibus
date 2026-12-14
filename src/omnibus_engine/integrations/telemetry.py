# SPDX-License-Identifier: Apache-2.0
"""Pluggable Zero-AI metric plugin registry for OpsCryer telemetry snapshots."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any


class MetricPlugin(ABC):
    """Base interface for telemetry metric plugins."""

    plugin_id: str = "metric_base"
    description: str = ""

    @abstractmethod
    def collect(self, nodes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Return ``node_id -> metric_dict`` telemetry observations."""


class StaticHealthMetricPlugin(MetricPlugin):
    """Derives baseline health score and availability metrics from node status fields."""

    plugin_id = "static_health"
    description = "Computes deterministic health scores from graph node statuses."

    _STATUS_SCORES: dict[str, float] = {
        "healthy": 1.0,
        "ok": 1.0,
        "degraded": 0.5,
        "warning": 0.5,
        "down": 0.0,
        "unreachable": 0.0,
    }

    def collect(self, nodes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        metrics: dict[str, dict[str, Any]] = {}
        for node in nodes:
            nid = str(node.get("id") or "")
            if not nid:
                continue
            status = str(node.get("status") or "healthy").lower()
            score = self._STATUS_SCORES.get(status, 0.75)
            metrics[nid] = {"status": status, "health_score": score}
        return metrics


class MetricPluginRegistry:
    """Runs registered metric plugins and merges observations per node."""

    def __init__(self) -> None:
        self._plugins: dict[str, MetricPlugin] = {}
        self.register(StaticHealthMetricPlugin())

    def register(self, plugin: MetricPlugin) -> None:
        self._plugins[plugin.plugin_id] = plugin

    def list_plugins(self) -> list[dict[str, str]]:
        return [{"plugin_id": p.plugin_id, "description": p.description} for p in self._plugins.values()]

    def collect_snapshot(self, nodes: list[dict[str, Any]]) -> dict[str, Any]:
        per_node: dict[str, dict[str, Any]] = {}
        errors: list[str] = []
        for plugin in self._plugins.values():
            try:
                collected = plugin.collect(nodes)
                for nid, vals in collected.items():
                    per_node.setdefault(nid, {}).update(vals)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{plugin.plugin_id}: {exc}")
        return {
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "plugin_count": len(self._plugins),
            "node_metrics": per_node,
            "errors": errors,
        }
