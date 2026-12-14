# SPDX-License-Identifier: Apache-2.0
"""External integrations and Meshworks v2 client adapters."""

from __future__ import annotations

from omnibus_engine.integrations import meshworks_client
from omnibus_engine.integrations.eval_attestation import run_attested_golf_eval, verify_eval_attestation
from omnibus_engine.integrations.herdr_client import HerdrClient
from omnibus_engine.integrations.npu_probe import probe_local_accelerators
from omnibus_engine.integrations.scope_manager import DEFAULT_SCOPES, ScopeManager
from omnibus_engine.integrations.slack_watcher import ingest_slack_events, parse_slack_event_to_task
from omnibus_engine.integrations.task_cast import dispatch_task_cast, select_safe_cast_tier
from omnibus_engine.integrations.telemetry import (
    MetricPlugin,
    MetricPluginRegistry,
    StaticHealthMetricPlugin,
)

__all__ = [
    "DEFAULT_SCOPES",
    "HerdrClient",
    "MetricPlugin",
    "MetricPluginRegistry",
    "ScopeManager",
    "StaticHealthMetricPlugin",
    "dispatch_task_cast",
    "ingest_slack_events",
    "meshworks_client",
    "parse_slack_event_to_task",
    "probe_local_accelerators",
    "run_attested_golf_eval",
    "select_safe_cast_tier",
    "verify_eval_attestation",
]
