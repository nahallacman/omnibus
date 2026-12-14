# SPDX-License-Identifier: Apache-2.0
"""Operational workflows: swarm, reconciler, wave watcher, standup, onboarding, bootstrap, OIDC."""

from __future__ import annotations

from omnibus_engine.workflows.bootstrap import bootstrap_workstation
from omnibus_engine.workflows.oidc_login import (
    build_oidc_authorize_url,
    generate_pkce_pair,
    save_oidc_session,
)
from omnibus_engine.workflows.onboarding import onboard_project, scaffold_project_ai_metadata
from omnibus_engine.workflows.reconciler import reconcile_store_state
from omnibus_engine.workflows.standup import generate_standup_report, summarize_tier_billing
from omnibus_engine.workflows.swarm import plan_swarm_wave, record_swarm_wave_run
from omnibus_engine.workflows.wave_watcher import evaluate_wave_capacity

__all__ = [
    "bootstrap_workstation",
    "build_oidc_authorize_url",
    "evaluate_wave_capacity",
    "generate_pkce_pair",
    "generate_standup_report",
    "onboard_project",
    "plan_swarm_wave",
    "reconcile_store_state",
    "record_swarm_wave_run",
    "save_oidc_session",
    "scaffold_project_ai_metadata",
    "summarize_tier_billing",
]
