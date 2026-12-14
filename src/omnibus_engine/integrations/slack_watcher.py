# SPDX-License-Identifier: Apache-2.0
"""Slack message and thread intake watcher converting operational alerts into Brain tasks."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from omnibus_engine.store.protocol import OmnibusStateStore

_PRIORITY_RE = re.compile(r"\b(p0|p1|sev1|critical|urgent)\b", re.IGNORECASE)
_PROJECT_RE = re.compile(r"#([a-z0-9][a-z0-9\-_]{1,40})", re.IGNORECASE)


def parse_slack_event_to_task(event: dict[str, Any]) -> dict[str, Any]:
    """Deterministically normalize a Slack message payload into a Brain task dictionary."""
    text = str(event.get("text") or "").strip()
    channel = str(event.get("channel") or "general").strip()
    ts = str(event.get("ts") or datetime.now(timezone.utc).strftime("%s")).strip()
    user = str(event.get("user") or "unknown").strip()
    priority = "high" if _PRIORITY_RE.search(text) else "medium"
    proj_match = _PROJECT_RE.search(text)
    project_id = proj_match.group(1).lower() if proj_match else channel.lower()
    task_id = f"slack-{channel}-{ts.replace('.', '-')}"
    title = text.splitlines()[0][:120] if text else f"Slack alert in {channel}"
    return {
        "id": task_id,
        "title": title,
        "description": text,
        "status": "open",
        "priority": priority,
        "project_id": project_id,
        "source": "slack",
        "metadata": {"channel": channel, "user": user, "ts": ts},
    }


def ingest_slack_events(store: OmnibusStateStore, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Parse and persist Slack events into ``OmnibusStateStore`` idempotently."""
    saved: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict) or not str(event.get("text") or "").strip():
            continue
        task = parse_slack_event_to_task(event)
        saved.append(store.save_task(task))
    return saved
