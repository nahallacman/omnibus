# SPDX-License-Identifier: Apache-2.0
"""Inbound Slack event-to-task intake plus outbound blocked-task watcher and MR publisher."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import time
from typing import Any, Callable
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.security.mls_lattice import is_forbidden_ssrf_ip, unwrap_ip_address
from omnibus_engine.store.factory import read_json_safe, write_json_atomic
from omnibus_engine.store.protocol import OmnibusStateStore

_PRIORITY_RE = re.compile(r"\b(p0|p1|sev1|critical|urgent)\b", re.IGNORECASE)
_PROJECT_RE = re.compile(r"#([a-z0-9][a-z0-9\-_]{1,40})", re.IGNORECASE)


def parse_slack_event_to_task(event: dict[str, Any]) -> dict[str, Any]:
    """Deterministically normalize a Slack message payload into an Omnibus task dictionary."""
    text = str(event.get("text") or "").strip()
    channel = str(event.get("channel") or "general").strip()
    ts = str(event.get("ts") or int(time.time())).strip()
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


def _validate_slack_webhook_url(url: str) -> str:
    clean = str(url or "").strip()
    parsed = urlparse(clean)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not host:
        raise ValueError("SLACK_WEBHOOK_INVALID: webhook URL must use HTTPS.")
    # Reject loopback, metadata, internal DNS suffixes, and any non-public IP literal.
    if is_forbidden_ssrf_ip(host) or host in {"localhost", "127.0.0.1", "::1"} or host.endswith((".local", ".internal", ".arpa")):
        raise ValueError("SLACK_WEBHOOK_SSRF_BLOCKED: webhook host is private or loopback.")
    try:
        ip_obj = ipaddress.ip_address(unwrap_ip_address(host))
        if not ip_obj.is_global:
            raise ValueError("SLACK_WEBHOOK_SSRF_BLOCKED: webhook IP must be globally routable.")
    except ValueError as exc:
        if "SLACK_WEBHOOK_SSRF_BLOCKED" in str(exc):
            raise
    return clean


def send_slack_webhook(
    text: str,
    *,
    webhook_url: str | None = None,
    dry_run: bool = False,
    sender: Callable[[str, dict[str, Any]], int] | None = None,
) -> dict[str, Any]:
    """Post a concise Markdown notification to a validated Slack incoming webhook (never echoes URL)."""
    payload = {"text": str(text or "").strip()[:3000]}
    if dry_run:
        return {"ok": True, "dry_run": True, "status_code": 200, "preview": payload["text"]}
    raw_url = webhook_url if webhook_url is not None else os.environ.get("SLACK_WEBHOOK_URL", "")
    safe_url = _validate_slack_webhook_url(raw_url)
    if sender is not None:
        code = int(sender(safe_url, payload))
        return {"ok": 200 <= code < 300, "dry_run": False, "status_code": code}

    req = Request(
        safe_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "omnibus-slack-watcher/2.0"},
        method="POST",
    )
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with urlopen(req, timeout=15, context=ctx) as resp:  # noqa: S310 - URL validated above
        return {"ok": 200 <= int(resp.status) < 300, "dry_run": False, "status_code": int(resp.status)}


def publish_mr_to_slack(
    *,
    title: str,
    mr_url: str,
    summary: str = "",
    webhook_url: str | None = None,
    dry_run: bool = False,
    sender: Callable[[str, dict[str, Any]], int] | None = None,
) -> dict[str, Any]:
    """Publish a human-review Merge Request notification to Slack."""
    lines = [f"*MR Ready for Review:* {title.strip()}", f"Link: {mr_url.strip()}"]
    if summary.strip():
        lines.append(summary.strip()[:800])
    return send_slack_webhook("\n".join(lines), webhook_url=webhook_url, dry_run=dry_run, sender=sender)


def evaluate_blocked_tasks_tick(
    store: OmnibusStateStore,
    *,
    grace_sec: int = 300,
    followup_sec: int = 3600,
    now_epoch: float | None = None,
    state_path: Path | None = None,
    home: Path | None = None,
    webhook_url: str | None = None,
    dry_run: bool = False,
    sender: Callable[[str, dict[str, Any]], int] | None = None,
) -> dict[str, Any]:
    """Check blocked tasks against grace/follow-up timers and emit outbound Slack alerts."""
    now = float(now_epoch) if now_epoch is not None else time.time()
    st_file = Path(state_path) if state_path is not None else (resolve_runtime_data_dir(home=home) / "slack_watcher_state.json")
    raw_state = read_json_safe(st_file, None)
    state: dict[str, dict[str, float]] = dict(raw_state.get("blocked") or {}) if isinstance(raw_state, dict) else {}

    blocked_tasks = [t for t in store.list_tasks() if str(t.get("status") or "").lower() == "blocked"]
    active_ids = {str(t.get("id")) for t in blocked_tasks if t.get("id")}
    # Clear resolved tasks from watcher state.
    for tid in list(state.keys()):
        if tid not in active_ids:
            del state[tid]

    notified: list[dict[str, Any]] = []
    for task in blocked_tasks:
        tid = str(task.get("id") or "")
        if not tid:
            continue
        rec = state.setdefault(tid, {"first_seen": now, "last_notified": 0.0})
        elapsed = now - float(rec["first_seen"])
        since_last = now - float(rec["last_notified"])
        should_alert = (rec["last_notified"] == 0.0 and elapsed >= grace_sec) or (
            rec["last_notified"] > 0.0 and since_last >= followup_sec
        )
        if should_alert:
            msg = f":warning: *Omnibus Task Blocked* (`{tid}`): {task.get('title', tid)} (blocked for {int(elapsed)}s)"
            res = send_slack_webhook(msg, webhook_url=webhook_url, dry_run=dry_run, sender=sender)
            rec["last_notified"] = now
            notified.append({"task_id": tid, "elapsed_sec": int(elapsed), "result": res})

    write_json_atomic(
        st_file,
        {"schema_version": "2.0.0", "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "blocked": state},
    )
    return {"checked_blocked": len(blocked_tasks), "notified_count": len(notified), "notified": notified, "state_path": str(st_file)}
