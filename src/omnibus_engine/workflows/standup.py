# SPDX-License-Identifier: Apache-2.0
"""Operational standup dossier, daily activity log, workspace git digest, and multi-agent token telemetry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
from typing import Any, Sequence

from omnibus_engine.integrations import meshworks_client
from omnibus_engine.mcp.metrics import MetricsLedger, estimate_cloud_usd_saved, resolve_metrics_path
from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.store.factory import read_json_safe, write_json_atomic
from omnibus_engine.store.protocol import OmnibusStateStore


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_daily_log_path(explicit: Path | None = None, *, home: Path | None = None) -> Path:
    return Path(explicit) if explicit is not None else (resolve_runtime_data_dir(home=home) / "daily_log.json")


def append_daily_log_entry(
    message: str,
    *,
    project: str = "",
    tags: Sequence[str] = (),
    log_path: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Append a timestamped daily engineering log entry to ``daily_log.json``."""
    text = str(message or "").strip()
    if not text:
        raise ValueError("Log message must be non-empty.")
    path = resolve_daily_log_path(log_path, home=home)
    raw = read_json_safe(path, None)
    entries = list(raw.get("entries") or []) if isinstance(raw, dict) and isinstance(raw.get("entries"), list) else []
    entry = {
        "timestamp": _now_iso(),
        "project": project.strip(),
        "tags": sorted({str(t).strip().lower() for t in tags if str(t).strip()}),
        "message": text,
    }
    entries.append(entry)
    write_json_atomic(path, {"schema_version": "2.0.0", "updated_at": _now_iso(), "entries": entries[-500:]})
    return {"status": "logged", "entry": entry, "total_entries": len(entries), "log_path": str(path)}


def read_daily_log_entries(*, days: int = 1, log_path: Path | None = None, home: Path | None = None) -> list[dict[str, Any]]:
    path = resolve_daily_log_path(log_path, home=home)
    raw = read_json_safe(path, None)
    entries = list(raw.get("entries") or []) if isinstance(raw, dict) and isinstance(raw.get("entries"), list) else []
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))
    recent: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ts_raw = str(entry.get("timestamp") or "").replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(ts_raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt >= cutoff:
                recent.append(entry)
        except ValueError:
            recent.append(entry)
    return recent


def harvest_git_standup_activity(repo_dirs: Sequence[Path], *, days: int = 1) -> list[dict[str, Any]]:
    """Collect recent git commit subjects across workspace repositories for standup reporting."""
    since_arg = f"--since={max(1, int(days))} days ago"
    activity: list[dict[str, Any]] = []
    for rdir in repo_dirs:
        repo = Path(rdir)
        if not (repo / ".git").exists():
            continue
        proc = subprocess.run(
            ["git", "-C", str(repo), "log", since_arg, "--pretty=format:%h|%s", "-n", "15"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if proc.returncode != 0:
            continue
        commits = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if commits:
            activity.append({"repo": repo.name, "path": str(repo), "commits": commits})
    return activity


def collect_agent_token_usage(
    *,
    data_dir: Path | None = None,
    days: int | None = None,
    usd_per_1m_tokens: float | None = None,
) -> dict[str, Any]:
    """Summarize Omnibus MCP token savings, decision cascade stats, and estimated USD cost avoided."""
    ledger = MetricsLedger(resolve_metrics_path(data_dir))
    summary = ledger.summarize(since_days=days, usd_per_1m_tokens=usd_per_1m_tokens)
    ctx = summary.get("context_efficiency") or {}
    dec = summary.get("decision_cascade") or {}
    adopt = summary.get("adoption") or {}
    kg_usd = estimate_cloud_usd_saved(
        int(ctx.get("estimated_tokens_saved", 0) or 0),
        usd_per_1m_tokens=dec.get("usd_per_1m_tokens"),
    )
    dec_usd = float(dec.get("estimated_usd_saved", 0.0) or 0.0)
    return {
        "schema_version": "2.1.0",
        "events_recorded": summary.get("events_recorded", 0),
        "mcp_calls": (summary.get("mcp") or {}).get("calls", 0),
        "estimated_kg_tokens_saved": ctx.get("estimated_tokens_saved", 0),
        "estimated_corpus_tokens_saved": ctx.get("estimated_corpus_tokens_saved", 0),
        "realistic_tokens_saved": adopt.get("realistic_tokens_saved", 0),
        "context_reduction_pct": ctx.get("context_reduction_pct", 0.0),
        "corpus_reduction_pct": ctx.get("corpus_reduction_pct", 0.0),
        "estimated_kg_usd_saved": kg_usd,
        "total_estimated_usd_saved": round(kg_usd + dec_usd, 4),
        "decision_cascade": dec,
    }


def summarize_tier_billing(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Group recent execution runs by v2 Meshworks tier and billing mode."""
    profiles: dict[str, dict[str, Any]] = {}
    if meshworks_client.has_meshworks():
        profiles = {str(p.get("tier_id") or p.get("tier") or ""): p for p in meshworks_client.list_model_profiles()}
    by_tier: dict[str, dict[str, Any]] = {}
    local_runs = 0
    cloud_runs = 0

    for run in runs:
        tier = str(run.get("tier") or "small_local").strip()
        profile = profiles.get(tier, {"billing_mode": "on_prem_free", "rank": 32})
        billing_mode = str(profile.get("billing_mode") or "on_prem_free")
        bucket = by_tier.setdefault(tier, {"count": 0, "billing_mode": billing_mode})
        bucket["count"] += 1
        if billing_mode in {"on_prem_free", "zero_llm"}:
            local_runs += 1
        else:
            cloud_runs += 1

    total = local_runs + cloud_runs
    local_ratio = round((local_runs / total) * 100.0, 2) if total else 100.0
    return {
        "total_runs": total,
        "local_zero_cost_runs": local_runs,
        "cloud_billed_runs": cloud_runs,
        "local_offload_percent": local_ratio,
        "by_tier": by_tier,
    }


def generate_standup_report(
    store: OmnibusStateStore,
    *,
    recent_runs_limit: int = 50,
    days: int = 1,
    repo_dirs: Sequence[Path] = (),
    short: bool = False,
    home: Path | None = None,
    data_dir: Path | None = None,
    usd_per_1m_tokens: float | None = None,
    write_md_path: Path | None = None,
) -> dict[str, Any]:
    """Compile a structured operational standup summary from store, daily log, git repos, and metrics."""
    tasks = store.list_tasks()
    open_tasks = [t for t in tasks if str(t.get("status", "open")).lower() != "done"]
    done_tasks = [t for t in tasks if str(t.get("status", "")).lower() == "done"]
    open_mrs = store.list_mrs(state="open")
    runs = store.list_runs(limit=recent_runs_limit)
    billing = summarize_tier_billing(runs)
    daily_logs = read_daily_log_entries(days=days, home=home)
    git_activity = harvest_git_standup_activity(repo_dirs, days=days) if repo_dirs else []
    eff_data_dir = Path(data_dir) if data_dir is not None else resolve_runtime_data_dir(home=home)
    token_stats = collect_agent_token_usage(
        data_dir=eff_data_dir,
        days=days,
        usd_per_1m_tokens=usd_per_1m_tokens,
    )
    dec = token_stats.get("decision_cascade") or {}

    lines = [
        "# Omnibus Standup Briefing",
        f"- Generated: `{_now_iso()}` (window: {days}d)",
        f"- Open tasks: `{len(open_tasks)}` | Completed tasks: `{len(done_tasks)}` | Open MRs: `{len(open_mrs)}`",
        f"- Local zero-cost offload: `{billing['local_offload_percent']}%` ({billing['local_zero_cost_runs']}/{billing['total_runs']} runs)",
        f"- Tokens saved (KG / Corpus): `{token_stats['estimated_kg_tokens_saved']}` / `{token_stats['estimated_corpus_tokens_saved']}`",
        "",
        "## Decision Model Savings & Cost",
        f"- Decisions: `{dec.get('decisions_total', 0)}` | Local routes: `{dec.get('route_local_calls', 0)}` | MLS-clamped: `{dec.get('mls_clamped_count', 0)}` | Blocked: `{dec.get('blocked_count', 0)}`",
        f"- Local tokens used: `{dec.get('local_tokens_used', 0)}` (`$0.00` on-prem) | Cloud tokens avoided: `~{dec.get('cloud_tokens_saved', 0)}`",
        f"- Est. USD avoided (decision / combined): `${dec.get('estimated_usd_saved', 0.0):.4f}` / `${token_stats.get('total_estimated_usd_saved', 0.0):.4f}` (`@${dec.get('usd_per_1m_tokens', 3.0):.2f}/1M tok`)",
    ]
    if not short and dec.get("by_layer"):
        layer_summary = ", ".join(f"`{k}`: {v}" for k, v in sorted(dec["by_layer"].items()))
        lines.append(f"- By layer: {layer_summary}")
    if not short and dec.get("by_target_tier"):
        tier_summary = ", ".join(f"`{k}`: {v}" for k, v in sorted(dec["by_target_tier"].items()))
        lines.append(f"- By target tier: {tier_summary}")
    if not short and daily_logs:
        lines.append("\n## Daily Activity Log")
        for item in daily_logs[-10:]:
            proj = f"[{item['project']}] " if item.get("project") else ""
            lines.append(f"- {proj}{item['message']}")
    if not short and git_activity:
        lines.append("\n## Recent Repository Commits")
        for repo_act in git_activity:
            lines.append(f"- **{repo_act['repo']}**: {len(repo_act['commits'])} commit(s)")

    markdown = "\n".join(lines) + "\n"
    if write_md_path is not None:
        out_md = Path(write_md_path)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        with open(out_md, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(markdown)

    return {
        "generated_at": _now_iso(),
        "open_tasks": open_tasks,
        "completed_tasks": done_tasks,
        "open_mrs": open_mrs,
        "daily_logs": daily_logs,
        "git_activity": git_activity,
        "token_usage": token_stats,
        "decision_cascade": dec,
        "billing": billing,
        "markdown": markdown,
    }
