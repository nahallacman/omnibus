# SPDX-License-Identifier: Apache-2.0
"""On-demand Markdown dossier exporters for OmnibusStateStore entities."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.store.protocol import OmnibusStateStore


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "/").replace("\n", " ").strip()


def export_tasks_markdown(store: OmnibusStateStore) -> str:
    """Render all tracked tasks into a deterministic Markdown table."""
    tasks = store.list_tasks()
    lines = [
        "# Brain Tasks Dossier",
        "",
        f"- Generated: `{_utc_now()}`",
        f"- Total tasks: `{len(tasks)}`",
        "",
        "| ID | Status | Priority | Project | Title |",
        "|---|---|---|---|---|",
    ]
    for task in tasks:
        lines.append(
            f"| `{_safe_cell(task.get('id'))}` | {_safe_cell(task.get('status', 'open'))} "
            f"| {_safe_cell(task.get('priority', 'medium'))} "
            f"| {_safe_cell(task.get('project_id', '-'))} "
            f"| {_safe_cell(task.get('title', ''))} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_mrs_markdown(store: OmnibusStateStore) -> str:
    """Render all tracked Merge Requests into a deterministic Markdown table."""
    mrs = store.list_mrs()
    lines = [
        "# Brain Merge Requests Dossier",
        "",
        f"- Generated: `{_utc_now()}`",
        f"- Total MRs: `{len(mrs)}`",
        "",
        "| ID | State | Project | Branch | Title |",
        "|---|---|---|---|---|",
    ]
    for mr in mrs:
        lines.append(
            f"| `{_safe_cell(mr.get('id'))}` | {_safe_cell(mr.get('state', 'open'))} "
            f"| {_safe_cell(mr.get('project_id', '-'))} "
            f"| `{_safe_cell(mr.get('source_branch', ''))}` "
            f"| {_safe_cell(mr.get('title', ''))} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_runs_markdown(store: OmnibusStateStore, *, limit: int = 100) -> str:
    """Render recent execution runs into a deterministic Markdown table."""
    runs = store.list_runs(limit=limit)
    lines = [
        "# Brain Execution Runs Dossier",
        "",
        f"- Generated: `{_utc_now()}`",
        f"- Shown runs: `{len(runs)}`",
        "",
        "| Run ID | Status | Worker | Tier | Summary |",
        "|---|---|---|---|---|",
    ]
    for run in runs:
        lines.append(
            f"| `{_safe_cell(run.get('id'))}` | {_safe_cell(run.get('status', 'unknown'))} "
            f"| {_safe_cell(run.get('worker', '-'))} "
            f"| {_safe_cell(run.get('tier', '-'))} "
            f"| {_safe_cell(run.get('summary', ''))} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_all_markdown(store: OmnibusStateStore, output_dir: Path) -> dict[str, str]:
    """Write TASKS.md, MRS.md, and RUNS.md atomically with LF endings."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    rendered = {
        "TASKS.md": export_tasks_markdown(store),
        "MRS.md": export_mrs_markdown(store),
        "RUNS.md": export_runs_markdown(store),
    }
    paths: dict[str, str] = {}
    for filename, content in rendered.items():
        target = output_dir / filename
        tmp = target.with_suffix(".md.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        tmp.replace(target)
        paths[filename] = str(target)
    return paths
