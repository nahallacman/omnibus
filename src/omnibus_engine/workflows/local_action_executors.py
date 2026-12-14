# SPDX-License-Identifier: Apache-2.0
"""Strictly allowlisted, parameterized executors for the air-gapped System-1 action router."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Sequence

from omnibus_engine.harvesters.obsidian import _redact_secrets
from omnibus_engine.kg.curator import ask_unified_knowledge
from omnibus_engine.security.capsules import scan_payload_for_dlp

ALLOWED_ACTION_IDS: tuple[str, ...] = (
    "git_status",
    "git_pull_ff",
    "git_recent_log",
    "ci_pipeline_status",
    "ci_failed_job_summary",
    "omnibus_kg_ask",
)
MUTATING_ACTION_IDS: frozenset[str] = frozenset({"git_pull_ff"})
SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")
SAFE_PROJECT_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,160}$")

LocalLlmCaller = Callable[[str, str, str, float], tuple[dict[str, Any], int]]
CiStatusFetcher = Callable[[str, str | None], dict[str, Any]]
CiFailedLogFetcher = Callable[[str, str | None], str]


def redact_router_output(text: str) -> str:
    """Scrub secret tokens and private keys before returning output to terminal or MCP caller."""
    scrubbed = _redact_secrets(str(text or ""))
    if scan_payload_for_dlp(scrubbed):
        scrubbed = re.sub(r"(?i)(authorization\s*:\s*bearer\s+)\S+", r"\1[REDACTED_TOKEN]", scrubbed)
        scrubbed = re.sub(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
            "[REDACTED_PRIVATE_KEY]",
            scrubbed,
        )
    return scrubbed


def resolve_allowed_repo(repo_path: Path | str | None, allowed_repos: Sequence[Path | str] | None = None) -> Path:
    """Validate target repository path against allowed roots without symlink escape."""
    env_roots = [p.strip() for p in os.environ.get("OMNIBUS_ROUTER_ALLOWED_REPOS", "").split(os.pathsep) if p.strip()]
    roots_raw = list(allowed_repos) if allowed_repos else env_roots
    target = Path(repo_path) if repo_path else Path.cwd()
    if target.is_symlink():
        raise PermissionError("REPO_SYMLINK_REJECTED: symlinked repository paths are forbidden.")
    resolved_target = target.resolve()
    if not resolved_target.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {resolved_target}")
    if roots_raw:
        allowed_resolved = [Path(r).resolve() for r in roots_raw]
        if not any(resolved_target == root or resolved_target.is_relative_to(root) for root in allowed_resolved):
            raise PermissionError("REPO_OUTSIDE_ALLOWLIST: target repo is outside allowed_repos.")
    return resolved_target


def _run_git(repo: Path, args: list[str], *, timeout_sec: float = 15.0) -> tuple[int, str, str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
        shell=False,
    )
    return int(proc.returncode), proc.stdout.strip(), proc.stderr.strip()


def _summarize_error_lines(raw_log: str, *, max_lines: int = 5) -> list[str]:
    clean = redact_router_output(raw_log)
    lines = [ln.strip() for ln in clean.splitlines() if ln.strip()]
    err_pat = re.compile(r"(?i)\b(?:error|failed|failure|exception|traceback|fatal|denied|refused|exit code [1-9])\b")
    hits = [ln[:220] for ln in lines if err_pat.search(ln)]
    if hits:
        return hits[-max_lines:]
    return [ln[:220] for ln in lines[-max_lines:]]


def execute_allowlisted_action(
    action_id: str,
    *,
    request_text: str,
    repo_path: Path | str | None = None,
    allowed_repos: Sequence[Path | str] | None = None,
    params: dict[str, Any] | None = None,
    allow_mutating: bool = False,
    dry_run: bool = False,
    project_id: str | None = None,
    branch: str | None = None,
    log_text: str | None = None,
    log_file: Path | str | None = None,
    ci_status_fetcher: CiStatusFetcher | None = None,
    ci_failed_log_fetcher: CiFailedLogFetcher | None = None,
    local_llm_url: str | None = None,
    local_llm_model: str = "qwen2.5-coder:1.5b",
    llm_caller: LocalLlmCaller | None = None,
    validate_llm_url_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Execute one strictly allowlisted, parameterized action with shell=False and DLP scrubbing."""
    if action_id not in ALLOWED_ACTION_IDS:
        raise PermissionError(f"ACTION_NOT_ALLOWLISTED: '{action_id}'")
    p = dict(params or {})

    if action_id == "omnibus_kg_ask":
        ans = ask_unified_knowledge(request_text, limit=6)
        return {
            "ok": True,
            "executed": True,
            "summary": redact_router_output(str(ans.get("answer") or "")),
            "details": ans,
            "local_tokens_extra": 0,
        }

    if action_id == "git_status":
        repo = resolve_allowed_repo(repo_path, allowed_repos)
        if dry_run:
            return {"ok": True, "executed": False, "summary": f"[dry-run] git -C {repo} status --short --branch", "details": {"repo": str(repo)}, "local_tokens_extra": 0}
        rc, out, err = _run_git(repo, ["status", "--short", "--branch"])
        text = redact_router_output(out or err or "clean working tree")
        lines = text.splitlines()
        head = lines[0] if lines else "clean"
        dirty_count = max(0, len(lines) - 1)
        return {
            "ok": rc == 0,
            "executed": True,
            "summary": f"{head} ({dirty_count} changed path(s))" if rc == 0 else f"git status failed: {text[:240]}",
            "details": {"repo": str(repo), "branch_line": head, "changed_count": dirty_count, "output": text[:1500]},
            "local_tokens_extra": 0,
        }

    if action_id == "git_pull_ff":
        repo = resolve_allowed_repo(repo_path, allowed_repos)
        if dry_run or not allow_mutating:
            reason = "dry_run" if dry_run else "MUTATING_ACTION_REQUIRES_OPT_IN"
            return {
                "ok": True if dry_run else False,
                "executed": False,
                "summary": f"Blocked/previewed mutating git_pull_ff on {repo} ({reason}). Pass allow_mutating=True/--execute to run.",
                "details": {"repo": str(repo), "reason": reason},
                "local_tokens_extra": 0,
            }
        rc_st, out_st, err_st = _run_git(repo, ["status", "--porcelain"])
        if rc_st != 0:
            return {"ok": False, "executed": False, "summary": f"git status check failed: {redact_router_output(err_st)}", "details": {"repo": str(repo)}, "local_tokens_extra": 0}
        if out_st.strip():
            return {
                "ok": False,
                "executed": False,
                "summary": "Refused git pull --ff-only: working tree has uncommitted changes (DIRTY_WORKING_TREE_REFUSED_PULL).",
                "details": {"repo": str(repo), "reason": "DIRTY_WORKING_TREE_REFUSED_PULL"},
                "local_tokens_extra": 0,
            }
        rc, out, err = _run_git(repo, ["pull", "--ff-only"])
        msg = redact_router_output((out or err or "Already up to date.")[:600])
        return {
            "ok": rc == 0,
            "executed": True,
            "summary": msg.splitlines()[-1] if msg else "ok",
            "details": {"repo": str(repo), "output": msg},
            "local_tokens_extra": 0,
        }

    if action_id == "git_recent_log":
        repo = resolve_allowed_repo(repo_path, allowed_repos)
        limit = max(1, min(20, int(p.get("limit", 8))))
        if dry_run:
            return {"ok": True, "executed": False, "summary": f"[dry-run] git -C {repo} log -n {limit} --oneline", "details": {"repo": str(repo), "limit": limit}, "local_tokens_extra": 0}
        rc, out, err = _run_git(repo, ["log", "-n", str(limit), "--oneline"])
        text = redact_router_output(out or err)
        commits = [ln for ln in text.splitlines() if ln.strip()]
        return {
            "ok": rc == 0,
            "executed": True,
            "summary": f"{len(commits)} recent commit(s); latest: {commits[0]}" if (rc == 0 and commits) else f"git log failed: {text[:200]}",
            "details": {"repo": str(repo), "commits": commits},
            "local_tokens_extra": 0,
        }

    if action_id == "ci_pipeline_status":
        proj = str(project_id or os.environ.get("OMNIBUS_DEFAULT_CI_PROJECT", "")).strip()
        ref = str(branch or p.get("branch") or "").strip() or None
        if ref and not SAFE_REF_RE.fullmatch(ref):
            raise ValueError("Invalid branch ref format.")
        if proj and not SAFE_PROJECT_RE.fullmatch(proj):
            raise ValueError("Invalid project_id format.")
        if dry_run:
            return {"ok": True, "executed": False, "summary": f"[dry-run] check CI pipeline status for project='{proj or 'unset'}' branch='{ref or 'default'}'", "details": {"project_id": proj, "branch": ref}, "local_tokens_extra": 0}
        if ci_status_fetcher is not None:
            data = ci_status_fetcher(proj, ref)
            status = str(data.get("status") or "unknown")
            pid = data.get("pipeline_id") or data.get("id") or ""
            return {
                "ok": True,
                "executed": True,
                "summary": redact_router_output(f"Pipeline #{pid} ({proj or 'default'}@{ref or data.get('ref', 'main')}): {status}"),
                "details": data,
                "local_tokens_extra": 0,
            }
        gl_url = os.environ.get("OMNIBUS_GITLAB_API_URL", "").strip()
        if not gl_url or not proj:
            return {
                "ok": False,
                "executed": False,
                "summary": "CI status requires project_id and OMNIBUS_GITLAB_API_URL (or custom ci_status_fetcher).",
                "details": {"project_id": proj, "branch": ref, "configured": False},
                "local_tokens_extra": 0,
            }
        from omnibus_engine.integrations.gitlab_client import GitLabClient

        client = GitLabClient(base_url=gl_url)
        pipelines = client.list_pipelines(proj, ref=ref, per_page=1) if hasattr(client, "list_pipelines") else []
        latest = pipelines[0] if pipelines else {}
        return {
            "ok": bool(latest),
            "executed": True,
            "summary": redact_router_output(f"Pipeline #{latest.get('id', '?')} ({proj}@{latest.get('ref', ref or 'default')}): {latest.get('status', 'none')}"),
            "details": latest,
            "local_tokens_extra": 0,
        }

    # ci_failed_job_summary
    raw_log = str(log_text or "")
    if not raw_log and log_file:
        lf = Path(log_file)
        if lf.is_symlink() or not lf.is_file():
            raise ValueError("log_file must be a non-symlink existing file.")
        raw_log = lf.read_text(encoding="utf-8", errors="replace")[-32768:]
    if not raw_log and ci_failed_log_fetcher is not None:
        raw_log = str(ci_failed_log_fetcher(str(project_id or ""), branch or p.get("branch")))
    if not raw_log:
        return {"ok": False, "executed": False, "summary": "No failed job log provided or fetched for summarization.", "details": {}, "local_tokens_extra": 0}
    if dry_run:
        return {"ok": True, "executed": False, "summary": f"[dry-run] summarize {len(raw_log)} bytes of redacted CI failure log locally", "details": {}, "local_tokens_extra": 0}

    key_lines = _summarize_error_lines(raw_log, max_lines=5)
    local_tokens_extra = 0
    summary_text = " | ".join(key_lines)
    if local_llm_url and llm_caller is not None:
        try:
            safe_url = validate_llm_url_fn(local_llm_url) if validate_llm_url_fn else local_llm_url
            sum_prompt = (
                'Summarize this redacted CI failure log into strict JSON: {"bullets": ["..."]} (max 4 short bullets).\n'
                + "\n".join(key_lines)[:1600]
            )
            res_json, toks = llm_caller(safe_url, local_llm_model, sum_prompt, 8.0)
            local_tokens_extra = max(0, int(toks))
            bullets = res_json.get("bullets")
            if isinstance(bullets, list) and bullets:
                summary_text = redact_router_output(" | ".join(str(b).strip() for b in bullets[:5] if str(b).strip()))
        except Exception:
            pass
    return {
        "ok": True,
        "executed": True,
        "summary": summary_text,
        "details": {"error_lines": key_lines, "raw_bytes_compressed": len(raw_log.encode("utf-8"))},
        "local_tokens_extra": local_tokens_extra,
    }


__all__ = [
    "ALLOWED_ACTION_IDS",
    "CiFailedLogFetcher",
    "CiStatusFetcher",
    "LocalLlmCaller",
    "MUTATING_ACTION_IDS",
    "SAFE_PROJECT_RE",
    "SAFE_REF_RE",
    "execute_allowlisted_action",
    "redact_router_output",
    "resolve_allowed_repo",
]
