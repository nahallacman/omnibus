# SPDX-License-Identifier: Apache-2.0
"""Isolated git worktree MR staging with fail-closed passive-diff verification."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
from typing import Any, Sequence

from omnibus_engine.platform.tier_storage import assert_external_kg_write_target
from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate
from omnibus_engine.store.factory import write_json_atomic

_PASSIVE_EXACT_NAMES = frozenset({"curated-graph.json", "knowledge-graph.json"})
_PASSIVE_DIR_PREFIXES = (".ai/knowledge/", ".ai/skills/", ".ai/graphify/", "docs/")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9\-]+")


def is_passive_mr_path(rel_path: str) -> bool:
    """Fail-closed allowlist for paths eligible for passive KG/docs MR staging."""
    norm = str(rel_path).replace("\\", "/").strip().lstrip("./")
    if not norm or ".." in norm.split("/"):
        return False
    posix = PurePosixPath(norm)
    name = posix.name.lower()
    suffix = posix.suffix.lower()

    if name in _PASSIVE_EXACT_NAMES:
        return True
    if suffix == ".md":
        return True
    # Only allow passive JSON/TXT inside explicitly governed knowledge or graphify trees.
    if norm.startswith(_PASSIVE_DIR_PREFIXES) and suffix in {".md", ".txt", ".json", ".yaml", ".yml"}:
        return True
    return False


def verify_passive_mr_diff(changed_paths: Sequence[str]) -> dict[str, Any]:
    """Verify every modified path in a staged branch passes ``is_passive_mr_path``."""
    non_passive = [p for p in changed_paths if not is_passive_mr_path(p)]
    return {
        "ok": len(changed_paths) > 0 and len(non_passive) == 0,
        "changed_count": len(changed_paths),
        "non_passive_paths": non_passive,
    }


def _git(repo_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _slugify(value: str) -> str:
    slug = _SAFE_SLUG_RE.sub("-", value.lower().strip()).strip("-")
    return slug[:40] or "update"


def _build_compare_url(repo_dir: Path, base_branch: str, head_branch: str) -> str:
    remote = _git(repo_dir, "remote", "get-url", "origin")
    raw_url = remote.stdout.strip() if remote.returncode == 0 else ""
    if not raw_url or not raw_url.startswith(("http://", "https://")):
        return ""
    clean = raw_url[:-4] if raw_url.endswith(".git") else raw_url
    if "github.com" in clean.lower():
        return f"{clean}/compare/{base_branch}...{head_branch}"
    return f"{clean}/-/compare/{base_branch}...{head_branch}"


def stage_curated_mutation_mr(
    *,
    repo_dir: Path,
    relative_target: str,
    payload: dict[str, Any],
    tier: str,
    commit_subject: str,
    worktrees_root: Path | None = None,
    branch_name: str | None = None,
    base_branch: str = "main",
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Stage a validated KG mutation on an isolated git worktree branch (never auto-merged)."""
    repo = Path(repo_dir).resolve()
    target_rel = str(relative_target).replace("\\", "/").lstrip("./")
    if not is_passive_mr_path(target_rel):
        raise ValueError(f"PASSIVE_MR_PATH_BLOCKED: '{target_rel}' is not an eligible passive KG/docs path.")

    assert_external_kg_write_target(repo / target_rel, allow_engine_repo_write=allow_engine_repo_write)
    enforce_graph_boundary_gate(payload, target_tier=tier)

    # Enforce lowercase Conventional Commit subject rule.
    subject = commit_subject.strip()
    if not re.match(r"^[a-z]+(?:\([a-z0-9\-_]+\))?: [a-z0-9]", subject):
        subject = f"chore(kg): {subject.lower()}"

    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    branch = branch_name or f"kg/{_slugify(tier)}/{_slugify(subject)}-{ts}"
    wt_base = Path(worktrees_root) if worktrees_root is not None else (repo.parent / ".kg-worktrees")
    wt_base.mkdir(parents=True, exist_ok=True)
    wt_dir = wt_base / f"wt-{_slugify(branch)}-{ts}"

    # Determine starting ref (prefer base_branch if it exists, otherwise HEAD).
    base_check = _git(repo, "rev-parse", "--verify", base_branch)
    start_ref = base_branch if base_check.returncode == 0 else "HEAD"

    add_res = _git(repo, "worktree", "add", "-b", branch, str(wt_dir), start_ref)
    if add_res.returncode != 0:
        raise RuntimeError(f"Failed to create isolated KG worktree: {add_res.stderr.strip()}")

    try:
        dest = wt_dir / target_rel
        write_json_atomic(dest, payload)

        stage_res = _git(wt_dir, "add", "--", target_rel)
        if stage_res.returncode != 0:
            raise RuntimeError(f"git add failed: {stage_res.stderr.strip()}")

        diff_res = _git(wt_dir, "diff", "--cached", "--name-only")
        changed = [line.strip() for line in diff_res.stdout.splitlines() if line.strip()]
        diff_verdict = verify_passive_mr_diff(changed)
        if not diff_verdict["ok"]:
            raise ValueError(f"PASSIVE_DIFF_GATE_FAILED: {diff_verdict}")

        commit_res = _git(wt_dir, "commit", "-m", subject)
        if commit_res.returncode != 0:
            raise RuntimeError(f"git commit failed: {commit_res.stderr.strip()}")

        sha_res = _git(wt_dir, "rev-parse", "HEAD")
        commit_sha = sha_res.stdout.strip()
    except Exception:
        _git(repo, "worktree", "remove", "--force", str(wt_dir))
        if wt_dir.exists():
            shutil.rmtree(wt_dir, ignore_errors=True)
        raise

    return {
        "status": "staged",
        "tier": tier,
        "branch": branch,
        "base_branch": base_branch,
        "commit_sha": commit_sha,
        "worktree_path": str(wt_dir),
        "changed_files": changed,
        "compare_url": _build_compare_url(repo, base_branch, branch),
        "auto_merge_enabled": False,
    }


def list_staged_mrs(repo_dir: Path) -> list[dict[str, str]]:
    """List active git worktrees and branches created under ``kg/``."""
    res = _git(Path(repo_dir), "branch", "--list", "kg/*")
    if res.returncode != 0:
        return []
    branches: list[dict[str, str]] = []
    for line in res.stdout.splitlines():
        name = line.lstrip("*+ ").strip()
        if name:
            branches.append({"branch": name})
    return branches


def clear_staged_preview(repo_dir: Path, worktree_path: Path) -> bool:
    """Cleanly remove a staged KG worktree preview directory."""
    wt = Path(worktree_path)
    res = _git(Path(repo_dir), "worktree", "remove", "--force", str(wt))
    if wt.exists():
        shutil.rmtree(wt, ignore_errors=True)
    return res.returncode == 0
