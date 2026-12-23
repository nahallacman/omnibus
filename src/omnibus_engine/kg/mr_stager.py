# SPDX-License-Identifier: Apache-2.0
"""Isolated git worktree MR staging, fail-closed passive-diff gate, and anti-churn passive MR opener."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shutil
import subprocess
from typing import Any, Sequence
from urllib.parse import urlsplit

from omnibus_engine.kg.staged_preview import (
    apply_staged_preview_overlay,
    clear_staged_preview_proposals,
    list_staged_proposals,
    load_staged_preview,
    now_iso,
    parse_iso_utc,
    record_staged_proposal_and_preview,
    resolve_preview_file,
    resolve_staged_mrs_dir,
)
from omnibus_engine.platform.tier_storage import assert_external_kg_write_target
from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate, sanitize_git_url
from omnibus_engine.security.harness_invariants import verify_git_worktree_isolation
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

TIER_REQUIRES_MR_DEFAULT: dict[str, bool] = {"company": True, "group": True, "personal": False}
_PASSIVE_EXACT_NAMES = frozenset({"curated-graph.json", "knowledge-graph.json"})
_PASSIVE_MR_BRANCH_PREFIXES: tuple[str, ...] = ("kg/", "docs/")
# Fail closed on executables, scripts, Kubernetes/Helm YAML, CI configs, and buildfiles.
_NON_PASSIVE_EXTS = frozenset({
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".js", ".jsx",
    ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".yaml", ".yml", ".tf",
    ".tfvars", ".toml", ".tpl", ".sql",
})
_NON_PASSIVE_NAMES = frozenset({"dockerfile", "makefile", "jenkinsfile"})
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9\-]+")
_PROTECTED_BRANCHES = frozenset({"main", "master", "production"})
_FORBIDDEN_REF_CHARS = frozenset({"\r", "\n", "\x00", " ", "\t", "\\", "~", "^", ":", "?", "*", "["})


def is_passive_mr_path(rel_path: str) -> bool:
    """Fail-closed allowlist for paths eligible for passive KG/docs MR staging (strictly rejects YAML/scripts)."""
    raw = str(rel_path or "")
    # Reject control characters, leading slashes/backslashes, or Windows drive prefixes before normalization.
    if not raw.strip() or any(ch in raw for ch in ("\r", "\n", "\x00")):
        return False
    trimmed = raw.strip()
    if trimmed.startswith(("/", "\\")) or PureWindowsPath(trimmed).drive:
        return False
    norm = trimmed.replace("\\", "/")
    first_seg = norm.split("/", 1)[0]
    if ":" in first_seg:
        return False
    while norm.startswith("./"):
        norm = norm[2:]
    parts = [p for p in norm.split("/") if p]
    if not parts or ".." in parts or "." in parts or any(p.lower() == ".git" for p in parts):
        return False
    posix = PurePosixPath(norm)
    name = posix.name.lower()
    suffix = posix.suffix.lower()

    if name in _NON_PASSIVE_NAMES or name.startswith("dockerfile.") or suffix in _NON_PASSIVE_EXTS:
        return False
    if name in _PASSIVE_EXACT_NAMES or suffix == ".md":
        return True
    if norm.startswith(("docs/", ".ai/knowledge/")) and suffix == ".txt":
        return True
    if norm.startswith(".ai/graphify/") and suffix == ".json":
        return True
    return False


def _validate_git_ref_name(ref: str, *, allow_protected: bool = False) -> str:
    cleaned = str(ref or "").strip()
    # Reject empty refs, flag injection (-), control/special ref characters, and traversal sequences.
    if (
        not cleaned
        or cleaned.startswith("-")
        or any(ch in _FORBIDDEN_REF_CHARS for ch in cleaned)
        or ".." in cleaned
        or "@{" in cleaned
        or "//" in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith(("/", ".", ".lock"))
    ):
        raise ValueError(f"Unsafe git branch/ref name: {ref!r}")
    if not allow_protected:
        low = cleaned.lower()
        short_name = low[len("refs/heads/") :] if low.startswith("refs/heads/") else low
        if short_name in _PROTECTED_BRANCHES:
            raise ValueError(f"Refusing protected branch name '{cleaned}' for staged MR branch.")
    return cleaned


def _has_symlink_under(path: Path, base: Path) -> bool:
    cur = path
    while True:
        if cur.is_symlink():
            return True
        if cur == base or cur.parent == cur:
            break
        cur = cur.parent
    return False


def _is_registered_worktree(repo: Path, wt_resolved: Path) -> bool:
    res = _git(repo, "worktree", "list", "--porcelain")
    if res.returncode != 0:
        return False
    for line in res.stdout.splitlines():
        if line.startswith("worktree "):
            listed = Path(line[len("worktree ") :].strip()).resolve()
            if listed == wt_resolved:
                return True
    return False


def verify_passive_mr_diff(changed_paths: Sequence[str]) -> dict[str, Any]:
    """Verify every modified path in a staged branch passes ``is_passive_mr_path``."""
    cleaned = [str(p or "").strip() for p in changed_paths if str(p or "").strip()]
    non_passive = [p for p in cleaned if not is_passive_mr_path(p)]
    return {"ok": len(cleaned) > 0 and len(non_passive) == 0, "changed_count": len(cleaned), "non_passive_paths": non_passive}


def _git(repo_dir: Path, *args: str, extra_config: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    cmd = ["git", "-C", str(repo_dir)]
    for k, v in (extra_config or {}).items():
        cmd.extend(["-c", f"{k}={v}"])
    cmd.extend(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)


def _slugify(value: str) -> str:
    slug = _SAFE_SLUG_RE.sub("-", value.lower().strip()).strip("-")
    return slug[:40] or "update"


def parse_gitlab_remote(remote_url: str) -> tuple[str, str]:
    """Return ``(web_base_url, project_path)`` or ``('', '')`` for missing/placeholder remotes."""
    raw = str(remote_url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")) or "gitlab.example.com" in raw.lower():
        return "", ""
    if raw.startswith("git@") and ":" in raw:
        host_part, path_part = raw[len("git@") :].split(":", 1)
        if not host_part or any(ch in host_part for ch in ("@", "/", "\\", " ", "\t")):
            return "", ""
        clean_path = path_part[:-4] if path_part.endswith(".git") else path_part
        proj = clean_path.strip("/")
        return (f"https://{host_part}", proj) if host_part and proj else ("", "")
    parsed = urlsplit(raw)
    if parsed.scheme in {"http", "https", "ssh"} and parsed.hostname:
        scheme = "https" if parsed.scheme == "ssh" else parsed.scheme
        host = parsed.hostname
        if parsed.port and ((scheme == "http" and parsed.port != 80) or (scheme == "https" and parsed.port != 443)):
            host = f"{host}:{parsed.port}"
        clean_path = parsed.path.strip("/")
        if clean_path.endswith(".git"):
            clean_path = clean_path[:-4].strip("/")
        if clean_path:
            return f"{scheme}://{host}", clean_path
    return "", ""


def _build_compare_url(repo_dir: Path, base_branch: str, head_branch: str) -> str:
    remote = _git(repo_dir, "remote", "get-url", "origin")
    raw_url = sanitize_git_url(remote.stdout.strip()) if remote.returncode == 0 else ""
    if not raw_url or any(ch in raw_url for ch in ("\r", "\n", "\x00")):
        return ""
    web_base, proj_path = parse_gitlab_remote(raw_url)
    if not web_base or not proj_path or not web_base.startswith(("http://", "https://")):
        return ""
    clean = f"{web_base}/{proj_path}"
    return f"{clean}/compare/{base_branch}...{head_branch}" if "github.com" in clean.lower() else f"{clean}/-/compare/{base_branch}...{head_branch}"


def resolve_git_repo_and_relpath(target_path: Path) -> tuple[Path, Path]:
    """Resolve ``(repo_root, rel_path)`` via ``git rev-parse --show-prefix`` (Windows/MSYS2 safe)."""
    resolved = Path(target_path).resolve()
    probe = resolved
    popped: list[str] = []
    while not probe.is_dir():
        parent = probe.parent
        if parent == probe:
            raise RuntimeError(f"Unable to resolve parent directory for '{target_path}'")
        popped.append(probe.name)
        probe = parent
    inside = _git(probe, "rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
        raise RuntimeError(f"Target tier path '{target_path}' is not inside a Git repository.")
    prefix_proc = _git(probe, "rev-parse", "--show-prefix")
    if prefix_proc.returncode != 0:
        raise RuntimeError(f"Failed to determine Git prefix for '{target_path}': {prefix_proc.stderr.strip()}")
    prefix_parts = tuple(p for p in prefix_proc.stdout.strip().strip("/").split("/") if p)
    repo_root = probe.parents[len(prefix_parts) - 1] if prefix_parts else probe
    rel_parts = (*prefix_parts, *reversed(popped))
    if not rel_parts:
        raise RuntimeError(f"Target path '{resolved}' cannot point to repository root '{repo_root}'")
    return repo_root, Path(*rel_parts)


def is_git_backed_tier_file(target_path: Path) -> bool:
    """Return True iff ``target_path`` sits inside a Git repository with at least one commit on HEAD."""
    try:
        repo_root, _ = resolve_git_repo_and_relpath(target_path)
    except RuntimeError:
        return False
    return _git(repo_root, "rev-parse", "--verify", "HEAD").returncode == 0


def should_stage_mr(tier: str, target_path: Path, *, direct: bool | None = None, stage_mr: bool | None = None) -> bool:
    """Decide whether a curated tier write should stage on an isolated MR branch."""
    if direct and stage_mr:
        raise ValueError("Cannot pass both direct=True and stage_mr=True.")
    if direct:
        return False
    if stage_mr is not None:
        return bool(stage_mr)
    return bool(TIER_REQUIRES_MR_DEFAULT.get(tier, False)) and is_git_backed_tier_file(target_path)


def _is_loopback_host(host: str) -> bool:
    low = host.strip().lower().strip("[]").rstrip(".")
    if low in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return bool(ipaddress.ip_address(low).is_loopback)
    except ValueError:
        return False


def _assert_mr_stager_host_pinned(web_base: str) -> None:
    """Refuse sending GITLAB_TOKEN to an origin remote unless its host matches configured GitLab or allowlist."""
    remote_host = (urlsplit(str(web_base or "").strip()).hostname or "").strip().lower().strip("[]").rstrip(".")
    if not remote_host:
        raise PermissionError("MR_STAGER_HOST_MISMATCH: Origin remote has no verifiable GitLab hostname.")
    if _is_loopback_host(remote_host):
        return
    allowed_hosts: set[str] = set()
    gl_api_env = "OMNIBUS_" + "GITLAB_API_URL"
    for env_key in ("GITLAB_BASE_URL", gl_api_env):
        raw_cfg = os.environ.get(env_key, "").strip()
        if not raw_cfg:
            continue
        parsed_cfg = urlsplit(raw_cfg if "://" in raw_cfg else f"https://{raw_cfg}")
        cfg_host = (parsed_cfg.hostname or "").strip().lower().strip("[]").rstrip(".")
        # Ignore empty or RFC-2606 placeholder GitLab hosts when building the pinned allowlist.
        if cfg_host and cfg_host != "gitlab.example.com" and not cfg_host.endswith(".example.com"):
            allowed_hosts.add(cfg_host)
    for raw_allowed in os.environ.get("OMNIBUS_ALLOWED_EGRESS_HOSTS", "").split(","):
        cleaned = raw_allowed.strip().lower().strip("[]").rstrip(".")
        if cleaned:
            allowed_hosts.add(cleaned)
    if remote_host not in allowed_hosts:
        raise PermissionError(
            f"MR_STAGER_HOST_MISMATCH: Refused to send token to unpinned origin host '{remote_host}'; "
            "configure GITLAB_BASE_URL or OMNIBUS_ALLOWED_EGRESS_HOSTS."
        )


def _attempt_open_passive_mr(
    *,
    wt_dir: Path,
    proposal_id: str,
    mrs_dir: Path,
    branch_name: str,
    base_branch: str,
    remote_url: str,
    commit_subject: str,
    mr_summary: str,
    changed_files: list[str],
    coalesce_branch: bool,
    cooldown_seconds: int,
    max_active_pipelines: int,
    max_open_passive_mrs: int,
    gitlab_client: Any = None,
    gitlab_project_path: str | None = None,
) -> dict[str, Any]:
    """Open or reuse one human-review passive MR gated by diff, cooldown, and runner anti-churn caps."""
    verdict = verify_passive_mr_diff(changed_files)
    if not verdict["ok"]:
        raise ValueError(f"Refusing --open-mr: non-passive diff paths ({verdict['non_passive_paths']})")

    if cooldown_seconds > 0:
        prior = read_json_safe(mrs_dir / f"{proposal_id}.json", None)
        last_dt = parse_iso_utc(prior.get("last_pushed_at")) if isinstance(prior, dict) else None
        if last_dt is not None and (datetime.now(timezone.utc) - last_dt).total_seconds() < cooldown_seconds:
            return {
                "mr_status": "deferred_cooldown", "pushed": False, "auto_merge": False,
                "mr_iid": prior.get("mr_iid") if isinstance(prior, dict) else None,
                "mr_url": prior.get("mr_url") if isinstance(prior, dict) else None, "last_pushed_at": None,
            }

    web_base, parsed_proj = parse_gitlab_remote(remote_url)
    effective_proj = str(gitlab_project_path or parsed_proj).strip()
    if not remote_url or "gitlab.example.com" in remote_url.lower() or not effective_proj:
        raise ValueError("Refusing --open-mr: missing or placeholder origin remote.")

    if gitlab_client is None:
        from omnibus_engine.integrations.gitlab_client import GitLabClient

        effective_base = (
            web_base
            or os.environ.get("GITLAB_BASE_URL", "").strip()
            or os.environ.get("OMNIBUS_GITLAB_API_URL", "").strip()
        )
        _assert_mr_stager_host_pinned(effective_base)
        client = GitLabClient(base_url=effective_base)
        if not client.token:
            raise ValueError("GITLAB_TOKEN is required for --open-mr.")
    else:
        client = gitlab_client

    active_pipes = client.list_active_pipelines(effective_proj) or []
    if len(active_pipes) >= max_active_pipelines:
        return {
            "mr_status": "deferred_runner_busy", "active_pipeline_count": len(active_pipes),
            "pushed": False, "auto_merge": False, "mr_iid": None, "mr_url": None, "last_pushed_at": None,
        }

    existing_mr = client.find_open_merge_request(effective_proj, branch_name, base_branch)
    if existing_mr is None:
        open_mrs = client.list_merge_requests(effective_proj, state="opened") or []
        passive_open = sum(
            1 for mr in open_mrs
            if isinstance(mr, dict) and str(mr.get("source_branch") or "").startswith(_PASSIVE_MR_BRANCH_PREFIXES)
        )
        if passive_open >= max_open_passive_mrs:
            return {
                "mr_status": "deferred_open_mr_cap", "open_passive_mr_count": passive_open,
                "pushed": False, "auto_merge": False, "mr_iid": None, "mr_url": None, "last_pushed_at": None,
            }

    push_args = ("push", "--force-with-lease", "-u", "origin", branch_name) if coalesce_branch else ("push", "-u", "origin", branch_name)
    push_res = _git(wt_dir, *push_args)
    if push_res.returncode != 0:
        raise RuntimeError(f"git push failed: {(push_res.stderr or push_res.stdout).strip()}")
    pushed_at = now_iso()

    if existing_mr is not None:
        return {
            "mr_status": "reused_open_mr", "pushed": True, "auto_merge": False,
            "mr_iid": existing_mr.get("iid"), "mr_url": existing_mr.get("web_url"), "last_pushed_at": pushed_at,
        }
    created = client.create_merge_request(
        effective_proj, source_branch=branch_name, target_branch=base_branch,
        title=commit_subject, description=mr_summary,
    )
    return {
        "mr_status": "opened_mr", "pushed": True, "auto_merge": False,
        "mr_iid": created.get("iid") if isinstance(created, dict) else None,
        "mr_url": created.get("web_url") if isinstance(created, dict) else None, "last_pushed_at": pushed_at,
    }


def load_tier_doc_from_rolling_branch(target_path: Path, branch_name: str) -> dict[str, Any] | None:
    """Read curated tier JSON from an existing rolling local branch so coalesced edits accumulate."""
    try:
        safe_branch = _validate_git_ref_name(branch_name, allow_protected=False)
        repo_root, rel_path = resolve_git_repo_and_relpath(target_path)
    except (RuntimeError, ValueError):
        return None
    if _git(repo_root, "show-ref", "--verify", "--quiet", f"refs/heads/{safe_branch}").returncode != 0:
        return None
    shown = _git(repo_root, "show", f"{safe_branch}:{rel_path.as_posix()}")
    if shown.returncode != 0 or not shown.stdout.strip():
        return None
    try:
        doc = json.loads(shown.stdout)
        return doc if isinstance(doc, dict) else None
    except json.JSONDecodeError:
        return None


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
    push: bool = False,
    open_mr: bool = False,
    coalesce_branch: bool = False,
    cooldown_seconds: int = 120,
    max_active_pipelines: int = 3,
    max_open_passive_mrs: int = 2,
    gitlab_client: Any = None,
    gitlab_project_path: str | None = None,
    proposal_id: str | None = None,
    staged_mrs_dir: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Stage a validated KG mutation on an isolated git worktree branch (never auto-merged)."""
    repo = Path(repo_dir).resolve()
    if not is_passive_mr_path(relative_target):
        raise ValueError(f"PASSIVE_MR_PATH_BLOCKED: '{relative_target}' is not an eligible passive KG/docs path.")
    target_rel = str(relative_target).strip().replace("\\", "/")
    while target_rel.startswith("./"):
        target_rel = target_rel[2:]

    safe_base = _validate_git_ref_name(base_branch, allow_protected=True)
    assert_external_kg_write_target(repo / target_rel, allow_engine_repo_write=allow_engine_repo_write)
    enforce_graph_boundary_gate(payload, target_tier=tier)

    subject = commit_subject.strip()
    if not re.match(r"^[a-z]+(?:\([a-z0-9\-_]+\))?: [a-z0-9]", subject):
        subject = f"chore(kg): {subject.lower()}"
    subject = subject[:72].strip().lower()

    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    if branch_name is not None:
        branch = _validate_git_ref_name(branch_name, allow_protected=False)
    else:
        branch = (
            f"kg/{_slugify(tier)}/curated-updates"
            if coalesce_branch
            else f"kg/{_slugify(tier)}/{_slugify(subject)}-{ts}"
        )
    eff_proposal_id = proposal_id or f"{_slugify(tier)}-{_slugify(branch.split('/')[-1])}"
    mrs_dir = resolve_staged_mrs_dir(staged_mrs_dir, home=home)

    remote_proc = _git(repo, "remote", "get-url", "origin")
    remote_url = sanitize_git_url(remote_proc.stdout.strip()) if remote_proc.returncode == 0 else ""
    if push and (not remote_url or "gitlab.example.com" in remote_url.lower()):
        raise ValueError("Refusing to push: origin remote is missing or points to placeholder gitlab.example.com")

    wt_base = Path(worktrees_root) if worktrees_root is not None else (repo.parent / ".kg-worktrees")
    wt_base.mkdir(parents=True, exist_ok=True)
    wt_dir = wt_base / f"wt-{_slugify(branch)}-{ts}"

    # Determine starting ref (prefer safe_base if it exists, otherwise HEAD).
    base_check = _git(repo, "rev-parse", "--verify", safe_base)
    start_ref = safe_base if base_check.returncode == 0 else "HEAD"
    if coalesce_branch and _git(repo, "show-ref", "--verify", "--quiet", f"refs/heads/{branch}").returncode == 0:
        start_ref = branch

    add_args = (
        ("worktree", "add", "--detach", "--", str(wt_dir), start_ref)
        if coalesce_branch
        else ("worktree", "add", "-b", branch, "--", str(wt_dir), start_ref)
    )
    add_res = _git(repo, *add_args)
    if add_res.returncode != 0:
        raise RuntimeError(f"Failed to create isolated KG worktree: {add_res.stderr.strip()}")

    commit_cfg = None
    if not _git(repo, "config", "--get", "user.name").stdout.strip() or not _git(repo, "config", "--get", "user.email").stdout.strip():
        commit_cfg = {"user.name": "Omnibus KG Curator", "user.email": "omnibus-kg@localhost"}

    mr_outcome: dict[str, Any] = {
        "mr_status": "pushed" if push else "staged_local", "pushed": bool(push),
        "auto_merge": False, "mr_iid": None, "mr_url": None, "last_pushed_at": now_iso() if push else None,
    }
    try:
        if coalesce_branch:
            chk = _git(wt_dir, "checkout", "-B", branch)
            if chk.returncode != 0:
                raise RuntimeError(f"git checkout -B failed: {chk.stderr.strip()}")
        wt_resolved = wt_dir.resolve()
        dest = wt_dir / target_rel
        # Verify destination stays strictly inside wt_dir with zero symlink components.
        if wt_dir.is_symlink() or _has_symlink_under(dest, wt_dir) or not dest.resolve().is_relative_to(wt_resolved):
            raise ValueError(f"PASSIVE_MR_PATH_ESCAPE: '{target_rel}' escapes worktree '{wt_dir}'.")
        write_json_atomic(dest, payload)
        if _git(wt_dir, "add", "--", target_rel).returncode != 0:
            raise RuntimeError("git add failed in isolated KG worktree.")
        cached_changed = [l.strip() for l in _git(wt_dir, "diff", "--cached", "--name-only").stdout.splitlines() if l.strip()]
        if cached_changed:
            verdict = verify_passive_mr_diff(cached_changed)
            if not verdict["ok"]:
                raise ValueError(f"PASSIVE_DIFF_GATE_FAILED: {verdict}")
            cmt = _git(wt_dir, "commit", "-m", subject, extra_config=commit_cfg)
            if cmt.returncode != 0:
                raise RuntimeError(f"git commit failed: {cmt.stderr.strip()}")

        commit_sha = _git(wt_dir, "rev-parse", "HEAD").stdout.strip()
        branch_diff = _git(wt_dir, "diff", "--name-only", f"{safe_base}...HEAD")
        changed = [l.strip() for l in branch_diff.stdout.splitlines() if l.strip()] if branch_diff.returncode == 0 else cached_changed
        compare_url = _build_compare_url(repo, safe_base, branch)
        mr_summary = f"### Omnibus KG Update ({tier})\n\n- **Branch:** `{branch}` -> `{safe_base}` (`{commit_sha[:12]}`)\n- **File:** `{target_rel}`\n"

        if open_mr:
            mr_outcome = _attempt_open_passive_mr(
                wt_dir=wt_dir, proposal_id=eff_proposal_id, mrs_dir=mrs_dir, branch_name=branch,
                base_branch=safe_base, remote_url=remote_url, commit_subject=subject,
                mr_summary=mr_summary, changed_files=changed, coalesce_branch=coalesce_branch,
                cooldown_seconds=cooldown_seconds, max_active_pipelines=max_active_pipelines,
                max_open_passive_mrs=max_open_passive_mrs, gitlab_client=gitlab_client,
                gitlab_project_path=gitlab_project_path,
            )
        elif push:
            push_res = _git(wt_dir, "push", "-u", "origin", branch)
            if push_res.returncode != 0:
                raise RuntimeError(f"git push failed: {(push_res.stderr or push_res.stdout).strip()}")
    except Exception:
        _git(repo, "worktree", "remove", "--force", "--", str(wt_dir))
        if wt_dir.exists() and not wt_dir.is_symlink():
            shutil.rmtree(wt_dir, ignore_errors=True)
        raise

    return {
        "status": "staged", "mr_status": mr_outcome["mr_status"], "proposal_id": eff_proposal_id,
        "tier": tier, "branch": branch, "base_branch": safe_base, "commit_sha": commit_sha,
        "worktree_path": str(wt_dir), "changed_files": changed, "compare_url": compare_url,
        "pushed": bool(mr_outcome["pushed"]), "mr_iid": mr_outcome.get("mr_iid"),
        "mr_url": mr_outcome.get("mr_url"), "auto_merge_enabled": False, "auto_merge": False,
        "last_pushed_at": mr_outcome.get("last_pushed_at"),
    }


def stage_tier_file_mutation_mr(
    *,
    tier: str,
    target_path: Path,
    payload: dict[str, Any],
    verb: str,
    slug: str,
    added_or_updated_nodes: list[dict[str, Any]] | None = None,
    added_edges: list[dict[str, Any]] | None = None,
    removed_node_ids: list[str] | None = None,
    push: bool = False,
    open_mr: bool = False,
    cooldown_seconds: int = 120,
    max_active_pipelines: int = 3,
    max_open_passive_mrs: int = 2,
    gitlab_client: Any = None,
    gitlab_project_path: str | None = None,
    apply_local_preview: bool = True,
    preview_path: Path | None = None,
    staged_mrs_dir: Path | None = None,
    home: Path | None = None,
    allow_engine_repo_write: bool = False,
) -> dict[str, Any]:
    """Resolve git repo for ``target_path``, stage MR on an isolated worktree, and record local preview."""
    repo_root, rel_path = resolve_git_repo_and_relpath(target_path)
    base_proc = _git(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    base_branch = base_proc.stdout.strip() if base_proc.returncode == 0 else "main"
    if not base_branch or base_branch == "HEAD":
        base_branch = "main"

    coalesce = bool(open_mr and not slug)
    eff_slug = _slugify(slug) if slug else ("curated-updates" if open_mr else "update")
    branch_name = f"kg/{_slugify(tier)}/{eff_slug}"
    proposal_id = f"{_slugify(tier)}-{eff_slug}"
    subject = f"feat(kg): {verb} {eff_slug} in {tier} knowledge graph"[:72].strip().lower()

    staged = stage_curated_mutation_mr(
        repo_dir=repo_root, relative_target=rel_path.as_posix(), payload=payload, tier=tier,
        commit_subject=subject, branch_name=branch_name, base_branch=base_branch,
        allow_engine_repo_write=allow_engine_repo_write, push=push, open_mr=open_mr,
        coalesce_branch=coalesce, cooldown_seconds=cooldown_seconds,
        max_active_pipelines=max_active_pipelines, max_open_passive_mrs=max_open_passive_mrs,
        gitlab_client=gitlab_client, gitlab_project_path=gitlab_project_path,
        proposal_id=proposal_id, staged_mrs_dir=staged_mrs_dir, home=home,
    )
    clear_staged_preview(repo_root, Path(staged["worktree_path"]))
    record_staged_proposal_and_preview(
        proposal_id=proposal_id, tier=tier, branch=branch_name, commit_sha=staged["commit_sha"],
        base_branch=base_branch, compare_url=staged["compare_url"],
        added_or_updated_nodes=added_or_updated_nodes, added_edges=added_edges,
        removed_node_ids=removed_node_ids, apply_local_preview=apply_local_preview,
        preview_path=preview_path, staged_mrs_dir=staged_mrs_dir, home=home,
        mr_status=staged["mr_status"], mr_iid=staged.get("mr_iid"),
        mr_url=staged.get("mr_url"), last_pushed_at=staged.get("last_pushed_at"),
    )
    return {**staged, "path": str(target_path), "graph_revision": payload.get("graph_revision", "")}


def list_staged_mrs(repo_dir: Path | None = None, *, staged_mrs_dir: Path | None = None, home: Path | None = None) -> list[dict[str, Any]]:
    """List active ``kg/*`` branches in ``repo_dir`` or recorded staged MR receipts when ``repo_dir`` is None."""
    if repo_dir is None:
        return list_staged_proposals(staged_mrs_dir=staged_mrs_dir, home=home)["staged_mrs"]
    res = _git(Path(repo_dir), "branch", "--list", "kg/*")
    if res.returncode != 0:
        return []
    return [{"branch": line.lstrip("*+ ").strip()} for line in res.stdout.splitlines() if line.lstrip("*+ ").strip()]


def clear_staged_preview(repo_dir: Path, worktree_path: Path) -> bool:
    """Cleanly remove a staged KG worktree preview directory."""
    repo = Path(repo_dir).resolve()
    wt = Path(worktree_path)
    if wt.is_symlink():
        raise ValueError(f"Refusing to remove symlink worktree path '{wt}'.")
    wt_resolved = wt.resolve()
    in_kg_worktrees = wt_resolved.parent.name == ".kg-worktrees" and wt_resolved.name.startswith("wt-")
    is_isolated = bool(verify_git_worktree_isolation(wt_resolved, main_repo_dir=repo).get("ok"))
    is_registered = _is_registered_worktree(repo, wt_resolved)
    # Only remove verified linked/registered worktrees or .kg-worktrees preview directories, never arbitrary paths.
    if wt_resolved == repo or not (is_isolated or is_registered or in_kg_worktrees):
        raise ValueError(f"Refusing to remove unverified non-worktree directory '{wt_resolved}'.")
    res = _git(repo, "worktree", "remove", "--force", "--", str(wt_resolved))
    if wt_resolved.exists() and not wt_resolved.is_symlink():
        shutil.rmtree(wt_resolved, ignore_errors=True)
    return res.returncode == 0


__all__ = [
    "TIER_REQUIRES_MR_DEFAULT",
    "apply_staged_preview_overlay",
    "clear_staged_preview",
    "clear_staged_preview_proposals",
    "is_git_backed_tier_file",
    "is_passive_mr_path",
    "list_staged_mrs",
    "list_staged_proposals",
    "load_staged_preview",
    "load_tier_doc_from_rolling_branch",
    "parse_gitlab_remote",
    "record_staged_proposal_and_preview",
    "resolve_git_repo_and_relpath",
    "resolve_preview_file",
    "resolve_staged_mrs_dir",
    "should_stage_mr",
    "stage_curated_mutation_mr",
    "stage_tier_file_mutation_mr",
    "verify_passive_mr_diff",
]
