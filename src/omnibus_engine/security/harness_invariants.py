# SPDX-License-Identifier: Apache-2.0
"""Worktree isolation, disjoint file-scope, and HMAC attestation invariants."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Iterable, Sequence

from omnibus_engine.platform.adapter import get_platform_adapter


def _normalize_scope_path(path_str: str) -> str:
    cleaned = str(path_str).replace("\\", "/").strip().strip("/")
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    return cleaned


def _scopes_overlap(scope_a: str, scope_b: str) -> bool:
    norm_a = _normalize_scope_path(scope_a)
    norm_b = _normalize_scope_path(scope_b)
    if not norm_a or not norm_b:
        return True
    # Two path scopes overlap if they are identical or one is a directory prefix of the other.
    return norm_a == norm_b or norm_a.startswith(f"{norm_b}/") or norm_b.startswith(f"{norm_a}/")


def verify_disjoint_scopes(worker_scopes: dict[str, Sequence[str]]) -> dict[str, Any]:
    """Ensure no two concurrent workers own overlapping path prefixes."""
    workers = sorted(worker_scopes.keys())
    conflicts: list[dict[str, str]] = []
    for i, w_a in enumerate(workers):
        for w_b in workers[i + 1 :]:
            for p_a in worker_scopes[w_a]:
                for p_b in worker_scopes[w_b]:
                    if _scopes_overlap(p_a, p_b):
                        conflicts.append({
                            "worker_a": w_a,
                            "scope_a": _normalize_scope_path(p_a),
                            "worker_b": w_b,
                            "scope_b": _normalize_scope_path(p_b),
                        })
    return {"ok": len(conflicts) == 0, "worker_count": len(workers), "conflicts": conflicts}


def verify_worktree_inodes(worktree_paths: Sequence[Path]) -> dict[str, Any]:
    """Verify every worktree exists and has a distinct OS device/inode identity."""
    adapter = get_platform_adapter()
    seen: dict[tuple[int, int], str] = {}
    duplicates: list[dict[str, str]] = []
    missing: list[str] = []
    identities: dict[str, list[int]] = {}

    for raw in worktree_paths:
        path = Path(raw)
        if not path.exists():
            missing.append(str(path))
            continue
        identity = adapter.file_identity(path)
        identities[str(path)] = [identity[0], identity[1]]
        if identity in seen:
            duplicates.append({"first": seen[identity], "duplicate": str(path)})
        else:
            seen[identity] = str(path)

    return {
        "ok": len(missing) == 0 and len(duplicates) == 0,
        "missing": missing,
        "duplicates": duplicates,
        "identities": identities,
    }


def verify_git_worktree_isolation(worktree_dir: Path, *, main_repo_dir: Path | None = None) -> dict[str, Any]:
    """Verify ``worktree_dir`` is an isolated git worktree rather than the primary checkout."""
    wt = Path(worktree_dir).resolve()
    git_marker = wt / ".git"
    if not git_marker.exists():
        return {"ok": False, "reason": "MISSING_GIT_MARKER", "worktree": str(wt)}
    if main_repo_dir is not None and wt == Path(main_repo_dir).resolve():
        return {"ok": False, "reason": "SAME_AS_MAIN_REPO", "worktree": str(wt)}
    is_linked_file = git_marker.is_file()
    gitdir_target = ""
    if is_linked_file:
        text = git_marker.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            gitdir_target = text.split(":", 1)[1].strip()
    return {
        "ok": is_linked_file and bool(gitdir_target),
        "worktree": str(wt),
        "is_linked_worktree": is_linked_file,
        "gitdir": gitdir_target,
    }


def verify_process_runtime(pid: int) -> dict[str, Any]:
    """Report OS process liveness via the active OOP PlatformAdapter."""
    adapter = get_platform_adapter()
    return {
        "pid": int(pid),
        "alive": adapter.pid_exists(int(pid)),
        "platform": adapter.platform_name,
    }


def hash_files(root_dir: Path, relative_paths: Iterable[str]) -> dict[str, str]:
    """Compute SHA-256 digests for relative files rooted at ``root_dir``."""
    base = Path(root_dir).resolve()
    digests: dict[str, str] = {}
    for rel in sorted({_normalize_scope_path(p) for p in relative_paths}):
        candidate = (base / rel).resolve()
        if not candidate.is_relative_to(base):
            raise ValueError(f"PATH_ESCAPE_BLOCKED: '{rel}' escapes root '{base}'.")
        if candidate.is_file():
            digests[rel] = hashlib.sha256(candidate.read_bytes()).hexdigest()
    return digests


def verify_post_run_scope_and_hashes(
    *,
    root_dir: Path,
    allowed_scopes: Sequence[str],
    touched_files: Sequence[str],
) -> dict[str, Any]:
    """Assert every modified file falls inside ``allowed_scopes`` and return SHA-256 hashes."""
    normalized_allowed = [_normalize_scope_path(s) for s in allowed_scopes if _normalize_scope_path(s)]
    out_of_scope: list[str] = []
    for rel in touched_files:
        norm = _normalize_scope_path(rel)
        if not any(norm == scope or norm.startswith(f"{scope}/") for scope in normalized_allowed):
            out_of_scope.append(norm)
    digests = hash_files(root_dir, touched_files) if not out_of_scope else {}
    return {
        "ok": len(out_of_scope) == 0,
        "out_of_scope": out_of_scope,
        "file_hashes": digests,
    }


def build_attestation_receipt(
    *,
    run_id: str,
    worker_id: str,
    file_hashes: dict[str, str],
    signing_key: bytes,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an HMAC-SHA256 signed execution attestation receipt."""
    body = {
        "schema_version": "2.0.0",
        "run_id": run_id,
        "worker_id": worker_id,
        "attested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "file_hashes": dict(sorted(file_hashes.items())),
        "metadata": dict(metadata or {}),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["signature_hmac_sha256"] = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return body


def verify_attestation_receipt(receipt: dict[str, Any], signing_key: bytes) -> bool:
    """Verify the HMAC-SHA256 signature on an execution attestation receipt."""
    sig = str(receipt.get("signature_hmac_sha256") or "")
    if not sig:
        return False
    body = {k: v for k, v in receipt.items() if k != "signature_hmac_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
