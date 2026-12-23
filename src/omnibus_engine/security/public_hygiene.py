# SPDX-License-Identifier: Apache-2.0
"""Fast, zero-dependency public clean-room hygiene, OPSEC, and Git hook linter."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Sequence

HygieneRule = tuple[str, re.Pattern[str], frozenset[str]]

HYGIENE_RULES_ENV = "OMNIBUS_HYGIENE_RULES_FILE"
HYGIENE_IGNORE_DEFAULTS_ENV = "OMNIBUS_IGNORE_DEFAULT_HYGIENE_RULES"
LOCAL_RULES_REPO_FILENAME = ".omnibus-hygiene.local.json"
LOCAL_RULES_HOME_REL: tuple[str, str] = (".omnibus", "hygiene-rules.local.json")

_VALID_RULE_TARGETS: frozenset[str] = frozenset({"path", "content", "commit_msg"})
_TEXT_ONLY_TARGETS: frozenset[str] = frozenset({"content", "commit_msg"})
_FORBIDDEN_LOCAL_RULES_NAME_RE = re.compile(
    r"(?i)(?:^|/)(?:\.omnibus-hygiene\.local\.json|[^/]*hygiene[^/]*\.local\.json)$"
)
_CUSTOM_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MAX_CUSTOM_RULE_PATTERN_LEN = 512
_MAX_CUSTOM_RULES = 128
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003

# Character-class-escaped built-in patterns prevent self-triggering when CI or hooks scan this module.
GENERIC_HYGIENE_PATTERNS: tuple[HygieneRule, ...] = (
    ("private_lan_ip", re.compile(r"\b19[2]\.16[8]\.\d{1,3}\.\d{1,3}\b"), _VALID_RULE_TARGETS),
    ("gitlab_pat", re.compile(r"\bglp[a]t-[A-Za-z0-9_\-]{20,}\b"), _VALID_RULE_TARGETS),
    ("github_pat", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_p[a]t_[A-Za-z0-9_]{20,})\b"), _VALID_RULE_TARGETS),
    ("aws_key", re.compile(r"\bAKI[A][0-9A-Z]{16}\b"), _VALID_RULE_TARGETS),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVA[T]E KEY(?: BLOCK)?-----"), _TEXT_ONLY_TARGETS),
)
OPSEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple((rid, pat) for rid, pat, _ in GENERIC_HYGIENE_PATTERNS)
CONVENTIONAL_COMMIT_SUBJECT_RE = re.compile(
    r"^(?:feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(?:\([a-z0-9_./-]+\))?!?: [a-z0-9].+$"
)

_SCISSOR_LINE_RE = re.compile(r"^# -+ >8 -+")
_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"})
_KG_BOUNDARY_FILENAMES = frozenset({"curated-graph.json", "knowledge-graph.json"})
_TIER_RANK: dict[str, int] = {"company": 10, "group": 20, "personal": 30}
_FALLBACK_URI_CRED_RE = re.compile(
    r"[a-z][a-z0-9+.\-]*://[^\s@/?#\"'<>()]*:[^\s?#\"'<>]+@[A-Za-z0-9.\-\[:][^\s\"'<>]*",
    re.IGNORECASE,
)
_DEFAULT_HOOK_CMD_PREFIX = "python3 scripts/lint_public_hygiene.py"
_HOOK_MANAGED_MARKER = "# Managed by Omnibus public-hygiene pre-commit linter"
_PYTHON_LOOKUP_SHIM = (
    'if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then\n'
    "  PY=python3\n"
    'elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then\n'
    "  PY=python\n"
    "else\n"
    '  echo "ERROR: Python 3 is required for Omnibus public-hygiene Git hooks." >&2\n'
    "  exit 1\n"
    "fi\n"
)


def _hit(rule: str, path: str, line: int, location: str, **extra: Any) -> dict[str, Any]:
    return {"rule": rule, "path": path, "line": line, "location": location, **extra}


def _report(mode: str, violations: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {"ok": len(violations) == 0, "mode": mode, "violation_count": len(violations), "violations": violations, **extra}


def _is_symlink_or_reparse(path: Path) -> bool:
    """Return True when path is a symlink or a directory junction/reparse mount point."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if callable(is_junction) and is_junction(str(path)):
            return True
        return getattr(os.lstat(path), "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT
    except OSError:
        return False


def is_forbidden_local_rules_path(rel_path: str) -> bool:
    """Return True if a relative path refers to a private local-only hygiene rules file."""
    rel = str(rel_path or "").replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return bool(rel and _FORBIDDEN_LOCAL_RULES_NAME_RE.search(rel))


def _default_home_rules_path() -> Path | None:
    omnibus_home = os.environ.get("OMNIBUS_HOME", "").strip()
    if omnibus_home:
        return Path(omnibus_home).expanduser() / LOCAL_RULES_HOME_REL[1]
    try:
        return Path.home().joinpath(*LOCAL_RULES_HOME_REL)
    except (OSError, RuntimeError):
        return None


def discover_local_hygiene_rule_files(
    *, repo_root: Path | None = None, explicit_files: Sequence[Path | str] | None = None, include_defaults: bool = True
) -> list[Path]:
    """Discover unique, existing, regular, non-symlink local hygiene rules JSON files."""
    root = Path(repo_root).resolve() if repo_root is not None else None
    ignore_defaults = os.environ.get(HYGIENE_IGNORE_DEFAULTS_ENV, "").strip().lower() in _TRUTHY_ENV_VALUES
    use_defaults = bool(include_defaults) and not ignore_defaults
    discovered: list[Path] = []
    seen: set[Path] = set()

    def _add(raw_path: Path | str, *, required: bool, label: str, expand: bool = True) -> None:
        cand = Path(str(raw_path)).expanduser() if expand else Path(raw_path)
        # Resolve relative rule paths against repo_root when not present relative to cwd.
        if root is not None and not cand.is_absolute() and not cand.exists():
            cand = root / cand
        if _is_symlink_or_reparse(cand):
            raise ValueError(f"Refusing symlinked hygiene rules file ({label}): {cand.name}")
        if not cand.is_file():
            if required:
                raise ValueError(f"Hygiene rules file not found or not a regular file ({label}): {cand.name}")
            return
        resolved = cand.resolve()
        if resolved not in seen:
            seen.add(resolved)
            discovered.append(resolved)

    for raw_item in explicit_files or ():
        cleaned = str(raw_item).strip()
        if not cleaned:
            raise ValueError("Empty hygiene rules file path.")
        _add(cleaned, required=True, label="explicit")
    for entry in os.environ.get(HYGIENE_RULES_ENV, "").split(os.pathsep):
        cleaned = entry.strip()
        if cleaned:
            _add(cleaned, required=True, label=HYGIENE_RULES_ENV)
    if use_defaults:
        if root is not None:
            _add(root / LOCAL_RULES_REPO_FILENAME, required=False, label="repo-local", expand=False)
        home_rules = _default_home_rules_path()
        if home_rules is not None:
            _add(home_rules, required=False, label="home-local", expand=False)
    return discovered


def _parse_local_rules_payload(payload: Any, *, source_name: str) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        if "schema_version" in payload and str(payload["schema_version"]).strip() != "1":
            raise ValueError(f"Unsupported local hygiene rules schema_version in {source_name}")
        raw_rules = payload.get("rules")
        if not isinstance(raw_rules, list):
            raise ValueError(f"Local hygiene rules object must declare a 'rules' list in {source_name}")
        return raw_rules
    raise ValueError(f"Local hygiene rules must be a JSON object or rule array in {source_name}")


def load_local_hygiene_rules(
    *, repo_root: Path | None = None, explicit_files: Sequence[Path | str] | None = None, include_defaults: bool = True
) -> tuple[HygieneRule, ...]:
    """Load and validate strictly local-only custom regex hygiene rules from disk."""
    rule_files = discover_local_hygiene_rule_files(
        repo_root=repo_root, explicit_files=explicit_files, include_defaults=include_defaults
    )
    loaded: list[HygieneRule] = []
    for rules_path in rule_files:
        try:
            payload = json.loads(rules_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Failed to read local hygiene rules JSON ({rules_path.name}): {exc}") from exc
        for idx, item in enumerate(_parse_local_rules_payload(payload, source_name=rules_path.name)):
            if len(loaded) >= _MAX_CUSTOM_RULES:
                raise ValueError(f"Local hygiene rules exceed maximum limit of {_MAX_CUSTOM_RULES}")
            if not isinstance(item, dict):
                raise ValueError(f"Local hygiene rule #{idx} in {rules_path.name} must be a JSON object")
            raw_id = item.get("id")
            if not isinstance(raw_id, str) or not _CUSTOM_RULE_ID_RE.match(raw_id):
                raise ValueError(f"Invalid rule 'id' at index {idx} in {rules_path.name}")
            raw_pat = item.get("pattern")
            # Reject non-string, empty, or overly long regex patterns to bound compile/scan cost.
            if not isinstance(raw_pat, str) or not raw_pat or len(raw_pat) > _MAX_CUSTOM_RULE_PATTERN_LEN:
                raise ValueError(f"Invalid or overly long 'pattern' for local rule '{raw_id}'")
            try:
                compiled = re.compile(raw_pat)
            except re.error as exc:
                raise ValueError(f"Invalid regex for local rule '{raw_id}': {exc}") from exc
            raw_targets = item.get("targets")
            if raw_targets is None:
                targets = _VALID_RULE_TARGETS
            else:
                # Require a non-empty list of valid targets (path, content, commit_msg).
                if (
                    not isinstance(raw_targets, list)
                    or not raw_targets
                    or any(not isinstance(t, str) or t not in _VALID_RULE_TARGETS for t in raw_targets)
                ):
                    raise ValueError(f"Invalid 'targets' for local rule '{raw_id}'")
                targets = frozenset(raw_targets)
            loaded.append((raw_id, compiled, targets))
    return tuple(loaded)


def _resolve_local_rules(
    *, repo_root: Path | None = None, rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True, extra_rules: Sequence[HygieneRule] | None = None,
) -> tuple[HygieneRule, ...]:
    if extra_rules is not None and rules_files is None:
        return tuple(extra_rules)
    disk = load_local_hygiene_rules(
        repo_root=repo_root, explicit_files=rules_files, include_defaults=include_default_local_rules
    )
    return disk + (tuple(extra_rules) if extra_rules is not None else ())


def _find_uri_credentials(text: str) -> list[str]:
    try:
        from omnibus_engine.security.boundary_linter import scan_git_remote_credentials
        return scan_git_remote_credentials(text)
    except ImportError:
        return _FALLBACK_URI_CRED_RE.findall(text or "")


def _lint_kg_payload_fallback(payload: dict[str, Any], rel_path: str, *, target_tier: str = "company") -> dict[str, Any]:
    tier_norm = target_tier.strip().lower()
    target_rank = _TIER_RANK.get(tier_norm, 10)
    violations: list[dict[str, str]] = []
    if _FALLBACK_URI_CRED_RE.search(json.dumps(payload, sort_keys=True, ensure_ascii=False)):
        violations.append({"code": "GIT_URL_CREDENTIALS", "path": "$"})
    for idx, node in enumerate(payload.get("nodes") if isinstance(payload.get("nodes"), list) else []):
        if not isinstance(node, dict):
            continue
        raw_prov = node.get("provenance_tier") if node.get("provenance_tier") is not None else node.get("tier")
        prov = str(raw_prov).strip().lower() if raw_prov is not None else tier_norm
        if prov not in _TIER_RANK:
            violations.append({"code": "UNKNOWN_PROVENANCE_TIER", "path": f"$.nodes[{idx}]"})
        elif _TIER_RANK[prov] > target_rank:
            violations.append({"code": "NO_WRITE_DOWN_PROVENANCE", "path": f"$.nodes[{idx}]"})
    return {"ok": len(violations) == 0, "file": rel_path, "violation_count": len(violations), "violations": violations}


def _lint_kg_file_on_disk(path: Path, rel_path: str, *, target_tier: str = "company") -> dict[str, Any]:
    try:
        from omnibus_engine.security.boundary_linter import lint_file
        return lint_file(path, target_tier=target_tier)
    except ImportError:
        return _lint_kg_staged_text(rel_path, path.read_text(encoding="utf-8", errors="replace"), target_tier=target_tier)


def _lint_kg_staged_text(rel_path: str, text: str, *, target_tier: str = "company") -> dict[str, Any]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return {"ok": False, "file": rel_path, "violation_count": 1, "violations": [{"code": "INVALID_JSON", "path": "$"}]}
    if not isinstance(payload, dict):
        return {"ok": False, "file": rel_path, "violation_count": 1, "violations": [{"code": "INVALID_JSON", "path": "$"}]}
    try:
        from omnibus_engine.security.boundary_linter import lint_graph_payload
        report = lint_graph_payload(payload, target_tier=target_tier)
        report["file"] = rel_path
        return report
    except ImportError:
        return _lint_kg_payload_fallback(payload, rel_path, target_tier=target_tier)


def _run_git(repo_root: Path, git_args: Sequence[str], *, timeout: int = 30) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", *git_args], cwd=str(repo_root), capture_output=True, check=False, timeout=timeout)


def _normalize_git_path(raw: str) -> str:
    try:
        from omnibus_engine.platform.adapter import get_platform_adapter
        return get_platform_adapter().normalize_git_path(raw)
    except ImportError:
        return raw


def _chmod_exec(path: Path) -> None:
    try:
        from omnibus_engine.platform.adapter import get_platform_adapter
        get_platform_adapter().chmod_if_supported(path, 0o755)
    except ImportError:
        try:
            os.chmod(path, 0o755)
        except OSError:
            pass


def _resolve_git_path(repo_root: Path, rev_parse_args: Sequence[str]) -> Path | None:
    cp = _run_git(repo_root, ["rev-parse", *rev_parse_args])
    raw = cp.stdout.decode("utf-8", errors="replace").strip() if cp.returncode == 0 else ""
    if not raw:
        return None
    target = Path(_normalize_git_path(raw))
    return target if target.is_absolute() else (repo_root / target).resolve()


def _is_binary_bytes(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def scan_text_for_public_hygiene(
    rel_path: str, text: str, *, include_uri_creds: bool = False, content_target: str = "content",
    repo_root: Path | None = None, rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True, extra_rules: Sequence[HygieneRule] | None = None,
) -> list[dict[str, Any]]:
    """Scan a relative path and text body against generic built-in and optional local-only rules."""
    rel = str(rel_path or "").replace("\\", "/")
    local_rules = _resolve_local_rules(
        repo_root=repo_root, rules_files=rules_files,
        include_default_local_rules=include_default_local_rules, extra_rules=extra_rules,
    )
    active_rules = GENERIC_HYGIENE_PATTERNS + local_rules
    findings: list[dict[str, Any]] = []
    if rel and content_target != "commit_msg":
        if is_forbidden_local_rules_path(rel):
            findings.append(_hit("forbidden_local_rules_file", rel, 0, "path"))
        for rule_name, pattern, targets in active_rules:
            if "path" in targets and pattern.search(rel):
                findings.append(_hit(rule_name, rel, 0, "path"))
    for line_no, line in enumerate((text or "").splitlines(), start=1):
        for rule_name, pattern, targets in active_rules:
            if content_target in targets and pattern.search(line):
                findings.append(_hit(rule_name, rel, line_no, content_target))
        if include_uri_creds and _find_uri_credentials(line):
            findings.append(_hit("embedded_uri_credentials", rel, line_no, content_target))
    return findings


def scan_commit_message(
    message: str, *, require_conventional: bool = True, repo_root: Path | None = None,
    rules_files: Sequence[Path | str] | None = None, include_default_local_rules: bool = True,
    extra_rules: Sequence[HygieneRule] | None = None,
) -> list[dict[str, Any]]:
    """Validate Conventional Commit subject format and scan commit messages for hygiene leaks."""
    normalized = (message or "").replace("\r\n", "\n").replace("\r", "\n")
    active_lines: list[str] = []
    for line in normalized.splitlines():
        if _SCISSOR_LINE_RE.match(line):
            break
        if not line.startswith("#"):
            active_lines.append(line)

    cleaned = "\n".join(active_lines)
    subject, subject_line = "", 0
    for idx, line in enumerate(active_lines, start=1):
        if line.strip():
            subject, subject_line = line.strip(), idx
            break

    findings: list[dict[str, Any]] = []
    if require_conventional:
        if not subject:
            findings.append(_hit("conventional_commit_subject", "COMMIT_MSG", 1, "commit_subject"))
        elif not subject.startswith(("Merge ", "Revert ")) and not CONVENTIONAL_COMMIT_SUBJECT_RE.match(subject):
            findings.append(_hit("conventional_commit_subject", "COMMIT_MSG", subject_line, "commit_subject"))
    findings.extend(
        scan_text_for_public_hygiene(
            "COMMIT_MSG", cleaned, include_uri_creds=True, content_target="commit_msg",
            repo_root=repo_root, rules_files=rules_files,
            include_default_local_rules=include_default_local_rules, extra_rules=extra_rules,
        )
    )
    return findings


def _scan_blob_bytes(
    rel_path: str, raw: bytes, *, check_lf: bool, check_kg_boundaries: bool,
    local_rules: tuple[HygieneRule, ...], disk_path: Path | None = None, target_tier: str = "company",
) -> list[dict[str, Any]]:
    if _is_binary_bytes(raw):
        return scan_text_for_public_hygiene(rel_path, "", include_uri_creds=False, extra_rules=local_rules)
    findings: list[dict[str, Any]] = []
    if check_lf and b"\r\n" in raw:
        findings.append(_hit("crlf_line_endings", rel_path, 0, "file"))
    text = raw.decode("utf-8", errors="replace")
    findings.extend(scan_text_for_public_hygiene(rel_path, text, include_uri_creds=False, extra_rules=local_rules))
    if check_kg_boundaries and Path(rel_path).name in _KG_BOUNDARY_FILENAMES:
        kg_report = (
            _lint_kg_file_on_disk(disk_path, rel_path, target_tier=target_tier)
            if disk_path is not None
            else _lint_kg_staged_text(rel_path, text, target_tier=target_tier)
        )
        if not kg_report.get("ok"):
            for viol in kg_report.get("violations") or []:
                code = str(viol.get("code") or "kg_boundary_violation").lower()
                findings.append(_hit(f"kg_boundary:{code}", rel_path, 0, str(viol.get("path") or "$")))
    return findings


def scan_files(
    paths: Sequence[Path], *, repo_root: Path | None = None, check_lf: bool = True, check_kg_boundaries: bool = True,
    rules_files: Sequence[Path | str] | None = None, include_default_local_rules: bool = True,
    extra_rules: Sequence[HygieneRule] | None = None,
) -> dict[str, Any]:
    """Scan files or directories on disk for CRLF, generic/local hygiene leaks, and KG boundaries."""
    root = Path(repo_root).resolve() if repo_root is not None else None
    local_rules = _resolve_local_rules(
        repo_root=root, rules_files=rules_files,
        include_default_local_rules=include_default_local_rules, extra_rules=extra_rules,
    )
    expanded: list[Path] = []
    for raw_item in paths:
        item = Path(raw_item)
        # Resolve relative scan paths against repo_root when they do not exist relative to cwd.
        if root is not None and not item.is_absolute() and not item.exists():
            item = root / item
        if item.is_dir():
            expanded.extend(child for child in sorted(item.rglob("*")) if child.is_file())
        elif item.is_file():
            expanded.append(item)

    checked, findings = 0, []
    for target in expanded:
        rel_parts, rel_path = target.parts, target.as_posix()
        if root is not None:
            try:
                rel_obj = target.resolve().relative_to(root)
                rel_parts, rel_path = rel_obj.parts, rel_obj.as_posix()
            except ValueError:
                pass
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        checked += 1
        findings.extend(_scan_blob_bytes(
            rel_path, target.read_bytes(), check_lf=check_lf,
            check_kg_boundaries=check_kg_boundaries, local_rules=local_rules, disk_path=target,
        ))
    return _report("files", findings, files_checked=checked, local_rules_loaded=len(local_rules))


def scan_staged_git_files(
    repo_root: Path, *, check_lf: bool = True, check_kg_boundaries: bool = True,
    rules_files: Sequence[Path | str] | None = None, include_default_local_rules: bool = True,
    extra_rules: Sequence[HygieneRule] | None = None,
) -> dict[str, Any]:
    """Scan exact staged Git index blobs via ``git diff --cached`` and ``git show :<path>``."""
    root = Path(repo_root).resolve()
    local_rules = _resolve_local_rules(
        repo_root=root, rules_files=rules_files,
        include_default_local_rules=include_default_local_rules, extra_rules=extra_rules,
    )
    diff_cp = _run_git(root, ["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"])
    if diff_cp.returncode != 0:
        err = diff_cp.stderr.decode("utf-8", errors="replace").strip()
        return _report("staged", [_hit("git_diff_failed", "", 0, "git")], files_checked=0, local_rules_loaded=len(local_rules), error=err)

    staged_paths = [raw.decode("utf-8", errors="surrogateescape").replace("\\", "/") for raw in diff_cp.stdout.split(b"\x00") if raw]
    checked, findings = 0, []
    for rel_posix in staged_paths:
        if any(part in _SKIP_DIRS for part in Path(rel_posix).parts):
            continue
        blob_cp = _run_git(root, ["show", f":{rel_posix}"])
        if blob_cp.returncode != 0:
            # Skip gitlink submodule entries (mode 160000) which have no index blob payload.
            stage_cp = _run_git(root, ["ls-files", "--stage", "--", rel_posix])
            if stage_cp.returncode == 0 and stage_cp.stdout.startswith(b"160000 "):
                continue
            findings.append(_hit("git_show_failed", rel_posix, 0, "git"))
            continue
        checked += 1
        findings.extend(_scan_blob_bytes(
            rel_posix, blob_cp.stdout, check_lf=check_lf, check_kg_boundaries=check_kg_boundaries, local_rules=local_rules
        ))
    return _report("staged", findings, files_checked=checked, local_rules_loaded=len(local_rules))


def scan_git_remotes(repo_root: Path) -> dict[str, Any]:
    """Inspect ``.git/config`` (worktree-aware) and ``.gitmodules`` for embedded URI credentials."""
    root = Path(repo_root).resolve()
    common_dir = _resolve_git_path(root, ["--git-common-dir"])
    git_dir = _resolve_git_path(root, ["--git-dir"])
    if common_dir is None and (root / ".git").is_dir():
        common_dir = (root / ".git").resolve()

    targets: list[tuple[str, Path]] = [(".git/config", common_dir / "config")] if common_dir is not None else []
    # Include worktree-local config.worktree when running inside a linked Git worktree.
    if git_dir is not None and common_dir is not None and git_dir != common_dir:
        if (git_dir / "config.worktree").is_file():
            targets.append((".git/config.worktree", git_dir / "config.worktree"))
    targets.append((".gitmodules", root / ".gitmodules"))

    checked, findings = 0, []
    for label, cfg_path in targets:
        if not cfg_path.is_file():
            continue
        checked += 1
        for line_no, line in enumerate(cfg_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            if _find_uri_credentials(line):
                findings.append(_hit("embedded_uri_credentials", label, line_no, "git_remote"))
    extra: dict[str, Any] = {"files_checked": checked}
    if findings:
        extra["remediation"] = "Remove embedded credentials via: git remote set-url <remote> <clean-url>"
    return _report("git-remotes", findings, **extra)


def scan_git_log_messages(
    repo_root: Path, rev_range: str, *, require_conventional: bool = False,
    rules_files: Sequence[Path | str] | None = None, include_default_local_rules: bool = True,
    extra_rules: Sequence[HygieneRule] | None = None,
) -> dict[str, Any]:
    """Scan commit messages across a Git revision range for public clean-room hygiene leaks."""
    root = Path(repo_root).resolve()
    cleaned_range = str(rev_range or "").strip()
    if not cleaned_range or cleaned_range.startswith("-"):
        raise ValueError(f"Invalid Git revision range: {rev_range!r}")

    local_rules = _resolve_local_rules(
        repo_root=root, rules_files=rules_files,
        include_default_local_rules=include_default_local_rules, extra_rules=extra_rules,
    )
    cp = _run_git(root, ["log", "--format=%H%x1f%B%x1e", cleaned_range, "--"])
    if cp.returncode != 0:
        err = cp.stderr.decode("utf-8", errors="replace").strip()
        return _report("git-log", [_hit("git_log_failed", "", 0, "git")], rev_range=cleaned_range, commits_checked=0, local_rules_loaded=len(local_rules), error=err)

    commits_checked, findings = 0, []
    for record in cp.stdout.decode("utf-8", errors="replace").split("\x1e"):
        if "\x1f" not in record:
            continue
        commit_sha, body = record.split("\x1f", 1)
        commit_sha = commit_sha.strip()
        if not commit_sha:
            continue
        commits_checked += 1
        for hit in scan_commit_message(body, require_conventional=require_conventional, extra_rules=local_rules):
            findings.append(_hit(hit["rule"], f"commit:{commit_sha[:12]}", hit["line"], hit["location"], commit=commit_sha))
    return _report("git-log", findings, rev_range=cleaned_range, commits_checked=commits_checked, local_rules_loaded=len(local_rules))


def _render_hook_shim(command_prefix: str, flag_args: str) -> str:
    prefix = str(command_prefix or _DEFAULT_HOOK_CMD_PREFIX).strip()
    header = f"#!/bin/sh\n{_HOOK_MANAGED_MARKER}\nset -eu\n"
    if prefix == _DEFAULT_HOOK_CMD_PREFIX:
        return (
            header + _PYTHON_LOOKUP_SHIM
            + 'if [ -f "scripts/lint_public_hygiene.py" ]; then\n'
            + f'  exec "$PY" scripts/lint_public_hygiene.py {flag_args}\n'
            + "else\n"
            + f'  exec "$PY" -m omnibus_engine.cli mls hygiene-lint {flag_args}\n'
            + "fi\n"
        )
    if prefix.startswith(("python3 ", "python ")):
        rest = prefix.split(" ", 1)[1].strip()
        return header + _PYTHON_LOOKUP_SHIM + f'exec "$PY" {rest} {flag_args}\n'
    return header + f"exec {prefix} {flag_args}\n"


def install_git_hooks(repo_root: Path, *, command_prefix: str = _DEFAULT_HOOK_CMD_PREFIX) -> dict[str, Any]:
    """Install LF-normalized POSIX shims for ``pre-commit``, ``commit-msg``, and ``pre-push``."""
    root = Path(repo_root).resolve()
    hooks_dir = _resolve_git_path(root, ["--git-path", "hooks"])
    if hooks_dir is None:
        raise ValueError(f"Unable to resolve Git hooks directory for repository: {root}")
    hooks_dir.mkdir(parents=True, exist_ok=True)

    installed, backed_up = [], []
    for hook_name, flag_args in (("pre-commit", "--staged"), ("commit-msg", '--commit-msg "$1"'), ("pre-push", "--git-remotes")):
        hook_path = hooks_dir / hook_name
        if hook_path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked Git hook: {hook_path}")
        if hook_path.is_file() and _HOOK_MANAGED_MARKER not in hook_path.read_text(encoding="utf-8", errors="replace"):
            backup_path = hooks_dir / f"{hook_name}.pre-omnibus.bak"
            if not backup_path.exists():
                backup_path.write_bytes(hook_path.read_bytes())
                backed_up.append(str(backup_path))
        with open(hook_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(_render_hook_shim(command_prefix, flag_args))
        _chmod_exec(hook_path)
        installed.append(str(hook_path))
    return {"ok": True, "mode": "install-hooks", "hooks_dir": str(hooks_dir), "installed": installed, "backed_up": backed_up}


def configure_hygiene_parser(parser: argparse.ArgumentParser) -> None:
    """Attach shared public-hygiene CLI arguments to an ``argparse.ArgumentParser``."""
    parser.add_argument("--staged", action="store_true", help="Scan staged Git index blobs.")
    parser.add_argument("--commit-msg", default=None, metavar="PATH", help="Scan a Git commit message file.")
    parser.add_argument("--git-remotes", action="store_true", help="Scan .git/config and .gitmodules for embedded credentials.")
    parser.add_argument("--check-git-log", default=None, metavar="REV_RANGE", help="Scan commit messages in a Git rev range.")
    parser.add_argument("--install-hooks", action="store_true", help="Install pre-commit, commit-msg, and pre-push Git hooks.")
    parser.add_argument("--no-lf-check", action="store_true", help="Skip CRLF line-ending checks.")
    parser.add_argument("--no-conventional", action="store_true", help="Skip Conventional Commit subject enforcement.")
    parser.add_argument("--rules-file", dest="rules_files", action="append", default=None, metavar="PATH", help="Optional local-only JSON hygiene rules file (repeatable).")
    parser.add_argument("--no-default-rules", action="store_true", help="Disable auto-discovery of default local hygiene rules files.")
    parser.add_argument("--repo-root", default=".", help="Repository root directory (defaults to current working directory).")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("files", nargs="*", help="Optional files or directories to scan directly.")


def _emit_hygiene_result(report: dict[str, Any], *, as_json: bool) -> int:
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    elif report.get("ok"):
        print(f"[public-hygiene] OK ({report.get('mode', 'hygiene')})")
    else:
        violations = report.get("violations") or []
        print(f"[public-hygiene] BLOCKED: {len(violations)} violation(s) in {report.get('mode', 'hygiene')}:", file=sys.stderr)
        for item in violations:
            line_part = f":{item['line']}" if item.get("line") else ""
            print(f"  - [{item.get('rule')}] {item.get('path')}{line_part} ({item.get('location')})", file=sys.stderr)
        if report.get("error"):
            print(f"  error: {report['error']}", file=sys.stderr)
        if report.get("remediation"):
            print(f"  remediation: {report['remediation']}", file=sys.stderr)
    return 0 if report.get("ok") else 1


def execute_hygiene_args(args: argparse.Namespace) -> int:
    """Execute parsed public-hygiene CLI arguments and return 0 on pass or 1 on violation/error."""
    repo_root = Path(args.repo_root).resolve()
    check_lf, require_conv = not bool(args.no_lf_check), not bool(args.no_conventional)
    as_json = bool(getattr(args, "json_output", False))
    rules_files = getattr(args, "rules_files", None)
    include_defaults = not bool(getattr(args, "no_default_rules", False))
    rule_kw: dict[str, Any] = {"rules_files": rules_files, "include_default_local_rules": include_defaults}

    reports: list[dict[str, Any]] = []
    try:
        if args.install_hooks:
            reports.append(install_git_hooks(repo_root))
        if args.staged:
            reports.append(scan_staged_git_files(repo_root, check_lf=check_lf, **rule_kw))
        if args.commit_msg is not None:
            msg_path = Path(args.commit_msg)
            # Fall back to repo-relative lookup when --repo-root differs from the caller's cwd.
            if not msg_path.is_absolute() and not msg_path.is_file() and (repo_root / msg_path).is_file():
                msg_path = repo_root / msg_path
            if not msg_path.is_file():
                reports.append(_report("commit-msg", [_hit("missing_commit_msg_file", str(msg_path), 0, "file")]))
            else:
                local_rules = load_local_hygiene_rules(repo_root=repo_root, explicit_files=rules_files, include_defaults=include_defaults)
                hits = scan_commit_message(msg_path.read_text(encoding="utf-8", errors="replace"), require_conventional=require_conv, extra_rules=local_rules)
                reports.append(_report("commit-msg", hits, local_rules_loaded=len(local_rules)))
        if args.git_remotes:
            reports.append(scan_git_remotes(repo_root))
        if args.check_git_log is not None:
            reports.append(scan_git_log_messages(repo_root, args.check_git_log, require_conventional=False, **rule_kw))
        if args.files:
            reports.append(scan_files([Path(p) for p in args.files], repo_root=repo_root, check_lf=check_lf, **rule_kw))
        if not reports:
            reports.append(scan_staged_git_files(repo_root, check_lf=check_lf, **rule_kw))
    except ValueError as exc:
        return _emit_hygiene_result(_report("hygiene", [_hit("hygiene_error", "", 0, "cli")], error=str(exc)), as_json=as_json)

    if len(reports) == 1:
        return _emit_hygiene_result(reports[0], as_json=as_json)
    all_violations = [v for rep in reports for v in (rep.get("violations") or [])]
    combined = _report("combined", all_violations, checks=reports)
    combined["ok"] = all(bool(rep.get("ok")) for rep in reports)
    return _emit_hygiene_result(combined, as_json=as_json)


def run_hygiene_cli(argv: Sequence[str] | None = None, *, prog: str = "omnibus mls hygiene-lint") -> int:
    """Standalone CLI entrypoint shared by ``scripts/lint_public_hygiene.py`` and ``omnibus mls hygiene-lint``."""
    parser = argparse.ArgumentParser(prog=prog, description="Public clean-room hygiene, OPSEC, and Git hook linter.")
    configure_hygiene_parser(parser)
    return execute_hygiene_args(parser.parse_args(list(argv) if argv is not None else None))


__all__ = [
    "CONVENTIONAL_COMMIT_SUBJECT_RE", "GENERIC_HYGIENE_PATTERNS", "HYGIENE_IGNORE_DEFAULTS_ENV",
    "HYGIENE_RULES_ENV", "LOCAL_RULES_HOME_REL", "LOCAL_RULES_REPO_FILENAME", "OPSEC_PATTERNS",
    "configure_hygiene_parser", "discover_local_hygiene_rule_files", "execute_hygiene_args",
    "install_git_hooks", "is_forbidden_local_rules_path", "load_local_hygiene_rules", "run_hygiene_cli",
    "scan_commit_message", "scan_files", "scan_git_log_messages", "scan_git_remotes",
    "scan_staged_git_files", "scan_text_for_public_hygiene",
]
