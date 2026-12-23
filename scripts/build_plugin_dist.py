# SPDX-License-Identifier: Apache-2.0
"""Build and validate a standalone Tier 2 root-level Antigravity plugin distribution.

Materializes a clean, zero-preinstall root plugin snapshot (``plugin.json``,
``mcp_config.json``, ``hooks.json``, ``LICENSE``, ``NOTICE.md``, ``README.md``,
``assets/``, ``rules/``, ``agents/``, ``skills/``, and ``scripts/{bootstrap_mcp,run_hook}.py``)
suitable for ``agy plugin install https://github.com/nahallacman/omnibus-plugin``
or a standalone ``plugin-dist`` branch, without mutating the repository's tracked
Tier 1 ``plugin/`` directory.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tomllib
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
TIER2_MCP_SCRIPT = "scripts/bootstrap_mcp.py"
TIER2_HOOK_SCRIPT = "scripts/run_hook.py"
TIER2_LAUNCHER_SCRIPT = "scripts/launch_python.cjs"
SUPPORTED_LAUNCHERS = ("agy-node", "node", "python3")

_ALLOWED_PLUGIN_KEYS = frozenset({
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
})
_KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_ALLOWED_HOOK_EVENTS = frozenset({
    "SessionStart",
    "PreInvocation",
    "PreToolUse",
    "PostToolUse",
    "PostInvocation",
    "Stop",
})
_GROUPED_HOOK_EVENTS = frozenset({"PreToolUse", "PostToolUse"})
_FLAT_HOOK_EVENTS = frozenset({"SessionStart", "PreInvocation", "PostInvocation", "Stop"})
_COPY_SKIP_NAMES = frozenset({
    "__pycache__",
    ".DS_Store",
    "__init__.py",
    "hooks.template.json",
    "hooks.json",
    "marketplace.template.json",
    "mcp_config.json",
})
_COPY_SKIP_SUFFIXES = frozenset({".pyc", ".pyo"})
_TEXT_SUFFIXES = frozenset({".py", ".cjs", ".json", ".yml", ".yaml", ".toml", ".md", ".txt", ".svg", ".sh"})
_COMPLIANCE_TEXT_FILES = frozenset({"LICENSE", "NOTICE.md", "PRIVACY.md", "SECURITY.md", "README.md"})
_FORBIDDEN_DIST_PATHS = (
    "hooks.template.json",
    "marketplace.template.json",
    "__init__.py",
    ".gitlab-ci.yml",
    ".agents",
    ".ai",
    ".gemini",
    "AGENTS.md",
    "GEMINI.md",
)
HYGIENE_RULES_ENV = "OMNIBUS_HYGIENE_RULES_FILE"
HYGIENE_IGNORE_DEFAULTS_ENV = "OMNIBUS_IGNORE_DEFAULT_HYGIENE_RULES"
LOCAL_RULES_REPO_FILENAME = ".omnibus-hygiene.local.json"
LOCAL_RULES_HOME_REL: tuple[str, str] = (".omnibus", "hygiene-rules.local.json")
_VALID_RULE_TARGETS: frozenset[str] = frozenset({"path", "content", "commit_msg"})
_ALL_TARGETS = _VALID_RULE_TARGETS
_TEXT_ONLY_TARGETS: frozenset[str] = frozenset({"content", "commit_msg"})
_FORBIDDEN_LOCAL_RULES_NAME_RE = re.compile(
    r"(?i)(?:^|/)(?:\.omnibus-hygiene\.local\.json|[^/]*hygiene[^/]*\.local\.json)$"
)
_CUSTOM_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MAX_CUSTOM_RULE_PATTERN_LEN = 512
_MAX_CUSTOM_RULES = 128
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

# Character-class-escaped generic built-in rules prevent self-triggering when CI scans this script.
_GENERIC_HYGIENE_PATTERNS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("private_lan_ip", re.compile(r"\b19[2]\.16[8]\.\d{1,3}\.\d{1,3}\b"), _ALL_TARGETS),
    ("gitlab_pat", re.compile(r"\bglp[a]t-[A-Za-z0-9_\-]{20,}\b"), _ALL_TARGETS),
    ("github_pat", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_p[a]t_[A-Za-z0-9_]{20,})\b"), _ALL_TARGETS),
    ("aws_key", re.compile(r"\bAKI[A][0-9A-Z]{16}\b"), _ALL_TARGETS),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVA[T]E KEY(?: BLOCK)?-----"), _TEXT_ONLY_TARGETS),
)
_OPSEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (rule_id, pattern) for rule_id, pattern, _targets in _GENERIC_HYGIENE_PATTERNS
)
_HARDCODED_ABS_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|/Users/|/home/|C:/dev/|C:/Users/)")
_HOOKS_MANIFEST_NAME = "hooks" + ".json"
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_DIST_CLEAN_MARKERS = ("plugin.json", "mcp_config.json", ".git")


def _write_lf_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n")
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(normalized)


def _copy_normalized_file(src: Path, dst: Path, *, executable: bool = False) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    raw = src.read_bytes()
    # Normalize CRLF to LF for text artifacts and compliance files while preserving binary payloads verbatim.
    if src.suffix.lower() in _TEXT_SUFFIXES or src.name in _COMPLIANCE_TEXT_FILES:
        raw = raw.replace(b"\r\n", b"\n")
    dst.write_bytes(raw)
    if executable and os.name != "nt":
        current_mode = dst.stat().st_mode
        dst.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _read_pyproject_version(repo_root: Path) -> str:
    pyproject_path = repo_root / "pyproject.toml"
    if not pyproject_path.is_file():
        return ""
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    return str((data.get("project") or {}).get("version") or "").strip()


def render_tier2_mcp_config(*, python_cmd: str = "python3", launcher: str = "agy-node") -> dict[str, Any]:
    """Return Tier 2 root ``mcp_config.json`` wired with ``${PLUGIN_ROOT}`` and cross-OS launcher."""
    if launcher not in SUPPORTED_LAUNCHERS:
        raise ValueError(f"Unsupported launcher {launcher!r}; choose from {SUPPORTED_LAUNCHERS}")
    if launcher in ("agy-node", "node"):
        return {
            "mcpServers": {
                "omnibus": {
                    "command": launcher,
                    "args": [
                        f"${{PLUGIN_ROOT}}/{TIER2_LAUNCHER_SCRIPT}",
                        f"${{PLUGIN_ROOT}}/{TIER2_MCP_SCRIPT}",
                    ],
                },
            },
        }
    cleaned_cmd = str(python_cmd or "").strip()
    if not cleaned_cmd:
        raise ValueError("python_cmd must be a non-empty executable name")
    return {
        "mcpServers": {
            "omnibus": {
                "command": cleaned_cmd,
                "args": [f"${{PLUGIN_ROOT}}/{TIER2_MCP_SCRIPT}"],
            },
        },
    }


def _narrow_tier2_tool_matcher(matcher: str) -> str:
    """Drop shell ``run_command`` from public Tier 2 PreToolUse/PostToolUse matchers to preserve narrow scope."""
    cleaned = str(matcher or "").strip()
    wrapped = cleaned.startswith("^(") and cleaned.endswith(")$")
    body = cleaned[2:-2] if wrapped else cleaned
    if "|" in body or body == "run_command":
        parts = [tok for tok in body.split("|") if tok and tok != "run_command"]
        if parts:
            joined = "|".join(parts)
            return f"^({joined})$" if wrapped else joined
    return cleaned


def _rewrite_hook_command(command: str, *, python_cmd: str, launcher: str = "agy-node") -> str:
    cleaned = str(command or "").strip()
    prefix = "omnibus-hook "
    if not cleaned.startswith(prefix):
        raise ValueError(
            f"Unsupported hook template command {cleaned!r}; expected command starting with {prefix!r}."
        )
    rest = cleaned[len(prefix):].strip()
    if not rest:
        raise ValueError(f"Hook template command missing subcommand arguments: {cleaned!r}")
    if launcher in ("agy-node", "node"):
        return f"{launcher} {TIER2_LAUNCHER_SCRIPT} -S {TIER2_HOOK_SCRIPT} {rest}"
    return f"{python_cmd} -S {TIER2_HOOK_SCRIPT} {rest}"


def render_tier2_hooks_manifest(
    template_data: dict[str, Any],
    *,
    python_cmd: str = "python3",
    launcher: str = "agy-node",
) -> dict[str, Any]:
    """Rewrite ``plugin/hooks.template.json`` handlers for Tier 2 with narrowed PreToolUse/PostToolUse scope."""
    if launcher not in SUPPORTED_LAUNCHERS:
        raise ValueError(f"Unsupported launcher {launcher!r}; choose from {SUPPORTED_LAUNCHERS}")
    cleaned_cmd = str(python_cmd or "").strip()
    if launcher == "python3" and not cleaned_cmd:
        raise ValueError("python_cmd must be a non-empty executable name")
    if not isinstance(template_data, dict) or not template_data:
        raise ValueError("hooks template must be a non-empty JSON object")

    rendered = copy.deepcopy(template_data)
    for hook_name, spec in rendered.items():
        if not isinstance(spec, dict):
            raise ValueError(f"Hook spec for {hook_name!r} must be a JSON object")
        for event_name, entries in spec.items():
            if event_name == "enabled":
                continue
            if event_name not in _ALLOWED_HOOK_EVENTS:
                raise ValueError(f"Unknown hook event {event_name!r} in {hook_name!r}")
            if not isinstance(entries, list) or not entries:
                raise ValueError(f"Hook event {hook_name}.{event_name} must be a non-empty list")
            if event_name in _GROUPED_HOOK_EVENTS:
                for group in entries:
                    if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                        raise ValueError(f"Grouped event {hook_name}.{event_name} missing 'hooks' list")
                    if event_name in _GROUPED_HOOK_EVENTS and isinstance(group.get("matcher"), str):
                        group["matcher"] = _narrow_tier2_tool_matcher(group["matcher"])
                    for handler in group["hooks"]:
                        if not isinstance(handler, dict):
                            raise ValueError(f"Hook handler in {hook_name}.{event_name} must be an object")
                        handler["command"] = _rewrite_hook_command(
                            str(handler.get("command") or ""),
                            python_cmd=cleaned_cmd,
                            launcher=launcher,
                        )
            elif event_name in _FLAT_HOOK_EVENTS:
                for handler in entries:
                    if not isinstance(handler, dict):
                        raise ValueError(f"Hook handler in {hook_name}.{event_name} must be an object")
                    handler["command"] = _rewrite_hook_command(
                        str(handler.get("command") or ""),
                        python_cmd=cleaned_cmd,
                        launcher=launcher,
                    )
    return rendered


def _is_junction_or_symlink(path: Path) -> bool:
    """Return True when path is a symlink or a Windows NTFS directory junction."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if callable(is_junction) and is_junction(str(path)):
            return True
        st = os.lstat(path)
        if getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT:
            return True
    except OSError:
        return False
    return False


def _assert_safe_source_file(src: Path, repo_root: Path) -> None:
    """Reject symlinks, NTFS junctions, and resolved paths escaping repo_root before reading."""
    if _is_junction_or_symlink(src):
        raise ValueError(f"Refusing symlink or NTFS junction in plugin distribution source: {src}")
    try:
        resolved = src.resolve()
    except OSError as exc:
        raise ValueError(f"Unable to resolve plugin distribution source {src}: {exc}") from exc
    if not resolved.is_relative_to(repo_root):
        raise ValueError(f"Refusing plugin distribution source escaping repository root: {src} -> {resolved}")


def _clean_output_preserving_git(output_dir: Path) -> None:
    if not output_dir.exists():
        return
    if not output_dir.is_dir():
        raise ValueError(f"Refusing to clean non-directory output path: {output_dir}")
    entries = sorted(output_dir.iterdir())
    if not entries:
        return
    # Require an Omnibus dist marker (plugin.json, mcp_config.json, or .git) before wiping a non-empty directory.
    has_marker = any(
        (output_dir / marker).exists() and not _is_junction_or_symlink(output_dir / marker)
        for marker in _DIST_CLEAN_MARKERS
    )
    if not has_marker:
        raise ValueError(
            f"Refusing to wipe non-empty directory {output_dir} with --clean: "
            f"missing Omnibus dist marker ({', '.join(_DIST_CLEAN_MARKERS)})."
        )
    for entry in entries:
        # Preserve .git metadata so clean builds can target a checked-out companion dist repo directly.
        if entry.name == ".git":
            continue
        if _is_junction_or_symlink(entry):
            # On Windows, NTFS directory junctions are removed via rmdir() without recursing into target contents.
            if os.name == "nt" and not entry.is_symlink() and entry.is_dir():
                entry.rmdir()
            else:
                try:
                    entry.unlink()
                except OSError:
                    entry.rmdir()
        elif entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def _assert_safe_output_dir(output_dir: Path, repo_root: Path) -> None:
    resolved_out = output_dir.resolve()
    resolved_repo = repo_root.resolve()
    protected = (
        resolved_repo,
        (repo_root / "plugin").resolve(),
        (repo_root / "src" / "omnibus_engine" / "plugin_bundle").resolve(),
    )
    for guarded in protected:
        # Refuse writing into, wiping an ancestor of, or targeting inside protected source paths.
        is_inside_non_root = guarded != resolved_repo and guarded in resolved_out.parents
        if resolved_out == guarded or resolved_out in guarded.parents or is_inside_non_root:
            raise ValueError(
                f"Refusing to build Tier 2 plugin dist into protected source path: {resolved_out}"
            )


def _validate_tier2_handler(handler: object, context: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(handler, dict):
        return [f"{context}: handler must be a JSON object"]
    if "matcher" in handler or "hooks" in handler:
        errs.append(f"{context}: flat event handler must not contain 'matcher' or 'hooks'")
    if handler.get("type", "command") != "command":
        errs.append(f"{context}: unsupported handler type {handler.get('type')!r}")
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        errs.append(f"{context}: missing non-empty string 'command'")
    else:
        if TIER2_HOOK_SCRIPT not in cmd or " -S " not in cmd:
            errs.append(f"{context}: Tier 2 hook command must invoke '-S {TIER2_HOOK_SCRIPT}' (got {cmd!r})")
        if _HARDCODED_ABS_PATH_RE.search(cmd):
            errs.append(f"{context}: hook command contains machine-specific absolute path: {cmd!r}")
    if "timeout" in handler:
        timeout = handler["timeout"]
        # Reject booleans (subclass of int) and non-positive timeouts.
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            errs.append(f"{context}: 'timeout' must be a positive integer")
    return errs


def _validate_tier2_hooks(hooks_data: object) -> list[str]:
    errs: list[str] = []
    if not isinstance(hooks_data, dict) or not hooks_data:
        return ["hooks manifest root must be a non-empty JSON object"]
    for hook_name, spec in hooks_data.items():
        if not isinstance(hook_name, str) or not hook_name.strip():
            errs.append("hook names must be non-empty strings")
            continue
        if not isinstance(spec, dict):
            errs.append(f"{hook_name}: spec must be a JSON object")
            continue
        unknown = sorted(set(spec.keys()) - (_ALLOWED_HOOK_EVENTS | {"enabled"}))
        if unknown:
            errs.append(f"{hook_name}: invalid hook keys {unknown}")
        if "enabled" in spec and not isinstance(spec["enabled"], bool):
            errs.append(f"{hook_name}.enabled: must be a boolean")
        for event_name, entries in spec.items():
            if event_name == "enabled" or event_name not in _ALLOWED_HOOK_EVENTS:
                continue
            if not isinstance(entries, list) or not entries:
                errs.append(f"{hook_name}.{event_name}: must be a non-empty list")
                continue
            if event_name in _GROUPED_HOOK_EVENTS:
                for idx, group in enumerate(entries):
                    ctx = f"{hook_name}.{event_name}[{idx}]"
                    if not isinstance(group, dict):
                        errs.append(f"{ctx}: must be a JSON object")
                        continue
                    matcher = group.get("matcher")
                    if not isinstance(matcher, str):
                        errs.append(f"{ctx}: missing string 'matcher'")
                    elif matcher and matcher != "*":
                        try:
                            re.compile(matcher)
                        except re.error as exc:
                            errs.append(f"{ctx}: invalid matcher regex {matcher!r}: {exc}")
                    # Public Tier 2 PreToolUse and PostToolUse hooks must stay narrowly scoped (never run_command).
                    if event_name in _GROUPED_HOOK_EVENTS and isinstance(matcher, str) and "run_command" in matcher:
                        errs.append(f"{ctx}: public Tier 2 {event_name} matcher must not include 'run_command'")
                    sub_hooks = group.get("hooks")
                    if not isinstance(sub_hooks, list) or not sub_hooks:
                        errs.append(f"{ctx}: missing non-empty 'hooks' array")
                    else:
                        for h_idx, handler in enumerate(sub_hooks):
                            errs.extend(_validate_tier2_handler(handler, f"{ctx}.hooks[{h_idx}]"))
            elif event_name in _FLAT_HOOK_EVENTS:
                for idx, handler in enumerate(entries):
                    errs.extend(_validate_tier2_handler(handler, f"{hook_name}.{event_name}[{idx}]"))

    gov = hooks_data.get("omnibus-governance")
    if not isinstance(gov, dict) or not gov.get("SessionStart") or not gov.get("PreToolUse"):
        errs.append("omnibus-governance must declare SessionStart and PreToolUse handlers")
    return errs


def _check_python_shim(script_path: Path, rel_label: str) -> list[str]:
    errs: list[str] = []
    if not script_path.is_file():
        return [f"Missing Tier 2 runtime shim: {rel_label}"]
    text = script_path.read_text(encoding="utf-8")
    first_two = text.splitlines()[:2]
    if not any("SPDX-License-Identifier: Apache-2.0" in line for line in first_two):
        errs.append(f"Missing SPDX Apache-2.0 header in {rel_label}")
    try:
        ast.parse(text, filename=rel_label)
    except SyntaxError as exc:
        errs.append(f"Syntax error in {rel_label}: {exc}")
    return errs


def _check_node_shim(script_path: Path, rel_label: str) -> list[str]:
    errs: list[str] = []
    if not script_path.is_file():
        return [f"Missing Tier 2 Node launcher shim: {rel_label}"]
    text = script_path.read_text(encoding="utf-8")
    first_two = text.splitlines()[:2]
    if not any("SPDX-License-Identifier: Apache-2.0" in line for line in first_two):
        errs.append(f"Missing SPDX Apache-2.0 header in {rel_label}")
    if "node:child_process" not in text:
        errs.append(f"{rel_label}: expected pure Node built-in 'node:child_process' launcher")
    return errs


def _is_forbidden_local_rules_path(rel_posix: str) -> bool:
    rel = str(rel_posix or "").replace("\\", "/")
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


def load_local_hygiene_rules(
    *,
    repo_root: Path | None = REPO_ROOT,
    explicit_files: Sequence[Path | str] | None = None,
    include_defaults: bool = True,
) -> tuple[tuple[str, re.Pattern[str], frozenset[str]], ...]:
    """Standalone stdlib loader for optional strictly local-only custom hygiene rules."""
    root = Path(repo_root).resolve() if repo_root is not None else None
    ignore_defaults = os.environ.get(HYGIENE_IGNORE_DEFAULTS_ENV, "").strip().lower() in _TRUTHY_ENV_VALUES
    use_defaults = bool(include_defaults) and not ignore_defaults

    rule_files: list[Path] = []
    seen: set[Path] = set()

    def _add(cand: Path, *, required: bool, label: str) -> None:
        if _is_junction_or_symlink(cand):
            raise ValueError(f"Refusing symlinked hygiene rules file ({label}): {cand.name}")
        if not cand.is_file():
            if required:
                raise ValueError(f"Hygiene rules file not found or not a regular file ({label}): {cand.name}")
            return
        resolved = cand.resolve()
        if resolved not in seen:
            seen.add(resolved)
            rule_files.append(resolved)

    for raw_item in explicit_files or ():
        raw_str = str(raw_item).strip()
        if not raw_str:
            raise ValueError("Empty hygiene rules file path.")
        cand = Path(raw_str).expanduser()
        # Resolve relative explicit rule paths against repo_root when not present relative to cwd.
        if root is not None and not cand.is_absolute() and not cand.exists():
            cand = root / cand
        _add(cand, required=True, label="explicit")

    for entry in os.environ.get(HYGIENE_RULES_ENV, "").split(os.pathsep):
        cleaned = entry.strip()
        if not cleaned:
            continue
        cand = Path(cleaned).expanduser()
        # Resolve relative env rule paths against repo_root when not present relative to cwd.
        if root is not None and not cand.is_absolute() and not cand.exists():
            cand = root / cand
        _add(cand, required=True, label=HYGIENE_RULES_ENV)

    if use_defaults:
        if root is not None:
            _add(root / LOCAL_RULES_REPO_FILENAME, required=False, label="repo-local")
        home_rules = _default_home_rules_path()
        if home_rules is not None:
            _add(home_rules, required=False, label="home-local")

    loaded: list[tuple[str, re.Pattern[str], frozenset[str]]] = []
    for rules_path in rule_files:
        try:
            payload = json.loads(rules_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Failed to read local hygiene rules JSON ({rules_path.name}): {exc}") from exc
        if isinstance(payload, list):
            entries = payload
        elif isinstance(payload, dict):
            if "schema_version" in payload and str(payload["schema_version"]).strip() != "1":
                raise ValueError(f"Unsupported local hygiene rules schema_version in {rules_path.name}")
            entries = payload.get("rules")
            if not isinstance(entries, list):
                raise ValueError(f"Local hygiene rules object must declare a 'rules' list in {rules_path.name}")
        else:
            raise ValueError(f"Local hygiene rules must be a JSON object or rule array in {rules_path.name}")

        for idx, item in enumerate(entries):
            if len(loaded) >= _MAX_CUSTOM_RULES:
                raise ValueError(f"Local hygiene rules exceed maximum limit of {_MAX_CUSTOM_RULES}")
            if not isinstance(item, dict):
                raise ValueError(f"Local hygiene rule #{idx} in {rules_path.name} must be a JSON object")
            raw_id = item.get("id")
            if not isinstance(raw_id, str) or not _CUSTOM_RULE_ID_RE.match(raw_id):
                raise ValueError(f"Invalid rule 'id' at index {idx} in {rules_path.name}")
            raw_pat = item.get("pattern")
            # Reject non-string, empty, or overly long regex patterns to limit compile/scan complexity.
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
                # Require a non-empty list of recognized target names (path, content, commit_msg).
                if (
                    not isinstance(raw_targets, list)
                    or not raw_targets
                    or any(not isinstance(t, str) or t not in _VALID_RULE_TARGETS for t in raw_targets)
                ):
                    raise ValueError(f"Invalid 'targets' for local rule '{raw_id}'")
                targets = frozenset(raw_targets)
            loaded.append((raw_id, compiled, targets))
    return tuple(loaded)


def scan_dist_leak_text(
    rel_posix: str,
    text: str,
    *,
    extra_rules: Sequence[tuple[str, re.Pattern[str], frozenset[str]]] | None = None,
    rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True,
    repo_root: Path | None = REPO_ROOT,
) -> list[str]:
    """Scan a distribution-relative filename and text body against generic and local-only hygiene rules."""
    hits: list[str] = []
    if _is_forbidden_local_rules_path(rel_posix):
        hits.append(f"OPSEC leak (forbidden_local_rules_file) found in distribution file: {rel_posix}")
    if extra_rules is not None and rules_files is None:
        local_rules = tuple(extra_rules)
    else:
        disk_rules = load_local_hygiene_rules(
            repo_root=repo_root,
            explicit_files=rules_files,
            include_defaults=include_default_local_rules,
        )
        local_rules = disk_rules + (tuple(extra_rules) if extra_rules is not None else ())
    for rule_name, pattern, targets in _GENERIC_HYGIENE_PATTERNS + local_rules:
        hit_path = "path" in targets and bool(pattern.search(rel_posix))
        hit_content = "content" in targets and bool(pattern.search(text))
        if hit_path or hit_content:
            hits.append(f"OPSEC leak ({rule_name}) found in distribution file: {rel_posix}")
    return hits


def validate_plugin_dist(
    dist_dir: Path,
    *,
    expected_version: str | None = None,
    repo_root: Path | None = REPO_ROOT,
    rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True,
) -> dict[str, Any]:
    """Validate a materialized Tier 2 root-level Antigravity plugin distribution offline."""
    root = Path(dist_dir).resolve()
    errors: list[str] = []
    if not root.is_dir():
        return {"ok": False, "dist_dir": str(root), "file_count": 0, "errors": [f"Distribution directory does not exist: {root}"]}
    local_rules = load_local_hygiene_rules(
        repo_root=repo_root,
        explicit_files=rules_files,
        include_defaults=include_default_local_rules,
    )

    required_files = (
        "plugin.json",
        "mcp_config.json",
        _HOOKS_MANIFEST_NAME,
        "LICENSE",
        "NOTICE.md",
        "PRIVACY.md",
        "SECURITY.md",
        "README.md",
        "rules/AGENTS.md",
        TIER2_LAUNCHER_SCRIPT,
        TIER2_MCP_SCRIPT,
        TIER2_HOOK_SCRIPT,
    )
    for rel in required_files:
        if not (root / rel).is_file():
            errors.append(f"Missing required root distribution file: {rel}")

    for forbidden in _FORBIDDEN_DIST_PATHS:
        if (root / forbidden).exists():
            errors.append(f"Forbidden/template file leaked into root distribution: {forbidden}")

    manifest_path = root / "plugin.json"
    plugin_name = ""
    plugin_version = ""
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in plugin.json: {exc}")
            manifest = {}
        if isinstance(manifest, dict):
            unknown_keys = sorted(set(manifest.keys()) - _ALLOWED_PLUGIN_KEYS)
            if unknown_keys:
                errors.append(f"Unknown top-level keys in plugin.json: {unknown_keys}")
            plugin_name = str(manifest.get("name") or "")
            if not _KEBAB_RE.match(plugin_name):
                errors.append(f"Invalid kebab-case plugin.json name: {plugin_name!r}")
            plugin_version = str(manifest.get("version") or "").strip()
            if not _SEMVER_RE.match(plugin_version):
                errors.append(f"Invalid SemVer plugin.json version: {plugin_version!r}")
            if expected_version and plugin_version != expected_version:
                errors.append(f"plugin.json version ({plugin_version!r}) != expected ({expected_version!r})")
            if not str(manifest.get("description") or "").strip():
                errors.append("Missing non-empty plugin.json description")
            logo_rel = str(manifest.get("logo") or "")
            if logo_rel:
                logo_path = root / logo_rel
                try:
                    logo_contained = logo_path.resolve().is_relative_to(root)
                except (OSError, ValueError):
                    logo_contained = False
                # Reject absolute paths, parent traversal, symlink escapes, or missing logo assets.
                if (
                    Path(logo_rel).is_absolute()
                    or ".." in Path(logo_rel).parts
                    or not logo_contained
                    or not logo_path.is_file()
                ):
                    errors.append(f"Invalid or missing plugin logo asset: {logo_rel!r}")
            prompts = manifest.get("suggestedPrompts") or []
            if not isinstance(prompts, list) or not (1 <= len(prompts) <= 3):
                errors.append("plugin.json suggestedPrompts must contain 1 to 3 entries")

    skills_count = len(list((root / "skills").glob("*/SKILL.md"))) if (root / "skills").is_dir() else 0
    agents_count = len(list((root / "agents").glob("*.md"))) if (root / "agents").is_dir() else 0
    if skills_count < 1:
        errors.append("Root distribution must include at least one skills/*/SKILL.md")
    if agents_count < 1:
        errors.append("Root distribution must include at least one agents/*.md")

    mcp_path = root / "mcp_config.json"
    if mcp_path.is_file():
        try:
            mcp_data = json.loads(mcp_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in mcp_config.json: {exc}")
            mcp_data = {}
        servers = mcp_data.get("mcpServers") if isinstance(mcp_data, dict) else None
        if not isinstance(servers, dict) or "omnibus" not in servers:
            errors.append("mcp_config.json must declare mcpServers.omnibus")
        else:
            for srv_name, srv_cfg in servers.items():
                # Enforce plugin-prefixed server names to prevent cross-plugin MCP collisions.
                if plugin_name and not (
                    srv_name == plugin_name
                    or srv_name.startswith(f"{plugin_name}-")
                    or srv_name.startswith(f"{plugin_name}_")
                ):
                    errors.append(f"mcp_config.json server {srv_name!r} must be prefixed with {plugin_name!r}")
                if not isinstance(srv_cfg, dict) or not str(srv_cfg.get("command") or "").strip():
                    errors.append(f"mcp_config.json server {srv_name!r} missing non-empty 'command'")
                    continue
                cmd_str = str(srv_cfg.get("command") or "")
                args_list = srv_cfg.get("args") or []
                if _HARDCODED_ABS_PATH_RE.search(cmd_str) or any(
                    _HARDCODED_ABS_PATH_RE.search(str(item)) for item in args_list
                ):
                    errors.append(f"mcp_config.json server {srv_name!r} contains machine-specific absolute path")
                str_args = [str(item) for item in args_list]
                if srv_name == "omnibus":
                    expected_mcp_arg = f"${{PLUGIN_ROOT}}/{TIER2_MCP_SCRIPT}"
                    if expected_mcp_arg not in str_args:
                        errors.append(f"mcp_config.json omnibus args must reference {expected_mcp_arg!r}")
                    if cmd_str in ("agy-node", "node"):
                        expected_launcher = f"${{PLUGIN_ROOT}}/{TIER2_LAUNCHER_SCRIPT}"
                        if expected_launcher not in str_args:
                            errors.append(f"mcp_config.json omnibus args must reference {expected_launcher!r}")

    hooks_path = root / _HOOKS_MANIFEST_NAME
    if hooks_path.is_file():
        try:
            hooks_data = json.loads(hooks_path.read_text(encoding="utf-8"))
            errors.extend(_validate_tier2_hooks(hooks_data))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in {_HOOKS_MANIFEST_NAME}: {exc}")

    errors.extend(_check_node_shim(root / TIER2_LAUNCHER_SCRIPT, TIER2_LAUNCHER_SCRIPT))
    errors.extend(_check_python_shim(root / TIER2_MCP_SCRIPT, TIER2_MCP_SCRIPT))
    errors.extend(_check_python_shim(root / TIER2_HOOK_SCRIPT, TIER2_HOOK_SCRIPT))

    all_files: list[Path] = []
    for item in sorted(root.rglob("*")):
        if ".git" in item.relative_to(root).parts:
            continue
        if _is_junction_or_symlink(item):
            errors.append(f"Symlink or junction forbidden in root distribution: {item.relative_to(root).as_posix()}")
            continue
        if item.is_file():
            all_files.append(item)
            rel_posix = item.relative_to(root).as_posix()
            # Scan both filename and decoded content for text artifacts; scan filename alone for binaries.
            if item.suffix.lower() in _TEXT_SUFFIXES or item.name in _COMPLIANCE_TEXT_FILES:
                raw = item.read_bytes()
                if b"\r\n" in raw:
                    errors.append(f"CRLF line endings found in distribution file: {rel_posix}")
                text = raw.decode("utf-8", errors="replace")
                errors.extend(scan_dist_leak_text(rel_posix, text, extra_rules=local_rules))
            else:
                errors.extend(scan_dist_leak_text(rel_posix, "", extra_rules=local_rules))

    return {
        "ok": len(errors) == 0,
        "dist_dir": str(root),
        "version": plugin_version,
        "skills_count": skills_count,
        "agents_count": agents_count,
        "file_count": len(all_files),
        "local_rules_loaded": len(local_rules),
        "errors": errors,
    }


def build_plugin_dist(
    output_dir: Path,
    *,
    repo_root: Path = REPO_ROOT,
    clean: bool = False,
    python_cmd: str = "python3",
    launcher: str = "agy-node",
    validate: bool = True,
    rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True,
) -> dict[str, Any]:
    """Materialize a standalone Tier 2 root plugin distribution into ``output_dir``."""
    root = Path(repo_root).resolve()
    out = Path(output_dir).resolve()
    _assert_safe_output_dir(out, root)

    plugin_dir = root / "plugin"
    shim_dir = root / "scripts" / "plugin_dist"
    hooks_tpl_path = plugin_dir / "hooks.template.json"
    if not (plugin_dir / "plugin.json").is_file():
        raise FileNotFoundError(f"Missing plugin manifest: {plugin_dir / 'plugin.json'}")
    if not hooks_tpl_path.is_file():
        raise FileNotFoundError(f"Missing hooks template: {hooks_tpl_path}")

    launcher_shim_src = shim_dir / "launch_python.cjs"
    mcp_shim_src = shim_dir / "bootstrap_mcp.py"
    hook_shim_src = shim_dir / "run_hook.py"
    for shim_src in (launcher_shim_src, mcp_shim_src, hook_shim_src):
        if not shim_src.is_file():
            raise FileNotFoundError(f"Missing Tier 2 runtime shim: {shim_src}")

    if clean:
        _clean_output_preserving_git(out)
    out.mkdir(parents=True, exist_ok=True)

    if _is_junction_or_symlink(plugin_dir):
        raise ValueError(f"Refusing symlink or NTFS junction plugin source directory: {plugin_dir}")

    written: list[str] = []
    for dirpath, dirnames, filenames in os.walk(plugin_dir, followlinks=False):
        current_dir = Path(dirpath)
        dirnames.sort()
        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname in _COPY_SKIP_NAMES:
                continue
            dpath = current_dir / dname
            # Refuse directory symlinks and Windows NTFS junctions instead of traversing or leaking targets.
            if _is_junction_or_symlink(dpath):
                raise ValueError(f"Refusing symlink or NTFS junction inside plugin source tree: {dpath}")
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            item = current_dir / fname
            rel = item.relative_to(plugin_dir)
            # Skip cache artifacts and Tier 1 templates that are regenerated as Tier 2 root manifests.
            if any(part in _COPY_SKIP_NAMES for part in rel.parts) or item.suffix.lower() in _COPY_SKIP_SUFFIXES:
                continue
            if _is_forbidden_local_rules_path(rel.as_posix()):
                raise ValueError(f"Refusing local hygiene rules file inside plugin source tree: {rel.as_posix()}")
            _assert_safe_source_file(item, root)
            if not item.is_file():
                continue
            _copy_normalized_file(item, out / rel)
            written.append(rel.as_posix())

    for legal_name in ("LICENSE", "NOTICE.md", "PRIVACY.md", "SECURITY.md"):
        src_legal = root / legal_name
        if not src_legal.is_file():
            raise FileNotFoundError(f"Missing required root compliance file: {src_legal}")
        _assert_safe_source_file(src_legal, root)
        _copy_normalized_file(src_legal, out / legal_name)
        written.append(legal_name)

    for shim_src, shim_rel in (
        (launcher_shim_src, TIER2_LAUNCHER_SCRIPT),
        (mcp_shim_src, TIER2_MCP_SCRIPT),
        (hook_shim_src, TIER2_HOOK_SCRIPT),
    ):
        _assert_safe_source_file(shim_src, root)
        _copy_normalized_file(shim_src, out / shim_rel, executable=True)
        written.append(shim_rel)

    mcp_cfg = render_tier2_mcp_config(python_cmd=python_cmd, launcher=launcher)
    _write_lf_text(out / "mcp_config.json", json.dumps(mcp_cfg, indent=2, ensure_ascii=False) + "\n")
    written.append("mcp_config.json")

    hooks_tpl = json.loads(hooks_tpl_path.read_text(encoding="utf-8"))
    tier2_hooks = render_tier2_hooks_manifest(hooks_tpl, python_cmd=python_cmd, launcher=launcher)
    _write_lf_text(out / _HOOKS_MANIFEST_NAME, json.dumps(tier2_hooks, indent=2, ensure_ascii=False) + "\n")
    written.append(_HOOKS_MANIFEST_NAME)

    expected_version = _read_pyproject_version(root) or None
    validation = (
        validate_plugin_dist(
            out,
            expected_version=expected_version,
            repo_root=root,
            rules_files=rules_files,
            include_default_local_rules=include_default_local_rules,
        )
        if validate
        else None
    )
    ok = True if validation is None else bool(validation["ok"])
    return {
        "ok": ok,
        "output_dir": str(out),
        "version": expected_version or "",
        "launcher": launcher,
        "python_cmd": python_cmd,
        "written_files": sorted(written),
        "validation": validation,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_plugin_dist.py",
        description="Build and validate a standalone Tier 2 root-level Omnibus Antigravity plugin distribution.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "dist" / "omnibus-plugin",
        help="Target directory for the root plugin distribution (default: dist/omnibus-plugin).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Omnibus source repository root (default: this script's repository root).",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove existing non-.git files inside --output before building.",
    )
    parser.add_argument(
        "--launcher",
        choices=SUPPORTED_LAUNCHERS,
        default="agy-node",
        help="Runtime launcher written into root mcp_config.json and hooks.json (default: agy-node).",
    )
    parser.add_argument(
        "--python-cmd",
        default="python3",
        help="Python executable name used when --launcher=python3 (default: python3).",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate the materialized distribution after building (enabled by default unless --no-validate is passed).",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate an existing root plugin distribution at --output without modifying files.",
    )
    parser.add_argument(
        "--no-validate",
        action="store_true",
        help="Skip offline post-build validation (not recommended for release jobs).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON summary to stdout (default output format).",
    )
    parser.add_argument(
        "--expected-version",
        default="",
        help="Expected SemVer string for --validate-only (defaults to pyproject.toml if present).",
    )
    parser.add_argument(
        "--rules-file",
        dest="rules_files",
        action="append",
        default=None,
        metavar="PATH",
        help="Optional local-only JSON hygiene rules file (repeatable; never commit to Git).",
    )
    parser.add_argument(
        "--no-default-rules",
        action="store_true",
        help="Disable auto-discovery of default local hygiene rules files.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    rules_files = getattr(args, "rules_files", None)
    include_defaults = not bool(getattr(args, "no_default_rules", False))
    try:
        if args.validate_only:
            expected = str(args.expected_version or "").strip() or _read_pyproject_version(Path(args.repo_root).resolve()) or None
            result = validate_plugin_dist(
                Path(args.output),
                expected_version=expected,
                repo_root=Path(args.repo_root),
                rules_files=rules_files,
                include_default_local_rules=include_defaults,
            )
        else:
            run_validation = True if args.validate else (not bool(args.no_validate))
            result = build_plugin_dist(
                Path(args.output),
                repo_root=Path(args.repo_root),
                clean=bool(args.clean),
                python_cmd=str(args.python_cmd),
                launcher=str(args.launcher),
                validate=run_validation,
                rules_files=rules_files,
                include_default_local_rules=include_defaults,
            )
    except (FileNotFoundError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True), file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
