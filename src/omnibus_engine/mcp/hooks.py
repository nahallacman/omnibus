# SPDX-License-Identifier: Apache-2.0
"""Fast pure-stdlib vendor-neutral lifecycle policy hooks with multi-host adapters."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time
import types
from typing import Any

_METRICS_FILENAME = "omnibus_metrics.jsonl"
_MAX_STDIN_BYTES = 1024 * 1024
_RAW_KG_FILES = frozenset({"knowledge-graph.json", "curated-graph.json"})
_GRAPHIFY_SEGMENTS = ("/.ai/graphify/", "\\.ai\\graphify\\")
_EXEMPT_FIXTURE_SEGMENTS = ("/tests/", "/example-repos/", "/containers/fixtures/", "/scratch/")
_AUTO_MERGE_RE = re.compile(r"(?i)(?:merge_when_pipeline_succeeds|--auto-merge\b|auto_merge\s*[:=]\s*true)")
_RAW_KG_CMD_REF_RE = re.compile(
    r"""(?i)(?:[^\s'"`;&|<>()]*[/\\])?(?:knowledge-graph\.json|curated-graph\.json|\.ai[/\\]graphify[/\\][^\s'"`;&|<>()]*\.json)\b"""
)
_CMD_CHAIN_SPLIT_RE = re.compile(r"&&|\|\||[;|\r\n]+")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CMD_WRAPPER_BINS = frozenset({"env", "sudo", "command", "time", "&"})
_HTTP_URL_RE = re.compile(r"""(?i)\bhttps?://[^\s'"`<>|;()]+""")
_FM_ID_RE = re.compile(r"(?m)^(?:id|name)\s*:\s*['\"]?([^'\"\n#]+)['\"]?")
_FM_LOCK_RE = re.compile(r"(?im)^non_overridable\s*:\s*true\b")
_TIERS = ("company", "group", "personal", "project", "project_local")
_READ_TOOLS = frozenset({"read_file", "view_file", "read"})
_WRITE_TOOLS = frozenset({
    "write_file", "edit_file", "write_to_file", "replace_file_content",
    "multi_replace_file_content", "write", "edit", "multiedit",
})
_EXEC_TOOLS = frozenset({"run_command", "bash", "shell", "terminal"})
_ANTIGRAVITY_LIFECYCLE_KEYS = frozenset({
    "toolCall", "workspacePaths", "hookEventName", "invocationNum", "terminationReason",
    "continuationActive", "artifactDirectoryPath", "transcriptPath", "lastUserInput", "conversationId",
})
_HARNESS_GUARDS_CACHE: tuple[Any, Any, type[Exception]] | None = None

if __package__:
    from .context_guard import evaluate_context_pre_invocation, evaluate_context_pre_tool_use
    from .delegation_guard import (
        evaluate_delegation_post_tool_use,
        evaluate_delegation_pre_tool_use,
        evaluate_pre_invocation as _delegation_evaluate_pre_invocation,
        evaluate_stop,
    )
    from .dispatch_guard import evaluate_dispatch_pre_tool_use
else:
    # Direct `python -S .../mcp/hooks.py` execution skips site-packages and omnibus_engine.__init__.
    _mcp_dir = str(Path(__file__).resolve().parent)
    if _mcp_dir not in sys.path:
        sys.path.insert(0, _mcp_dir)
    from context_guard import evaluate_context_pre_invocation, evaluate_context_pre_tool_use  # type: ignore[import-not-found,no-redef]
    from delegation_guard import (  # type: ignore[import-not-found,no-redef]
        evaluate_delegation_post_tool_use,
        evaluate_delegation_pre_tool_use,
        evaluate_pre_invocation as _delegation_evaluate_pre_invocation,
        evaluate_stop,
    )
    from dispatch_guard import evaluate_dispatch_pre_tool_use  # type: ignore[import-not-found,no-redef]


def _load_harness_guards() -> tuple[Any, Any, type[Exception]]:
    """Lazily load ClusterBoundaryGuard, GitAndEgressGuard, and HarnessBoundaryError (works under python -S)."""
    global _HARNESS_GUARDS_CACHE
    if _HARNESS_GUARDS_CACHE is not None:
        return _HARNESS_GUARDS_CACHE
    if __package__:
        from ..security.harness_guard import ClusterBoundaryGuard, GitAndEgressGuard, HarnessBoundaryError
        _HARNESS_GUARDS_CACHE = (ClusterBoundaryGuard, GitAndEgressGuard, HarnessBoundaryError)
        return _HARNESS_GUARDS_CACHE
    src_root = Path(__file__).resolve().parents[2]
    if str(src_root) not in sys.path:
        sys.path.insert(0, str(src_root))
    try:
        from omnibus_engine.security.harness_guard import ClusterBoundaryGuard, GitAndEgressGuard, HarnessBoundaryError  # type: ignore[no-redef]
        _HARNESS_GUARDS_CACHE = (ClusterBoundaryGuard, GitAndEgressGuard, HarnessBoundaryError)
        return _HARNESS_GUARDS_CACHE
    except ImportError:
        # Under `python -S`, omnibus_engine.__init__ may fail on optional site-packages (e.g. yaml).
        # Load pure-stdlib mls_lattice and harness_guard directly by path.
        sec_dir = src_root / "omnibus_engine" / "security"
        for pkg_name, pkg_path in (
            ("omnibus_engine", src_root / "omnibus_engine"),
            ("omnibus_engine.platform", src_root / "omnibus_engine" / "platform"),
            ("omnibus_engine.store", src_root / "omnibus_engine" / "store"),
            ("omnibus_engine.security", sec_dir),
        ):
            if pkg_name not in sys.modules:
                pkg_mod = types.ModuleType(pkg_name)
                pkg_mod.__path__ = [str(pkg_path)]  # type: ignore[attr-defined]
                sys.modules[pkg_name] = pkg_mod
        for mod_name, mod_file in (("omnibus_engine.security.mls_lattice", sec_dir / "mls_lattice.py"), ("omnibus_engine.security.harness_guard", sec_dir / "harness_guard.py")):
            if mod_name not in sys.modules:
                spec = importlib.util.spec_from_file_location(mod_name, mod_file)
                if spec is None or spec.loader is None:
                    raise ImportError(f"Cannot load {mod_name} from {mod_file}")
                mod = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = mod
                spec.loader.exec_module(mod)
        hg = sys.modules["omnibus_engine.security.harness_guard"]
        _HARNESS_GUARDS_CACHE = (hg.ClusterBoundaryGuard, hg.GitAndEgressGuard, hg.HarnessBoundaryError)
        return _HARNESS_GUARDS_CACHE


def _safe_path(raw: Any) -> Path | None:
    """Convert str/Path to Path while rejecting NUL bytes and unexpanded ${...} tokens."""
    if not isinstance(raw, (str, Path)):
        return None
    text = str(raw).strip()
    if not text or "\x00" in text or (text.startswith("${") and text.endswith("}")):
        return None
    try:
        return Path(text)
    except ValueError:
        return None


def _append_metric_stdlib(event_type: str, data_dir: Path | str | None, **fields: Any) -> None:
    """Append one telemetry event using pure stdlib with private 0600 file permissions."""
    base = _safe_path(data_dir)
    if base is None:
        env_data, env_home = _safe_path(os.environ.get("OMNIBUS_DATA_DIR", "")), _safe_path(os.environ.get("OMNIBUS_HOME", ""))
        base = env_data if env_data is not None else (env_home / "data" if env_home is not None else Path.home() / ".omnibus" / "data")
    target = base / _METRICS_FILENAME
    entry: dict[str, Any] = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "event": event_type, **fields}
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        fh = os.fdopen(fd, "a", encoding="utf-8", newline="\n")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def _norm_posix(path_str: str) -> str:
    return path_str.replace("\\", "/")


def _resolve_norm_path(path_str: str) -> str:
    """Resolve symlinks and '..' segments before fixture or raw-KG classification."""
    raw = str(path_str or "").strip()
    if not raw or "\x00" in raw:
        return ""
    posix_raw = _norm_posix(raw)
    try:
        return _norm_posix(str(Path(posix_raw).resolve()))
    except (OSError, ValueError):
        return _norm_posix(os.path.normpath(posix_raw))


def _is_fixture_path(norm_path: str) -> bool:
    low = norm_path.lower()
    return any(seg in low for seg in _EXEMPT_FIXTURE_SEGMENTS)


def _is_raw_kg_path(path_str: str) -> bool:
    norm = _resolve_norm_path(path_str)
    if not norm or _is_fixture_path(norm):
        return False
    name = Path(norm).name.lower()
    if name in _RAW_KG_FILES:
        return True
    low = norm.lower()
    return name.endswith(".json") and any(seg.replace("\\", "/") in low for seg in _GRAPHIFY_SEGMENTS)


def _is_inside_omnibus_storage(target: Path) -> bool:
    """Return True if ``target`` sits inside OMNIBUS_HOME, OMNIBUS_TIERS_DIR, or OMNIBUS_DATA_DIR."""
    roots = [cand for k in ("OMNIBUS_HOME", "OMNIBUS_TIERS_DIR", "OMNIBUS_DATA_DIR") if (cand := _safe_path(os.environ.get(k, ""))) is not None]
    roots.append(Path.home() / ".omnibus")
    for base in roots:
        try:
            resolved_base = base.resolve()
            if target == resolved_base or target.is_relative_to(resolved_base):
                return True
        except (OSError, ValueError):
            continue
    return False


def _is_inside_code_repo(path_str: str) -> bool:
    """Fast stdlib check for whether a target KG file sits inside a code/tool repository."""
    if not path_str or "\x00" in path_str:
        return False
    try:
        target = Path(_norm_posix(path_str)).resolve()
    except (OSError, ValueError):
        return False
    # Never falsely flag Omnibus's own git-backed KG tiers or data directories as code repos.
    if _is_inside_omnibus_storage(target):
        return False
    cur = target.parent
    for _ in range(12):
        try:
            if (cur / ".git").exists() or (cur / "pyproject.toml").is_file() or (cur / "package.json").is_file():
                return True
        except (OSError, ValueError):
            return False
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _is_raw_kg_cmd_ref(raw_ref: str) -> bool:
    ref = raw_ref.strip().strip("'\"`")
    if not ref:
        return False
    norm_raw = _norm_posix(ref)
    if ".." in norm_raw.split("/"):
        return True
    try:
        expanded = str(Path(norm_raw).expanduser())
    except (OSError, ValueError):
        expanded = norm_raw
    return _is_raw_kg_path(expanded)


def _command_references_raw_kg(cmd: str) -> bool:
    """Detect shell command references to raw KG JSON files (excluding safe resolved fixture paths)."""
    if not cmd:
        return False
    if any(_is_raw_kg_cmd_ref(m.group(0)) for m in _RAW_KG_CMD_REF_RE.finditer(cmd)):
        return True
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = []
    for tok in tokens:
        low = _norm_posix(tok).lower()
        if (any(kg in low for kg in _RAW_KG_FILES) or (low.endswith(".json") and ("/.ai/graphify/" in low or low.startswith(".ai/graphify/")))) and _is_raw_kg_cmd_ref(tok):
            return True
    return False


def _validate_exec_boundaries(cmd: str) -> dict[str, Any] | None:
    """Run ClusterBoundaryGuard and GitAndEgressGuard across chained shell command segments."""
    if not cmd.strip():
        return None
    cluster_cls, git_cls, err_cls = _load_harness_guards()
    cluster_guard, git_guard = cluster_cls(), git_cls()
    try:
        for raw_seg in _CMD_CHAIN_SPLIT_RE.split(cmd):
            seg = raw_seg.strip()
            if not seg:
                continue
            try:
                tokens = shlex.split(seg)
            except ValueError:
                tokens = seg.split()
            idx = 0
            while idx < len(tokens) and (_ENV_ASSIGN_RE.match(tokens[idx]) or tokens[idx].lower() in _CMD_WRAPPER_BINS):
                idx += 1
            if idx < len(tokens):
                sub_tokens = tokens[idx:]
                exe = Path(_norm_posix(sub_tokens[0])).name.lower()
                if exe in {"kubectl", "kubectl.exe"}:
                    cluster_guard.validate_kubectl(sub_tokens)
                elif exe in {"helm", "helm.exe"}:
                    cluster_guard.validate_helm(sub_tokens)
                elif exe in {"git", "git.exe"}:
                    git_guard.validate_git(sub_tokens)
            for url_match in _HTTP_URL_RE.finditer(seg):
                git_guard.validate_outbound_url(url_match.group(0).rstrip(".,}"))
    except err_cls as exc:
        return {"decision": "deny", "rule": "HARNESS_BOUNDARY_DENIED", "reason": str(exc), "bytes_avoided": 0}
    return None


def _extract_target_path(args: dict[str, Any]) -> str:
    for key in ("Path", "path", "TargetFile", "file_path", "filePath", "AbsolutePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip() and "\x00" not in val:
            return val.strip()
    return ""


def detect_host_format(payload: dict[str, Any], requested: str = "auto") -> str:
    """Auto-detect wire format across Antigravity, Claude Code, Cursor, and generic JSON hosts."""
    req = str(requested or "auto").strip().lower()
    if req in {"antigravity", "claude-code", "cursor", "generic"}:
        return req
    if any(k in payload for k in ("tool_name", "tool_input", "hook_event_name", "stop_hook_active")):
        return "claude-code"
    return "antigravity" if any(k in payload for k in _ANTIGRAVITY_LIFECYCLE_KEYS) else "generic"


def _extract_tool_and_args(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Normalize tool name and argument dict from any supported AI host hook payload."""
    if isinstance(payload.get("toolCall"), dict):
        tc = payload["toolCall"]
        return str(tc.get("name") or "").strip().lower(), tc.get("args") if isinstance(tc.get("args"), dict) else {}
    if "tool_name" in payload or "tool_input" in payload:
        return str(payload.get("tool_name") or "").strip().lower(), payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    return str(payload.get("tool") or payload.get("name") or "").strip().lower(), payload.get("args") if isinstance(payload.get("args"), dict) else payload


def _fast_scan_skill_tiers(workspace: Path | None) -> dict[str, Any]:
    """Sub-10ms pure-stdlib scan of skill tiers, local overrides, and non_overridable locks."""
    tier_dirs: dict[str, Path] = {}
    env_tiers, home_env = _safe_path(os.environ.get("OMNIBUS_TIERS_DIR", "")), _safe_path(os.environ.get("OMNIBUS_HOME", ""))
    base_tiers = env_tiers if env_tiers is not None else (home_env / "tiers" if home_env is not None else Path.home() / ".omnibus" / "tiers")
    for tier in ("company", "group", "personal"):
        cand = base_tiers / f"{tier}-skills"
        try:
            if cand.is_dir():
                tier_dirs[tier] = cand
        except (OSError, ValueError):
            continue
    ws = _safe_path(workspace)
    if ws is not None:
        try:
            if (ws / ".ai" / "skills").is_dir():
                tier_dirs["project"] = ws / ".ai" / "skills"
            if (ws / ".ai" / "local" / "skills").is_dir():
                tier_dirs["project_local"] = ws / ".ai" / "local" / "skills"
        except (OSError, ValueError):
            pass
    seen: dict[str, list[tuple[str, bool]]] = {}
    for tier in _TIERS:
        tdir = tier_dirs.get(tier)
        if tdir is None:
            continue
        try:
            skill_files = sorted(tdir.rglob("SKILL.md"))
        except (OSError, ValueError):
            continue
        for skill_md in skill_files:
            try:
                head = skill_md.read_text(encoding="utf-8", errors="replace")[:1024]
            except (OSError, ValueError):
                continue
            m_id = _FM_ID_RE.search(head)
            sid = m_id.group(1).strip() if m_id else skill_md.parent.name
            seen.setdefault(sid, []).append((tier, bool(_FM_LOCK_RE.search(head))))
    overrides: list[str] = []
    locks: list[str] = []
    for sid, entries in sorted(seen.items()):
        lock_tier = next((t for t, is_locked in entries if is_locked), None)
        if lock_tier is not None:
            locks.append(f"{sid} ({lock_tier})")
        elif len(entries) > 1:
            overrides.append(f"{sid}: {entries[-1][0]} > {entries[0][0]}")
    return {"tiers_present": sorted(tier_dirs.keys()), "total_skills": len(seen), "overrides": overrides, "locks": locks}


def evaluate_policy_decision(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Vendor-neutral PreToolUse policy evaluation (context hygiene, repo boundary, auto-merge, harness guards)."""
    decision, reason, rule, bytes_avoided = "allow", "", "", 0
    if tool_name in _READ_TOOLS:
        target = _extract_target_path(args)
        if _is_raw_kg_path(target):
            decision, rule = "deny", "RAW_KG_CONTEXT_BLOAT_GUARD"
            reason = "Omnibus context-hygiene guard: do not read raw Knowledge Graph JSON directly. Use the native omnibus_query or omnibus_status MCP tool instead."
            try:
                resolved = Path(_norm_posix(target)).resolve()
                if resolved.is_file():
                    bytes_avoided = int(resolved.stat().st_size)
            except (OSError, ValueError):
                bytes_avoided = 0
    elif tool_name in _WRITE_TOOLS:
        target = _extract_target_path(args)
        if _is_raw_kg_path(target) and _is_inside_code_repo(target):
            decision, rule = "deny", "TOOL_REPO_KG_WRITE_BLOCKED"
            reason = "TOOL_REPO_KG_WRITE_BLOCKED: Knowledge Graph data must live outside code repositories. Use omnibus_add_node / omnibus_add_edge MCP tools instead."
    elif tool_name in _EXEC_TOOLS:
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        if _AUTO_MERGE_RE.search(cmd):
            decision, rule = "deny", "AUTO_MERGE_BLOCKED"
            reason = "Omnibus governance guard: AI agents must never enable auto-merge on pull/merge requests."
        elif _command_references_raw_kg(cmd):
            decision, rule = "deny", "RAW_KG_CONTEXT_BLOAT_GUARD"
            reason = "Omnibus context-hygiene guard: do not access raw Knowledge Graph JSON via shell commands. Use the native omnibus_query or omnibus_status MCP tool instead."
        else:
            boundary_verdict = _validate_exec_boundaries(cmd)
            if boundary_verdict is not None:
                return boundary_verdict
    if decision == "allow":
        disp_verdict = evaluate_dispatch_pre_tool_use(tool_name, args)
        if disp_verdict.get("decision") == "deny":
            return {"decision": "deny", "rule": disp_verdict["rule"], "reason": disp_verdict["reason"], "bytes_avoided": 0}
    return {"decision": decision, "rule": rule, "reason": reason, "bytes_avoided": bytes_avoided}


def _format_pre_tool_use_response(fmt: str, verdict: dict[str, Any]) -> dict[str, Any]:
    if fmt == "claude-code":
        hook_out: dict[str, Any] = {"hookEventName": "PreToolUse", "permissionDecision": verdict["decision"]}
        if verdict["reason"]:
            hook_out["permissionDecisionReason"] = verdict["reason"]
        return {"hookSpecificOutput": hook_out}
    if fmt == "antigravity":
        out: dict[str, Any] = {"decision": verdict["decision"]}
        if verdict["reason"]:
            out["reason"] = verdict["reason"]
        return out
    out_gen: dict[str, Any] = {"allow": verdict["decision"] != "deny", "decision": verdict["decision"]}
    if verdict["rule"]:
        out_gen["rule"] = verdict["rule"]
    if verdict["reason"]:
        out_gen["reason"] = verdict["reason"]
    return out_gen


def evaluate_pre_invocation(
    payload: dict[str, Any],
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Combine delegation-enforcer and context-ceiling PreInvocation messages per host format."""
    fmt = detect_host_format(payload, host_format)
    del_out = _delegation_evaluate_pre_invocation(payload, data_dir=data_dir, host_format=fmt)
    ctx_out = evaluate_context_pre_invocation(payload, data_dir=data_dir, host_format=fmt)
    if not del_out:
        return ctx_out
    if not ctx_out:
        return del_out
    if fmt == "antigravity":
        return {"injectSteps": list(del_out.get("injectSteps") or []) + list(ctx_out.get("injectSteps") or [])}
    if fmt == "claude-code":
        d_msg = str((del_out.get("hookSpecificOutput") or {}).get("additionalContext") or "")
        c_msg = str((ctx_out.get("hookSpecificOutput") or {}).get("additionalContext") or "")
        return {"hookSpecificOutput": {"hookEventName": "PreInvocation", "additionalContext": "\n".join(m for m in (d_msg, c_msg) if m)}}
    steps = list(del_out.get("injectSteps") or []) + list(ctx_out.get("injectSteps") or [])
    merged_ctx = "\n".join(m for m in (str(del_out.get("context") or ""), str(ctx_out.get("context") or "")) if m)
    return {"injectSteps": steps, "context": merged_ctx}


def evaluate_pre_tool_use(payload: dict[str, Any], *, data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Evaluate a PreToolUse event and format response for the calling AI host."""
    started = time.perf_counter()
    fmt = detect_host_format(payload, host_format)
    tool_name, args = _extract_tool_and_args(payload)
    verdict = evaluate_policy_decision(tool_name, args)
    if verdict["decision"] == "allow":
        ctx_verdict = evaluate_context_pre_tool_use(payload, tool_name, args, data_dir=data_dir)
        if ctx_verdict.get("decision") == "deny":
            verdict = {"decision": "deny", "rule": str(ctx_verdict.get("rule") or "CONTEXT_CEILING_DENIED"), "reason": str(ctx_verdict.get("reason") or ""), "bytes_avoided": 0}
    if verdict["decision"] == "allow":
        del_verdict = evaluate_delegation_pre_tool_use(payload, tool_name, args, data_dir=data_dir)
        if del_verdict.get("decision") == "deny":
            verdict = {"decision": "deny", "rule": str(del_verdict.get("rule") or "DELEGATION_GUARD"), "reason": str(del_verdict.get("reason") or ""), "bytes_avoided": 0}
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    try:
        _append_metric_stdlib(
            "hook_pre_tool_use", data_dir, host_format=fmt, tool=tool_name,
            decision=verdict["decision"], rule=verdict["rule"], latency_ms=elapsed_ms, bytes_avoided=verdict["bytes_avoided"],
        )
    except (OSError, ValueError):
        pass
    return _format_pre_tool_use_response(fmt, verdict)


def evaluate_session_start(payload: dict[str, Any], *, data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Evaluate a SessionStart event and emit host-appropriate active override context."""
    started = time.perf_counter()
    fmt = detect_host_format(payload, host_format)
    workspace = _safe_path(payload.get("cwd"))
    if workspace is None and isinstance(payload.get("workspacePaths"), list):
        workspace = next((c for item in payload["workspacePaths"] if (c := _safe_path(item)) is not None), None)
    scan = _fast_scan_skill_tiers(workspace)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    try:
        _append_metric_stdlib(
            "hook_session_start", data_dir, host_format=fmt, latency_ms=elapsed_ms,
            tiers_present=scan["tiers_present"], total_skills=scan["total_skills"],
            overrides_count=len(scan["overrides"]), locks_count=len(scan["locks"]),
        )
    except (OSError, ValueError):
        pass
    parts = [
        f"[Omnibus Active] Tiers: {', '.join(scan['tiers_present']) or 'local-default'}",
        f"Skills: {scan['total_skills']}", f"Overrides: {len(scan['overrides'])}", f"Non-overridable locks: {len(scan['locks'])}",
    ]
    if scan["overrides"]:
        parts.append("Winning overrides: " + "; ".join(scan["overrides"][:6]))
    if scan["locks"]:
        parts.append("Pinned locks: " + "; ".join(scan["locks"][:6]))
    parts.append("Use native omnibus_* MCP tools (omnibus_ask, omnibus_query, omnibus_sources, omnibus_queue, omnibus_open_inspector, omnibus_metrics).")
    message = " | ".join(parts)
    if fmt == "claude-code":
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}
    if fmt == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": message}}]}
    return {"context": message, "tiers_present": scan["tiers_present"], "overrides": scan["overrides"], "locks": scan["locks"]}


def evaluate_post_tool_use(payload: dict[str, Any], *, data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Record PostToolUse diagnostics and delegation counters without mutating tool output."""
    fmt = detect_host_format(payload, host_format)
    tool_name, args = _extract_tool_and_args(payload)
    evaluate_delegation_post_tool_use(payload, tool_name, args, data_dir=data_dir)
    err = str(payload.get("error") or "").strip()
    if tool_name.startswith("omnibus") or err:
        try:
            _append_metric_stdlib("hook_post_tool_use", data_dir, host_format=fmt, tool=tool_name, has_error=bool(err))
        except (OSError, ValueError):
            pass
    return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omnibus-hook", description="Omnibus multi-host lifecycle hook runner.")
    parser.add_argument("event", choices=("session-start", "pre-invocation", "pre-tool-use", "post-tool-use", "stop"))
    parser.add_argument("--data-dir", default=None, help="Persistent metrics directory.")
    parser.add_argument("--format", choices=("auto", "generic", "claude-code", "cursor", "antigravity"), default="auto", help="Host hook wire format (defaults to auto-detect from stdin JSON).")
    args = parser.parse_args(argv)
    raw_chunk = sys.stdin.read(_MAX_STDIN_BYTES + 1)
    malformed_reason = ""
    payload: dict[str, Any] = {}
    if len(raw_chunk) > _MAX_STDIN_BYTES or len(raw_chunk.encode("utf-8")) > _MAX_STDIN_BYTES:
        malformed_reason = f"MALFORMED_HOOK_PAYLOAD: Omnibus fail-closed hook guard rejected stdin payload exceeding {_MAX_STDIN_BYTES} bytes."
    elif (raw_stdin := raw_chunk.strip()):
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                payload = parsed
            else:
                malformed_reason = "MALFORMED_HOOK_PAYLOAD: Omnibus fail-closed hook guard requires a JSON object payload."
        except ValueError:
            malformed_reason = "MALFORMED_HOOK_PAYLOAD: Omnibus fail-closed hook guard rejected malformed or truncated JSON stdin."
    if args.event == "pre-tool-use" and malformed_reason:
        fmt = detect_host_format({}, args.format)
        verdict = {"decision": "deny", "rule": "MALFORMED_HOOK_PAYLOAD", "reason": malformed_reason, "bytes_avoided": 0}
        try:
            _append_metric_stdlib(
                "hook_pre_tool_use", args.data_dir, host_format=fmt, tool="",
                decision="deny", rule="MALFORMED_HOOK_PAYLOAD", latency_ms=0.0, bytes_avoided=0,
            )
        except (OSError, ValueError):
            pass
        out = _format_pre_tool_use_response(fmt, verdict)
    elif args.event == "session-start":
        out = evaluate_session_start(payload, data_dir=args.data_dir, host_format=args.format)
    elif args.event == "pre-invocation":
        out = evaluate_pre_invocation(payload, data_dir=args.data_dir, host_format=args.format)
    elif args.event == "pre-tool-use":
        out = evaluate_pre_tool_use(payload, data_dir=args.data_dir, host_format=args.format)
    elif args.event == "stop":
        out = evaluate_stop(payload, data_dir=args.data_dir, host_format=args.format)
    else:
        out = evaluate_post_tool_use(payload, data_dir=args.data_dir, host_format=args.format)
    sys.stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
