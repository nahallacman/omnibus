# SPDX-License-Identifier: Apache-2.0
"""Fast pure-stdlib vendor-neutral lifecycle policy hooks with multi-host adapters."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any

_METRICS_FILENAME = "omnibus_metrics.jsonl"
_RAW_KG_FILES = frozenset({"knowledge-graph.json", "curated-graph.json"})
_GRAPHIFY_SEGMENTS = ("/.ai/graphify/", "\\.ai\\graphify\\")
_EXEMPT_FIXTURE_SEGMENTS = ("/tests/", "/example-repos/", "/containers/fixtures/", "/scratch/")
_OMNIBUS_KG_HEAD_RE = re.compile(rb'^\s*\{.{0,2000}"nodes"\s*:\s*\[', re.DOTALL)
_SCOPE_ENV_KEYS = (
    "OMNIBUS_COMPANY_KG_FILE",
    "OMNIBUS_GROUP_KG_FILE",
    "OMNIBUS_PERSONAL_KG_FILE",
    "OMNIBUS_COMPANY_SKILLS_DIR",
    "OMNIBUS_GROUP_SKILLS_DIR",
    "OMNIBUS_PERSONAL_SKILLS_DIR",
)
_SOURCE_PATH_KEYS = ("path", "repo_path", "vault", "vault_path", "root", "dir", "directory", "output_path", "local_path")
_AUTO_MERGE_RE = re.compile(r"(?i)(?:merge_when_pipeline_succeeds|--auto-merge\b|auto_merge\s*[:=]\s*true)")
_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})
_FALSY_ENV = frozenset({"0", "false", "no", "off"})
_FM_ID_RE = re.compile(r"(?m)^(?:id|name)\s*:\s*['\"]?([^'\"\n#]+)['\"]?")
_FM_LOCK_RE = re.compile(r"(?im)^non_overridable\s*:\s*true\b")
_TIERS = ("company", "group", "personal", "project", "project_local")
_READ_TOOLS = frozenset({"read_file", "view_file", "read"})
_WRITE_TOOLS = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "write",
    "edit",
    "multiedit",
})
_EXEC_TOOLS = frozenset({"run_command", "bash", "shell", "terminal"})
_ANTIGRAVITY_LIFECYCLE_KEYS = frozenset({
    "toolCall",
    "workspacePaths",
    "hookEventName",
    "invocationNum",
    "terminationReason",
    "continuationActive",
    "artifactDirectoryPath",
    "transcriptPath",
    "lastUserInput",
    "conversationId",
})

if __package__:
    from .delegation_guard import (
        evaluate_delegation_post_tool_use,
        evaluate_delegation_pre_tool_use,
        evaluate_pre_invocation,
        evaluate_stop,
    )
    from .fast_path_hints import evaluate_fast_path_pre_invocation
else:
    # Direct `python -S .../mcp/hooks.py` execution skips site-packages and omnibus_engine.__init__.
    _mcp_dir = str(Path(__file__).resolve().parent)
    if _mcp_dir not in sys.path:
        sys.path.insert(0, _mcp_dir)
    from delegation_guard import (  # type: ignore[import-not-found,no-redef]
        evaluate_delegation_post_tool_use,
        evaluate_delegation_pre_tool_use,
        evaluate_pre_invocation,
        evaluate_stop,
    )
    from fast_path_hints import evaluate_fast_path_pre_invocation  # type: ignore[import-not-found,no-redef]


def _safe_path(raw: Any) -> Path | None:
    """Convert str/Path to Path while rejecting NUL bytes and unexpanded ${...} tokens."""
    if not isinstance(raw, (str, Path)):
        return None
    text = str(raw).strip()
    # Reject empty strings, embedded NUL bytes, and unexpanded template variables before OS calls.
    if not text or "\x00" in text or (text.startswith("${") and text.endswith("}")):
        return None
    try:
        return Path(text)
    except ValueError:
        return None


def _append_metric_stdlib(event_type: str, data_dir: Path | str | None, **fields: Any) -> None:
    """Append one telemetry event using pure stdlib (avoids importing omnibus_engine.__init__)."""
    base = _safe_path(data_dir)
    # Prefer unified OMNIBUS_DATA_DIR / OMNIBUS_HOME / ~/.omnibus so CLI, IDE, and MCP share one ledger.
    if base is not None:
        target = base / _METRICS_FILENAME
    else:
        env_data = _safe_path(os.environ.get("OMNIBUS_DATA_DIR", ""))
        env_home = _safe_path(os.environ.get("OMNIBUS_HOME", ""))
        if env_data is not None:
            target = env_data / _METRICS_FILENAME
        elif env_home is not None:
            target = env_home / "data" / _METRICS_FILENAME
        else:
            target = Path.home() / ".omnibus" / "data" / _METRICS_FILENAME
    entry: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": event_type,
    }
    entry.update(fields)
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def _norm_posix(path_str: str) -> str:
    return path_str.replace("\\", "/")


def _is_fixture_path(norm_path: str) -> bool:
    low = norm_path.lower()
    # Prefix with '/' so relative fixture paths like 'tests/...' match '/tests/' cleanly.
    prefixed = f"/{low.lstrip('/')}"
    return any(seg in prefixed for seg in _EXEMPT_FIXTURE_SEGMENTS)


def _is_raw_kg_path(path_str: str) -> bool:
    if not path_str.strip() or "\x00" in path_str:
        return False
    norm = _norm_posix(path_str)
    if _is_fixture_path(norm):
        return False
    name = Path(norm).name.lower()
    if name in _RAW_KG_FILES:
        return True
    low = norm.lower()
    return name.endswith(".json") and any(seg.replace("\\", "/") in low for seg in _GRAPHIFY_SEGMENTS)


def _is_inside_code_repo(path_str: str) -> bool:
    """Fast stdlib check for whether a target KG file sits inside a code/tool repository."""
    if not path_str or "\x00" in path_str:
        return False
    try:
        target = Path(path_str).resolve()
    except (OSError, ValueError):
        return False
    cur = target.parent
    for _ in range(12):
        try:
            # Code repos contain pyproject.toml or package.json alongside .git/src.
            if (cur / "pyproject.toml").is_file() or (cur / "package.json").is_file():
                return True
        except (OSError, ValueError):
            return False
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def _extract_target_path(args: dict[str, Any]) -> str:
    for key in ("Path", "path", "TargetFile", "file_path", "filePath", "AbsolutePath"):
        val = args.get(key)
        # Skip non-strings, blank paths, and NUL-byte payloads so downstream OS probes stay crash-safe.
        if isinstance(val, str) and val.strip() and "\x00" not in val:
            return val.strip()
    return ""


def detect_host_format(payload: dict[str, Any], requested: str = "auto") -> str:
    """Auto-detect wire format across Antigravity, Claude Code, Cursor, and generic JSON hosts."""
    req = str(requested or "auto").strip().lower()
    if req in {"antigravity", "claude-code", "cursor", "generic"}:
        return req
    # Detect Claude Code hooks first via unique snake_case keys so shared fields never misclassify.
    if any(k in payload for k in ("tool_name", "tool_input", "hook_event_name", "stop_hook_active")):
        return "claude-code"
    if any(k in payload for k in _ANTIGRAVITY_LIFECYCLE_KEYS):
        return "antigravity"
    return "generic"


def _extract_tool_and_args(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Normalize tool name and argument dict from any supported AI host hook payload."""
    if isinstance(payload.get("toolCall"), dict):
        tc = payload["toolCall"]
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        return str(tc.get("name") or "").strip().lower(), args
    if "tool_name" in payload or "tool_input" in payload:
        args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        return str(payload.get("tool_name") or "").strip().lower(), args
    args = payload.get("args") if isinstance(payload.get("args"), dict) else payload
    return str(payload.get("tool") or payload.get("name") or "").strip().lower(), args


def _fast_scan_skill_tiers(workspace: Path | None) -> dict[str, Any]:
    """Sub-10ms pure-stdlib scan of skill tiers, local overrides, and non_overridable locks."""
    tier_dirs: dict[str, Path] = {}
    env_tiers = _safe_path(os.environ.get("OMNIBUS_TIERS_DIR", ""))
    home_env = _safe_path(os.environ.get("OMNIBUS_HOME", ""))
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
            locked = bool(_FM_LOCK_RE.search(head))
            seen.setdefault(sid, []).append((tier, locked))

    overrides: list[str] = []
    locks: list[str] = []
    for sid, entries in sorted(seen.items()):
        lock_tier = next((t for t, is_locked in entries if is_locked), None)
        if lock_tier is not None:
            locks.append(f"{sid} ({lock_tier})")
            continue
        if len(entries) > 1:
            overrides.append(f"{sid}: {entries[-1][0]} > {entries[0][0]}")

    return {
        "tiers_present": sorted(tier_dirs.keys()),
        "total_skills": len(seen),
        "overrides": overrides,
        "locks": locks,
    }


def _resolve_payload_workspace(payload: dict[str, Any]) -> Path | None:
    """Resolve workspace root from payload cwd or first valid workspacePaths entry."""
    workspace = _safe_path(payload.get("cwd"))
    if workspace is None and isinstance(payload.get("workspacePaths"), list):
        for item in payload["workspacePaths"]:
            cand = _safe_path(item)
            if cand is not None:
                return cand
    return workspace


def _resolve_target_path(target: str, workspace: Path | str | None) -> str:
    """Resolve a relative tool target path against workspace when provided."""
    if not target:
        return ""
    ws = _safe_path(workspace)
    if ws is None:
        return target
    try:
        tpath = Path(target)
        if not tpath.is_absolute():
            return str((ws / tpath).resolve())
    except (OSError, ValueError):
        return target
    return target


def _raw_kg_guard_mode() -> str:
    """Resolve raw-KG read guard mode: off, strict (global filename), scoped (Omnibus dirs only), or default."""
    flag = os.environ.get("OMNIBUS_RAW_KG_GUARD", "").strip().lower()
    if flag in _FALSY_ENV:
        return "off"
    if flag == "strict":
        return "strict"
    scoped_env = os.environ.get("OMNIBUS_RAW_KG_GUARD_SCOPED", "").strip().lower()
    if flag == "scoped" or scoped_env in _TRUTHY_ENV:
        return "scoped"
    return "default"


def _is_raw_kg_guard_enabled() -> bool:
    """Return True by default unless OMNIBUS_RAW_KG_GUARD explicitly opts out (0/false/no/off)."""
    return _raw_kg_guard_mode() != "off"


def _add_scope_candidate(paths: list[Path], raw: Any) -> None:
    cand = _safe_path(raw)
    if cand is not None:
        paths.append(cand)


def _collect_omnibus_scope_paths() -> list[Path]:
    """Collect Omnibus home, tiers, and registered source/config directories using pure stdlib."""
    home_dir = _safe_path(os.environ.get("OMNIBUS_HOME", "")) or (Path.home() / ".omnibus")
    tiers_dir = _safe_path(os.environ.get("OMNIBUS_TIERS_DIR", "")) or (home_dir / "tiers")
    roots: list[Path] = [home_dir, tiers_dir]
    for env_key in _SCOPE_ENV_KEYS:
        _add_scope_candidate(roots, os.environ.get(env_key, ""))

    sources_file = _safe_path(os.environ.get("OMNIBUS_SOURCES_FILE", "")) or (home_dir / "sources.json")
    try:
        if sources_file.is_file() and sources_file.stat().st_size <= 512 * 1024:
            doc = json.loads(sources_file.read_text(encoding="utf-8", errors="replace"))
            sources = doc.get("sources") if isinstance(doc, dict) else None
            if isinstance(sources, list):
                for item in sources:
                    if not isinstance(item, dict) or item.get("enabled") is False:
                        continue
                    cfg = item.get("config")
                    if not isinstance(cfg, dict):
                        continue
                    for key in _SOURCE_PATH_KEYS:
                        _add_scope_candidate(roots, cfg.get(key))
                    for container_key in ("paths", "repos", "tier_repos"):
                        container = cfg.get(container_key)
                        if isinstance(container, list):
                            for entry in container:
                                _add_scope_candidate(roots, entry)
                        elif isinstance(container, dict):
                            for entry in container.values():
                                _add_scope_candidate(roots, entry)
    except (OSError, ValueError, TypeError):
        pass

    cfg_file = home_dir / "config.json"
    try:
        if cfg_file.is_file() and cfg_file.stat().st_size <= 128 * 1024:
            cfg_doc = json.loads(cfg_file.read_text(encoding="utf-8", errors="replace"))
            if isinstance(cfg_doc, dict):
                for key in ("tiers_dir", "data_dir"):
                    _add_scope_candidate(roots, cfg_doc.get(key))
                for section in ("tiers", "tier_dirs", "kg_files", "repos"):
                    sec_val = cfg_doc.get(section)
                    if isinstance(sec_val, dict):
                        for entry in sec_val.values():
                            _add_scope_candidate(roots, entry)
    except (OSError, ValueError, TypeError):
        pass
    return roots


def _is_in_omnibus_scope(path_str: str) -> bool:
    """Return True when target resides under .ai/graphify/, OMNIBUS_HOME, tiers, or a registered source dir."""
    norm = _norm_posix(path_str).lower()
    prefixed = f"/{norm.lstrip('/')}"
    if "/.ai/graphify/" in prefixed:
        return True
    try:
        target_norm = Path(os.path.normcase(str(Path(path_str).resolve())))
    except (OSError, ValueError):
        return False
    for scope_root in _collect_omnibus_scope_paths():
        try:
            root_norm = Path(os.path.normcase(str(scope_root.resolve())))
            if target_norm == root_norm or target_norm.is_relative_to(root_norm):
                return True
        except (OSError, ValueError):
            continue
    return False


def _looks_like_omnibus_kg_file(path_str: str) -> bool:
    """Inspect file prefix to confirm an on-disk Omnibus KG schema (JSON object containing a 'nodes' list)."""
    try:
        candidate = Path(path_str)
        if not candidate.is_file():
            return False
        with open(candidate, "rb") as fh:
            head = fh.read(2048)
    except (OSError, ValueError):
        return False
    return bool(_OMNIBUS_KG_HEAD_RE.search(head))


def _should_block_raw_kg_read(target: str) -> bool:
    """Scope raw-KG read blocking to Omnibus-owned paths (or Omnibus JSON graphs) unless strict/off."""
    if not _is_raw_kg_path(target):
        return False
    mode = _raw_kg_guard_mode()
    if mode == "off":
        return False
    if mode == "strict":
        return True
    if _is_in_omnibus_scope(target):
        return True
    if mode == "scoped":
        return False
    return _looks_like_omnibus_kg_file(target)


def _is_auto_merge_guard_enabled() -> bool:
    """Return True only when strict governance or explicit auto-merge guard opt-in is active."""
    flag = os.environ.get("OMNIBUS_BLOCK_AUTO_MERGE", "").strip().lower()
    mode = os.environ.get("OMNIBUS_GOVERNANCE_MODE", "").strip().lower()
    return flag in _TRUTHY_ENV or mode == "strict"


def evaluate_policy_decision(
    tool_name: str,
    args: dict[str, Any],
    *,
    workspace: Path | str | None = None,
) -> dict[str, Any]:
    """Vendor-neutral PreToolUse policy evaluation (context hygiene, repo boundary, opt-in auto-merge)."""
    decision = "allow"
    reason = ""
    rule = ""
    bytes_avoided = 0

    if tool_name in _READ_TOOLS:
        target = _resolve_target_path(_extract_target_path(args), workspace)
        if _should_block_raw_kg_read(target):
            decision = "deny"
            rule = "RAW_KG_CONTEXT_BLOAT_GUARD"
            reason = (
                "Omnibus context-hygiene guard: do not read raw Knowledge Graph JSON directly. "
                "Use the native omnibus_query or omnibus_status MCP tool instead."
            )
            try:
                if Path(target).is_file():
                    bytes_avoided = int(Path(target).stat().st_size)
            except (OSError, ValueError):
                bytes_avoided = 0
    elif tool_name in _WRITE_TOOLS:
        target = _resolve_target_path(_extract_target_path(args), workspace)
        if _is_raw_kg_path(target) and _is_inside_code_repo(target):
            decision = "deny"
            rule = "TOOL_REPO_KG_WRITE_BLOCKED"
            reason = (
                "TOOL_REPO_KG_WRITE_BLOCKED: Knowledge Graph data must live outside code repositories. "
                "Use omnibus_add_node / omnibus_add_edge MCP tools instead."
            )
    elif tool_name in _EXEC_TOOLS:
        # Enforce auto-merge guard only when explicitly opted in so general users' shell commands are undisturbed.
        if _is_auto_merge_guard_enabled():
            cmd = str(args.get("CommandLine") or args.get("command") or "")
            if _AUTO_MERGE_RE.search(cmd):
                decision = "deny"
                rule = "AUTO_MERGE_BLOCKED"
                reason = "Omnibus governance guard: AI agents must never enable auto-merge on pull/merge requests."

    return {
        "decision": decision,
        "rule": rule,
        "reason": reason,
        "bytes_avoided": bytes_avoided,
    }


def evaluate_pre_tool_use(
    payload: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Evaluate a PreToolUse event and format response for the calling AI host."""
    started = time.perf_counter()
    fmt = detect_host_format(payload, host_format)
    tool_name, args = _extract_tool_and_args(payload)
    workspace = _resolve_payload_workspace(payload)
    verdict = evaluate_policy_decision(tool_name, args, workspace=workspace)
    if verdict["decision"] == "allow":
        del_verdict = evaluate_delegation_pre_tool_use(payload, tool_name, args, data_dir=data_dir)
        if del_verdict.get("decision") == "deny":
            verdict = {
                "decision": "deny",
                "rule": str(del_verdict.get("rule") or "DELEGATION_GUARD"),
                "reason": str(del_verdict.get("reason") or ""),
                "bytes_avoided": 0,
            }
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    try:
        _append_metric_stdlib(
            "hook_pre_tool_use",
            data_dir,
            host_format=fmt,
            tool=tool_name,
            decision=verdict["decision"],
            rule=verdict["rule"],
            latency_ms=elapsed_ms,
            bytes_avoided=verdict["bytes_avoided"],
        )
    except (OSError, ValueError):
        pass

    if fmt == "claude-code":
        hook_out: dict[str, Any] = {
            "hookEventName": "PreToolUse",
            "permissionDecision": verdict["decision"],
        }
        if verdict["reason"]:
            hook_out["permissionDecisionReason"] = verdict["reason"]
        return {"hookSpecificOutput": hook_out}

    if fmt == "antigravity":
        out: dict[str, Any] = {"decision": verdict["decision"]}
        if verdict["reason"]:
            out["reason"] = verdict["reason"]
        return out

    # Generic / Cursor portable JSON contract.
    out_gen: dict[str, Any] = {
        "allow": verdict["decision"] != "deny",
        "decision": verdict["decision"],
    }
    if verdict["rule"]:
        out_gen["rule"] = verdict["rule"]
    if verdict["reason"]:
        out_gen["reason"] = verdict["reason"]
    return out_gen


def evaluate_session_start(
    payload: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Evaluate a SessionStart event and emit host-appropriate active override context."""
    started = time.perf_counter()
    fmt = detect_host_format(payload, host_format)
    workspace = _resolve_payload_workspace(payload)

    scan = _fast_scan_skill_tiers(workspace)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    try:
        _append_metric_stdlib(
            "hook_session_start",
            data_dir,
            host_format=fmt,
            latency_ms=elapsed_ms,
            tiers_present=scan["tiers_present"],
            total_skills=scan["total_skills"],
            overrides_count=len(scan["overrides"]),
            locks_count=len(scan["locks"]),
        )
    except (OSError, ValueError):
        pass

    parts = [
        f"[Omnibus Active] Tiers: {', '.join(scan['tiers_present']) or 'local-default'}",
        f"Skills: {scan['total_skills']}",
        f"Overrides: {len(scan['overrides'])}",
        f"Non-overridable locks: {len(scan['locks'])}",
    ]
    if scan["overrides"]:
        parts.append("Winning overrides: " + "; ".join(scan["overrides"][:6]))
    if scan["locks"]:
        parts.append("Pinned locks: " + "; ".join(scan["locks"][:6]))
    parts.append(
        "Workflow: query omnibus_ask/omnibus_query before broad file reads; route routine git/CI ops "
        "via omnibus_decide/omnibus_route_local; persist knowledge directly via omnibus_ingest "
        "(inspect via omnibus_metrics)."
    )
    message = " | ".join(parts)

    if fmt == "claude-code":
        return {
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": message,
            },
        }
    if fmt == "antigravity":
        return {
            "injectSteps": [
                {"systemMessage": {"systemMessage": message}},
            ],
        }
    return {
        "context": message,
        "tiers_present": scan["tiers_present"],
        "overrides": scan["overrides"],
        "locks": scan["locks"],
    }


def evaluate_post_tool_use(
    payload: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Record PostToolUse diagnostics and delegation counters without mutating tool output."""
    fmt = detect_host_format(payload, host_format)
    tool_name, args = _extract_tool_and_args(payload)
    evaluate_delegation_post_tool_use(payload, tool_name, args, data_dir=data_dir)
    err = str(payload.get("error") or "").strip()
    if tool_name.startswith("omnibus") or err:
        try:
            _append_metric_stdlib(
                "hook_post_tool_use",
                data_dir,
                host_format=fmt,
                tool=tool_name,
                has_error=bool(err),
            )
        except (OSError, ValueError):
            pass
    return {}


def evaluate_pre_invocation_hook(
    payload: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Run delegation-guard PreInvocation first; fall through to advisory fast-path hints."""
    delegation_out = evaluate_pre_invocation(payload, data_dir=data_dir, host_format=host_format)
    if delegation_out:
        return delegation_out
    return evaluate_fast_path_pre_invocation(payload, data_dir=data_dir, host_format=host_format)


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(prog="omnibus-hook", description="Omnibus multi-host lifecycle hook runner.")
        parser.add_argument(
            "event",
            choices=("session-start", "pre-invocation", "pre-tool-use", "post-tool-use", "stop"),
        )
        parser.add_argument("--data-dir", default=None, help="Persistent metrics directory.")
        parser.add_argument(
            "--format",
            choices=("auto", "generic", "claude-code", "cursor", "antigravity"),
            default="auto",
            help="Host hook wire format (defaults to auto-detect from stdin JSON).",
        )
        args = parser.parse_args(argv)

        raw_stdin = sys.stdin.read().strip()
        try:
            payload = json.loads(raw_stdin) if raw_stdin else {}
        except ValueError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}

        if args.event == "session-start":
            out = evaluate_session_start(payload, data_dir=args.data_dir, host_format=args.format)
        elif args.event == "pre-invocation":
            out = evaluate_pre_invocation_hook(payload, data_dir=args.data_dir, host_format=args.format)
        elif args.event == "pre-tool-use":
            out = evaluate_pre_tool_use(payload, data_dir=args.data_dir, host_format=args.format)
        elif args.event == "stop":
            out = evaluate_stop(payload, data_dir=args.data_dir, host_format=args.format)
        else:
            out = evaluate_post_tool_use(payload, data_dir=args.data_dir, host_format=args.format)

        sys.stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0
    except Exception:
        # Fail open on unexpected runtime exceptions so IDE hook lifecycles never break.
        sys.stdout.write("{}\n")
        sys.stdout.flush()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
