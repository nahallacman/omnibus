# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib portable context-ceiling guard for PreInvocation and PreToolUse hooks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
from typing import Any, Mapping

CONTEXT_WARN_TOKENS = 120_000
CONTEXT_COMPACT_TOKENS = 150_000
CONTEXT_SUBAGENT_DENY_TOKENS = 160_000
CONTEXT_SUBAGENT_HARD_DENY_TOKENS = 175_000

_EXEC_TOOLS = frozenset({"run_command", "bash", "shell", "terminal"})
_CHECKPOINT_SUBCMDS = frozenset({"status", "add", "commit"})
_CHAIN_TOKENS = ("\n", "\r", ";", "&&", "||", "|", ">", "<", "`", "$(")
_DIRECT_TOKEN_KEYS = ("contextTokens", "context_tokens", "totalTokens", "total_tokens", "tokenCount", "token_count")
_TAIL_READ_BYTES = 65536


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return default


def _is_guard_disabled() -> bool:
    return os.environ.get("OMNIBUS_CONTEXT_GUARD", "").strip().lower() in {"0", "false", "off"}


def is_subagent_env() -> bool:
    """Return True when running inside a dispatched worker/subagent environment."""
    for env_var in ("OMNIBUS_SUBAGENT", "BRAIN_SUBAGENT"):
        if os.environ.get(env_var, "").strip().lower() in {"1", "true", "yes"}:
            return True
    return False


def _tokens_from_record(rec: Mapping[str, Any]) -> int:
    for key in _DIRECT_TOKEN_KEYS:
        val = _safe_int(rec.get(key), 0)
        if val > 0:
            return val
    usage = rec.get("usage")
    if isinstance(usage, Mapping):
        for key in ("context_tokens", "contextTokens", "total_tokens", "totalTokens"):
            val = _safe_int(usage.get(key), 0)
            if val > 0:
                return val
        inp = _safe_int(usage.get("input_tokens"), 0)
        cache_r = _safe_int(usage.get("cache_read_input_tokens"), 0)
        cache_c = _safe_int(usage.get("cache_creation_input_tokens"), 0)
        out = _safe_int(usage.get("output_tokens"), 0)
        total = inp + cache_r + cache_c + out
        if total > 0:
            return total
    return 0


def extract_context_tokens(payload: Mapping[str, Any]) -> int:
    """Extract current context token count from hook payload or bounded transcript tail."""
    direct = _tokens_from_record(payload)
    if direct > 0:
        return direct
    raw_tp = payload.get("transcriptPath") or payload.get("transcript_path")
    if not isinstance(raw_tp, (str, Path)):
        return 0
    tp_str = str(raw_tp).strip()
    if not tp_str or "\x00" in tp_str:
        return 0
    try:
        tpath = Path(tp_str)
        if not tpath.is_file():
            return 0
        size = tpath.stat().st_size
        with open(tpath, "rb") as fh:
            if size > _TAIL_READ_BYTES:
                fh.seek(size - _TAIL_READ_BYTES)
            chunk = fh.read(_TAIL_READ_BYTES).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return 0

    for line in reversed(chunk.splitlines()):
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            rec = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(rec, Mapping):
            tok = _tokens_from_record(rec)
            if tok > 0:
                return tok
    return 0


def is_git_checkpoint_command(tool_name: str, args: Mapping[str, Any]) -> bool:
    """Return True only for single unchained ``git status|add|commit`` checkpoint commands."""
    if str(tool_name or "").strip().lower() not in _EXEC_TOOLS:
        return False
    cmd = str(args.get("CommandLine") or args.get("command") or "").strip()
    if not cmd or any(tok in cmd for tok in _CHAIN_TOKENS):
        return False
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False
    if not tokens:
        return False
    exe = Path(tokens[0].replace("\\", "/")).name.lower()
    if exe not in {"git", "git.exe"}:
        return False
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-C":
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok.lower() in _CHECKPOINT_SUBCMDS
    return False


def _detect_format(payload: Mapping[str, Any], requested: str = "auto") -> str:
    req = str(requested or "auto").strip().lower()
    if req in {"antigravity", "claude-code", "cursor", "generic"}:
        return req
    if any(k in payload for k in ("tool_name", "tool_input", "hook_event_name", "stop_hook_active")):
        return "claude-code"
    if any(k in payload for k in ("toolCall", "workspacePaths", "hookEventName", "invocationNum", "conversationId")):
        return "antigravity"
    return "generic"


def evaluate_context_pre_invocation(
    payload: Mapping[str, Any],
    *,
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Emit context-ceiling warnings at 120K and compact urges at 150K in PreInvocation."""
    del data_dir
    if _is_guard_disabled():
        return {}
    tokens = extract_context_tokens(payload)
    if tokens < CONTEXT_WARN_TOKENS:
        return {}
    k_val = tokens // 1000
    if tokens >= CONTEXT_COMPACT_TOKENS:
        level = "compact"
        message = (
            f"[OMNIBUS_CONTEXT_GUARD] Context at {k_val}K/150K (compact urge): "
            "run /compact or commit and hand off immediately before hitting the ceiling."
        )
    else:
        level = "warn"
        message = (
            f"[OMNIBUS_CONTEXT_GUARD] Context at {k_val}K/150K: "
            "finish the current step and run /compact soon."
        )
    fmt = _detect_format(payload, host_format)
    if fmt == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": message}}]}
    if fmt == "claude-code":
        return {"hookSpecificOutput": {"hookEventName": "PreInvocation", "additionalContext": message}}
    return {
        "injectSteps": [{"systemMessage": {"systemMessage": message}}],
        "context": message,
        "level": level,
        "tokens": tokens,
    }


def evaluate_context_pre_tool_use(
    payload: Mapping[str, Any],
    tool_name: str,
    args: Mapping[str, Any],
    *,
    data_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Enforce subagent context ceilings (160K checkpoint grace, 175K hard deny)."""
    del data_dir
    allow = {"decision": "allow", "rule": "", "reason": ""}
    if _is_guard_disabled() or not is_subagent_env():
        return allow
    tokens = extract_context_tokens(payload)
    if tokens >= CONTEXT_SUBAGENT_HARD_DENY_TOKENS:
        return {
            "decision": "deny",
            "rule": "CONTEXT_CEILING_HARD_DENY",
            "reason": (
                f"OMNIBUS_CONTEXT_GUARD: Subagent context ({tokens:,} >= "
                f"{CONTEXT_SUBAGENT_HARD_DENY_TOKENS:,}) reached hard ceiling. Stop and report status."
            ),
        }
    if tokens >= CONTEXT_SUBAGENT_DENY_TOKENS:
        if is_git_checkpoint_command(tool_name, args):
            return {"decision": "allow", "rule": "CONTEXT_CEILING_CHECKPOINT_GRACE", "reason": ""}
        return {
            "decision": "deny",
            "rule": "CONTEXT_CEILING_SUBAGENT_DENY",
            "reason": (
                f"OMNIBUS_CONTEXT_GUARD: Subagent context ({tokens:,} >= "
                f"{CONTEXT_SUBAGENT_DENY_TOKENS:,}) blocks '{tool_name}'. "
                f"Only git status/add/commit checkpoint commands are permitted below {CONTEXT_SUBAGENT_HARD_DENY_TOKENS:,}."
            ),
        }
    return allow
