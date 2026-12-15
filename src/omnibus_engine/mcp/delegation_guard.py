# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib Hybrid Mechanical Delegation Enforcer for multi-host AI lifecycle hooks."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

DEFAULT_INLINE_OVERRIDE_PHRASES: tuple[str, ...] = (
    "do it inline", "don't spin up", "dont spin up", "no subagent",
    "no subagents", "on the main thread", "inline only", "quick inline",
)
_VALID_MODES = frozenset({"hybrid", "strict", "advisory", "off"})
_EXEMPT_TOOLS = frozenset({
    "invoke_subagent", "run_workflow", "define_subagent", "send_message", "manage_subagents",
    "ask_question", "update_steps", "update_focus", "schedule", "manage_task",
    "read_file", "view_file", "view_file_outline", "view_code_item",
    "grep_search", "find_by_name", "list_dir", "read",
})
_WRITE_TOOLS = frozenset({
    "write_file", "edit_file", "write_to_file", "replace_file_content",
    "multi_replace_file_content", "write", "edit", "multiedit",
})
_EXEC_TOOLS = frozenset({"run_command", "bash", "shell", "terminal"})
_ANTIGRAVITY_KEYS = frozenset({
    "toolCall", "workspacePaths", "hookEventName", "invocationNum", "terminationReason",
    "continuationActive", "artifactDirectoryPath", "transcriptPath", "lastUserInput", "conversationId",
})
_EXPLICIT_TRIGGER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(f"(?i){pat}"))
    for name, pat in (
        ("side_task", r"\b(?:side[\s-]+tasks?|as\s+a\s+side)\b"),
        ("spin_worker", r"\bspin[\s-]+(?:off|up)\b"),
        ("parallel_work", r"\b(?:in\s+parallel|parallel\s+(?:subagents?|workers?)|at\s+the\s+same\s+time)\b"),
        ("background_work", r"\bbackground\s+(?:tasks?|workers?)\b"),
        ("delegate", r"\bdelegate\b"),
        ("teamwork_cmd", r"(?<!\w)/teamwork\b"),
        ("multi_track", r"\b(?:multi[\s-]+track|tracks\s+\d+(?:\s*,\s*\d+)*\s+and\s+\d+|do\s+\d+(?:\s*,\s*\d+)*\s+and\s+\d+)\b"),
        ("multi_repo", r"\b(?:both|multiple|across)\s+repos\b"),
    )
)
_MULTI_ITEM_TASK_RE = re.compile(
    r"(?i)^\s*(?:\d+[\.\)]|[-*])\s+.*\b"
    r"(?:build|implement|add|fix|audit|refactor|test|push|create|update|migrate|deploy|verify|wire)\b"
)
_GIT_CALL_OP_RE = re.compile(r"""^\s*&\s*(?:"[^"]*git(?:\.exe)?"|'[^']*git(?:\.exe)?'|[^\s]*git(?:\.exe)?)\s+""", re.I)
_LIGHT_CMD_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(f"(?i){pat}")
    for pat in (
        r"""^git(?:\s+-C\s+(?:"[^"]+"|'[^']+'|\S+))*\s+(?:status|log|branch|worktree|remote|rev-parse)\b""",
        r"""^git(?:\s+-C\s+(?:"[^"]+"|'[^']+'|\S+))*\s+diff\b.*\s--stat\b""",
        r"^(?:ls|dir|get-childitem|pwd)\b",
        r"^docker\s+(?:images|login)\b",
        r"^kubectl\s+(?:get|logs)\b",
        r"^omnibus\s+(?:--version|status|route\s+--list-actions)\b",
    )
)
_HEAVY_SHELL_METACHARS = ("\n", "\r", ";", "&&", "||", ">", "<<")
_SYS_HEADER_RE = re.compile(r'"(?:source"\s*:\s*"SYSTEM|type"\s*:\s*"SYSTEM_MESSAGE)"')
_DELEGATE_HINT = "Delegate via invoke_subagent or run_workflow, or ask the user to say 'do it inline'."


def _strip_yaml_comment(raw: str) -> str:
    in_sq = in_dq = False
    for idx, ch in enumerate(raw):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            return raw[:idx].strip()
    return raw.strip()


def _unquote(raw: str) -> str:
    val = raw.strip()
    return val[1:-1] if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"') else val


def _parse_yaml_delegation_block(text: str) -> dict[str, Any]:
    """Pure-stdlib parser for the top-level ``delegation:`` section of ``.ai/harness.yaml``."""
    parsed: dict[str, Any] = {}
    in_section, section_indent, active_list_key = False, -1, None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_section:
            in_section = indent == 0 and stripped.startswith("delegation:")
            continue
        if indent == 0:
            break
        section_indent = indent if section_indent < 0 else section_indent
        if active_list_key is not None and stripped.startswith("- "):
            item = _unquote(_strip_yaml_comment(stripped[2:]))
            if item:
                parsed.setdefault(active_list_key, []).append(item)
            continue
        active_list_key = None
        if indent > section_indent or ":" not in stripped:
            continue
        key, _, rest = stripped.partition(":")
        key, val_raw = key.strip(), _strip_yaml_comment(rest)
        if not val_raw:
            parsed[key], active_list_key = [], key
        elif val_raw.startswith("[") and val_raw.endswith("]"):
            parsed[key] = [_unquote(p) for p in val_raw[1:-1].split(",") if _unquote(p)]
        elif val_raw.lower() in ("true", "yes", "false", "no"):
            parsed[key] = val_raw.lower() in ("true", "yes")
        elif re.fullmatch(r"-?\d+", val_raw):
            parsed[key] = int(val_raw)
        else:
            parsed[key] = _unquote(val_raw)
    return parsed


def load_delegation_policy(workspace: Path | None) -> dict[str, Any]:
    """Load Hybrid delegation policy defaults with optional ``.ai/harness.yaml`` overrides."""
    policy: dict[str, Any] = {
        "enabled": True, "mode": "hybrid", "soft_block_heavy_call_threshold": 4,
        "coordinator_micro_command_allowance": 2, "stop_audit_enabled": True,
        "allow_inline_override_phrases": DEFAULT_INLINE_OVERRIDE_PHRASES,
    }
    overrides: dict[str, Any] = {}
    if workspace is not None and (Path(workspace) / ".ai" / "harness.yaml").is_file():
        try:
            overrides = _parse_yaml_delegation_block((Path(workspace) / ".ai" / "harness.yaml").read_text(encoding="utf-8", errors="replace"))
        except OSError:
            overrides = {}

    raw_mode = str(overrides.get("mode") or policy["mode"]).strip().lower()
    if raw_mode in _VALID_MODES:
        policy["mode"] = raw_mode
    if policy["mode"] == "strict" and "soft_block_heavy_call_threshold" not in overrides:
        policy["soft_block_heavy_call_threshold"] = 2
    for bkey in ("enabled", "stop_audit_enabled"):
        if isinstance(overrides.get(bkey), bool):
            policy[bkey] = overrides[bkey]
    for ikey, floor in (("soft_block_heavy_call_threshold", 1), ("coordinator_micro_command_allowance", 0)):
        if isinstance(overrides.get(ikey), int) and not isinstance(overrides.get(ikey), bool):
            policy[ikey] = max(floor, overrides[ikey])
    if isinstance(overrides.get("allow_inline_override_phrases"), list):
        cleaned = tuple(str(p).strip().lower() for p in overrides["allow_inline_override_phrases"] if str(p).strip())
        if cleaned:
            policy["allow_inline_override_phrases"] = cleaned
    return policy


def _effective_threshold(policy: dict[str, Any]) -> int:
    base = max(1, int(policy.get("soft_block_heavy_call_threshold", 4)))
    return min(base, 2) if str(policy.get("mode") or "hybrid") == "strict" else base


def _resolve_workspace(payload: dict[str, Any]) -> Path | None:
    ws_paths = payload.get("workspacePaths") if isinstance(payload.get("workspacePaths"), list) else []
    cwd_raw = str(payload.get("cwd") or (ws_paths[0] if ws_paths else "") or "").strip()
    return Path(cwd_raw) if cwd_raw else None


def _detect_format(payload: dict[str, Any], requested: str = "auto") -> str:
    req = str(requested or "auto").strip().lower()
    if req in {"antigravity", "claude-code", "cursor", "generic"}:
        return req
    if any(k in payload for k in _ANTIGRAVITY_KEYS):
        return "antigravity"
    if "tool_name" in payload or "tool_input" in payload or "hook_event_name" in payload:
        return "claude-code"
    return "generic"


def is_subagent_session(payload: dict[str, Any]) -> bool:
    """Detect child subagent sessions via env role, system-message prompt, or transcript line 1."""
    if os.environ.get("OMNIBUS_DELEGATION_ROLE", "").strip().lower() == "worker":
        return True
    last_input = str(payload.get("lastUserInput") or "").lstrip()
    if last_input.startswith(("<SYSTEM_MESSAGE>", "[Message]", "The following is a <SYSTEM_MESSAGE>")):
        return True
    transcript_raw = str(payload.get("transcriptPath") or "").strip()
    tpath = Path(transcript_raw) if transcript_raw else None
    if tpath is None or not tpath.is_file():
        return False
    try:
        with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
            first_line = fh.readline(4096).strip()
    except OSError:
        return False
    if not first_line:
        return False
    try:
        rec = json.loads(first_line)
        if not isinstance(rec, dict):
            return False
        src, rtype = str(rec.get("source") or "").strip().upper(), str(rec.get("type") or "").strip().upper()
        content = str(rec.get("content") or "")
        # Subagent transcripts begin with SYSTEM / SYSTEM_MESSAGE or an inter-agent [Message] with sender=.
        return src == "SYSTEM" or rtype == "SYSTEM_MESSAGE" or ("[Message]" in content and "sender=" in content)
    except ValueError:
        # Handle >4096B truncated first JSON lines via structured header metadata + message marker.
        header = first_line.split('"content"', 1)[0]
        return bool(_SYS_HEADER_RE.search(header)) or ("[Message]" in first_line and "sender=" in first_line)


def classify_user_turn(last_user_input: str, policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Classify whether the current user turn explicitly requires delegation or allows inline execution."""
    raw = str(last_user_input or "").strip()
    fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    if not raw:
        return {"delegation_required": False, "trigger_reason": "", "inline_override": False, "turn_fingerprint": fp}
    pol = policy if policy is not None else load_delegation_policy(None)
    low = raw.lower()
    for phrase in pol.get("allow_inline_override_phrases", DEFAULT_INLINE_OVERRIDE_PHRASES):
        norm = str(phrase).strip().lower()
        if norm and norm in low:
            return {"delegation_required": False, "trigger_reason": f"inline_override:{norm}", "inline_override": True, "turn_fingerprint": fp}
    for reason_name, pattern in _EXPLICIT_TRIGGER_PATTERNS:
        if pattern.search(raw):
            return {"delegation_required": True, "trigger_reason": reason_name, "inline_override": False, "turn_fingerprint": fp}
    action_items = sum(1 for line in raw.splitlines() if _MULTI_ITEM_TASK_RE.search(line))
    if action_items >= 2:
        return {"delegation_required": True, "trigger_reason": f"multi_item_prompt:{action_items}", "inline_override": False, "turn_fingerprint": fp}
    return {"delegation_required": False, "trigger_reason": "", "inline_override": False, "turn_fingerprint": fp}


def is_lightweight_exec_command(command: str) -> bool:
    """Return True only for single lightweight coordinator setup/probe shell commands."""
    cmd = str(command or "").strip()
    if not cmd:
        return True
    if any(tok in cmd for tok in _HEAVY_SHELL_METACHARS):
        return False
    normalized = _GIT_CALL_OP_RE.sub("git ", cmd)
    return any(pat.search(normalized) for pat in _LIGHT_CMD_PATTERNS)


def classify_tool_weight(tool_name: str, args: dict[str, Any]) -> str:
    """Classify a tool call as ``exempt``, ``write``, ``light_exec``, or ``heavy_exec``."""
    name = str(tool_name or "").strip().lower()
    if name in _EXEMPT_TOOLS or name.startswith("omnibus_"):
        return "exempt"
    if name in _WRITE_TOOLS:
        return "write"
    if name in _EXEC_TOOLS:
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        return "light_exec" if is_lightweight_exec_command(cmd) else "heavy_exec"
    return "exempt"


def _resolve_state_path(payload: dict[str, Any], data_dir: Path | str | None = None) -> Path:
    art_dir = str(payload.get("artifactDirectoryPath") or "").strip()
    if art_dir and not (art_dir.startswith("${") and art_dir.endswith("}")):
        return Path(art_dir) / "scratch" / ".omnibus_delegation_state.json"
    raw_dir = str(data_dir).strip() if data_dir is not None else ""
    env_data, env_home = os.environ.get("OMNIBUS_DATA_DIR", "").strip(), os.environ.get("OMNIBUS_HOME", "").strip()
    if raw_dir and not (raw_dir.startswith("${") and raw_dir.endswith("}")):
        base = Path(raw_dir)
    else:
        base = Path(env_data) if env_data else (Path(env_home) / "data" if env_home else Path.home() / ".omnibus" / "data")
    conv_key = str(payload.get("conversationId") or payload.get("session_id") or payload.get("cwd") or "default").strip()
    return base / "delegation_state" / f"{hashlib.sha256(conv_key.encode('utf-8')).hexdigest()[:12]}.json"


def _fresh_state(cls: dict[str, Any]) -> dict[str, Any]:
    return {
        "turn_fingerprint": cls["turn_fingerprint"], "delegation_required": bool(cls["delegation_required"]),
        "trigger_reason": str(cls["trigger_reason"]), "inline_override": bool(cls["inline_override"]),
        "delegated_subagents": 0, "asked_question": False, "main_thread_heavy_calls": 0,
        "main_thread_edits": 0, "main_thread_commands": 0, "pre_invocation_injected": False,
        "hoarding_nudged": False, "stop_continued": False,
    }


def _load_and_sync_state(state_path: Path, last_user_input: str, policy: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    existing: dict[str, Any] | None = None
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
            existing = loaded if isinstance(loaded, dict) else None
        except (OSError, ValueError):
            existing = None
    raw_input = str(last_user_input or "").strip()
    if raw_input:
        cls = classify_user_turn(raw_input, policy)
        if existing is None or existing.get("turn_fingerprint") != cls["turn_fingerprint"]:
            return _fresh_state(cls), True
        return existing, False
    return (existing, False) if existing is not None else (_fresh_state(classify_user_turn("", policy)), True)


def _save_state(state_path: Path, state: dict[str, Any]) -> None:
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = state_path.with_name(f"{state_path.name}.{os.getpid()}.tmp")
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        os.replace(tmp_path, state_path)
    except OSError:
        pass


def _active_policy(payload: dict[str, Any], *, skip_modes: tuple[str, ...] = ("off",)) -> dict[str, Any] | None:
    if is_subagent_session(payload):
        return None
    policy = load_delegation_policy(_resolve_workspace(payload))
    return None if (not policy["enabled"] or policy["mode"] in skip_modes) else policy


def _deny(rule: str, reason: str) -> dict[str, Any]:
    return {"decision": "deny", "rule": rule, "reason": reason}


def _load_turn(payload: dict[str, Any], data_dir: Path | str | None, policy: dict[str, Any]) -> tuple[Path, dict[str, Any], bool]:
    path = _resolve_state_path(payload, data_dir)
    state, dirty = _load_and_sync_state(path, str(payload.get("lastUserInput") or ""), policy)
    return path, state, dirty


def evaluate_pre_invocation(payload: dict[str, Any], data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Evaluate PreInvocation: inject one-time delegation reminder or pre-soft-block hoarding warning."""
    policy = _active_policy(payload)
    if policy is None:
        return {}
    state_path, state, dirty = _load_turn(payload, data_dir, policy)
    inv_num, threshold, message = int(payload.get("invocationNum", 0) or 0), _effective_threshold(policy), ""

    # Inject coordinator-only reminder once at start of a delegation-required turn.
    if (inv_num == 0 or dirty) and state["delegation_required"] and not state["inline_override"] and not state["pre_invocation_injected"]:
        state["pre_invocation_injected"], dirty = True, True
        message = (
            f"[OMNIBUS_DELEGATION_ENFORCER] Coordinator-only turn detected ({state['trigger_reason']}, "
            f"mode={policy['mode']}). {_DELEGATE_HINT}"
        )
    # Warn once immediately before the main-thread hoarding soft-block triggers on subsequent model calls.
    elif (
        inv_num > 0 and policy["mode"] in ("hybrid", "strict") and not state["inline_override"]
        and int(state.get("delegated_subagents", 0)) == 0
        and int(state.get("main_thread_heavy_calls", 0)) >= max(1, threshold - 1) and not state["hoarding_nudged"]
    ):
        state["hoarding_nudged"], dirty = True, True
        message = (
            f"[MAIN_THREAD_HOARDING_WARNING] {int(state.get('main_thread_heavy_calls', 0))}/{threshold} heavy calls "
            f"ran on the main thread with 0 delegated subagents. {_DELEGATE_HINT}"
        )

    if dirty:
        _save_state(state_path, state)
    if not message:
        return {}
    fmt = _detect_format(payload, host_format)
    if fmt == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": message}}]}
    if fmt == "claude-code":
        return {"hookSpecificOutput": {"hookEventName": "PreInvocation", "additionalContext": message}}
    return {"injectSteps": [{"systemMessage": {"systemMessage": message}}], "context": message}


def evaluate_delegation_pre_tool_use(payload: dict[str, Any], tool_name: str, args: dict[str, Any], data_dir: Path | str | None = None) -> dict[str, Any]:
    """Enforce side-task hard-blocks and main-thread hoarding soft-blocks in PreToolUse."""
    allow = {"decision": "allow", "rule": "", "reason": ""}
    policy = _active_policy(payload, skip_modes=("off", "advisory"))
    weight = classify_tool_weight(tool_name, args)
    if policy is None or weight in ("exempt", "light_exec"):
        return allow

    state_path, state, dirty = _load_turn(payload, data_dir, policy)
    if dirty:
        _save_state(state_path, state)
    if state["inline_override"] or int(state.get("delegated_subagents", 0)) > 0:
        return allow

    threshold, micro_allowance = _effective_threshold(policy), int(policy.get("coordinator_micro_command_allowance", 2))
    cmds, heavy = int(state.get("main_thread_commands", 0)), int(state.get("main_thread_heavy_calls", 0))
    if state["delegation_required"]:
        if weight == "write":
            return _deny(
                "DELEGATION_REQUIRED_SIDE_TASK",
                f"[OMNIBUS_DELEGATION_ENFORCER] Blocked main-thread write ({tool_name}) on delegation-required "
                f"turn ({state['trigger_reason']}) with 0 subagents spawned. {_DELEGATE_HINT}",
            )
        if cmds < micro_allowance:
            return allow
        return _deny(
            "DELEGATION_REQUIRED_SIDE_TASK",
            f"[OMNIBUS_DELEGATION_ENFORCER] Blocked main-thread command ({tool_name}) after {cmds}/{micro_allowance} "
            f"coordinator micro-commands on delegation-required turn ({state['trigger_reason']}). {_DELEGATE_HINT}",
        )
    if heavy >= threshold:
        return _deny(
            "MAIN_THREAD_HOARDING_SOFT_BLOCK",
            f"[OMNIBUS_DELEGATION_ENFORCER] Soft-blocked {tool_name}: {heavy} heavy calls (>= {threshold}) "
            f"ran on the main thread with 0 subagents spawned. {_DELEGATE_HINT}",
        )
    return allow


def evaluate_delegation_post_tool_use(payload: dict[str, Any], tool_name: str, args: dict[str, Any], data_dir: Path | str | None = None) -> dict[str, Any]:
    """Track delegated subagents, ask_question calls, and main-thread heavy tool calls in PostToolUse."""
    policy = _active_policy(payload)
    if policy is None:
        return {}
    name, has_error = str(tool_name or "").strip().lower(), bool(str(payload.get("error") or "").strip())
    is_delegation, is_ask = name in {"invoke_subagent", "run_workflow"}, name == "ask_question"
    weight = classify_tool_weight(name, args)
    # Skip disk I/O for read-only/unrelated tools that do not affect turn counters.
    if not (is_delegation or is_ask or weight in ("write", "heavy_exec")):
        return {}

    state_path, state, _ = _load_turn(payload, data_dir, policy)
    if is_delegation and not has_error:
        state["delegated_subagents"] = int(state.get("delegated_subagents", 0)) + 1
    elif is_ask and not has_error:
        state["asked_question"] = True
    elif weight in ("write", "heavy_exec"):
        state["main_thread_heavy_calls"] = int(state.get("main_thread_heavy_calls", 0)) + 1
        bucket = "main_thread_edits" if weight == "write" else "main_thread_commands"
        state[bucket] = int(state.get(bucket, 0)) + 1
    _save_state(state_path, state)
    return {}


def evaluate_stop(payload: dict[str, Any], data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Audit normal turn termination so delegation-required turns cannot silently finish undelegated."""
    policy = _active_policy(payload)
    if policy is None or not policy["stop_audit_enabled"]:
        return {}
    if payload.get("continuationActive") or str(payload.get("terminationReason") or "").strip().upper() != "NO_TOOL_CALL":
        return {}
    state_path, state, _ = _load_turn(payload, data_dir, policy)
    # Single-fire continuation only if delegation was required and neither delegated nor clarified via ask_question.
    if not (
        bool(state.get("delegation_required")) and int(state.get("delegated_subagents", 0)) == 0
        and not bool(state.get("inline_override")) and not bool(state.get("asked_question"))
        and not bool(state.get("stop_continued"))
    ):
        return {}
    state["stop_continued"] = True
    _save_state(state_path, state)
    reason = (
        f"[OMNIBUS_DELEGATION_ENFORCER] This turn requested delegated/parallel work ({state['trigger_reason']}) "
        "but stopped with 0 subagents spawned. Spawn a subagent via invoke_subagent or run_workflow, or call "
        "ask_question to confirm inline execution with the user."
    )
    return {"decision": "block" if _detect_format(payload, host_format) == "claude-code" else "continue", "reason": reason}
