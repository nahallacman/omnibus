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
    "do it inline", "don't spin up", "dont spin up", "do not spin up",
    "don't spin off", "dont spin off", "do not spin off",
    "don't delegate", "dont delegate", "do not delegate",
    "no subagent", "no subagents", "on the main thread", "inline only", "quick inline",
)
_VALID_MODES = frozenset({"hybrid", "strict", "advisory", "off"})
_DELEGATION_TOOLS = frozenset({"invoke_subagent", "run_workflow", "agent", "task"})
_EXEMPT_TOOLS = frozenset({
    "invoke_subagent", "run_workflow", "define_subagent", "send_message", "manage_subagents",
    "agent", "task", "ask_question", "update_steps", "update_focus", "schedule", "manage_task",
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
        ("side_task", r"\bside[\s-]+tasks?\b"),
        ("spin_worker", r"(?<!not )(?<!don't )(?<!dont )(?<!never )\bspin[\s-]+(?:off|up)\s+(?:(?:a|an|the|\d+|some|multiple|parallel|separate|dedicated|new|background)\s+){0,3}(?:sub[\s-]?agents?|workers?|agents?|side[\s-]+tasks?|tasks?)\b"),
        ("parallel_work", r"(?<!not )(?<!don't )(?<!dont )(?<!never )\b(?:(?<!requests )(?<!threads )(?<!calls )(?:run|execute|do|handle|work|launch|spawn)\s+(?:[\w,-]+\s+){0,5}in\s+parallel|(?<!no )parallel\s+(?:sub[\s-]?agents?|workers?|agents?|tracks?))\b"),
        ("background_work", r"(?<!not )(?<!don't )(?<!dont )(?<!never )\b(?:(?:spawn|launch|start|run)\s+(?:(?:a|an|this|that|it|these)\s+)?(?:as\s+a\s+)?background\s+(?:sub[\s-]?agents?|workers?|tasks?)|background\s+sub[\s-]?agents?)\b"),
        ("delegate", r"(?<!not )(?<!don't )(?<!dont )(?<!never )(?<!the )(?<!a )\bdelegate\s+(?:(?:this|that|it)\b|(?:[\w.'\"/-]+\s+){0,8}to\s+(?:a\s+|an\s+|the\s+)?(?:sub[\s-]?agents?|workers?|agents?)\b)"),
        ("teamwork_cmd", r"(?<!\w)/teamwork\b"),
        ("multi_track", r"\b(?:multi[\s-]+track|tracks?\s+\d+(?:\s*,\s*\d+)*(?:\s*,)?\s+and\s+(?:track\s+)?\d+|(?<!what )(?<!why )(?<!how )(?<!where )(?<!when )(?<!which )(?<!who )do\s+\d+(?:\s*,\s*\d+)*(?:\s*,)?\s+and\s+\d+(?!\s+(?:mean|refer|stand|represent|equal|differ)\b))\b"),
        ("multi_repo", r"\b(?:(?:across\s+)?(?:both|multiple|all)\s+repos(?:itories)?|across\s+(?:the\s+)?repos(?:itories)?)\b"),
    )
)
_QUESTION_START_RE = re.compile(r"(?i)^(?:what|why|how|where|when|which|who|is|are|can|does)\b")
_IMPERATIVE_ACTION_RE = re.compile(
    r"(?i)\b(?:build|implement|fix|create|push|edit|write|refactor|migrate|deploy|delete|remove|"
    r"update|add|patch|install|commit|merge|wire|run|execute|audit|verify|spin[\s-]+(?:up|off)|delegate)\b"
)
_MULTI_ITEM_TASK_RE = re.compile(
    r"(?i)^\s*(?:\d+[\.\)]|[-*])\s+.*\b(?:build|implement|add|fix|audit|refactor|test|push|create|update|migrate|deploy|verify|wire)\b"
)
_TOP_LOCK_RE = re.compile(r"(?im)^(?:locked|non_overridable)\s*:\s*(?:true|yes)\b")
_GIT_CALL_OP_RE = re.compile(r"""^\s*&\s*(?:"[^"]*git(?:\.exe)?"|'[^']*git(?:\.exe)?'|[^\s]*git(?:\.exe)?)\s+""", re.I)
_HARMLESS_STDERR_RE = re.compile(r"(?i)(?:^|\s)2>\s*(?:\$null|/dev/null|&1)(?=$|\s)")
_LIGHT_CMD_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(f"(?i){pat}") for pat in (
        r"""^git(?:\s+-C\s+(?:"[^"]+"|'[^']+'|\S+))*\s+(?:status|log|branch|worktree|remote|rev-parse|fetch|show)\b""",
        r"""^git(?:\s+-C\s+(?:"[^"]+"|'[^']+'|\S+))*\s+diff\b.*\s--stat\b""",
        r"^(?:ls|dir|get-childitem|pwd)\b",
        r"^docker\s+(?:images|login)\b",
        r"^kubectl\s+(?:get|logs)\b",
        r"^omnibus\s+(?:--version|status|kg\s+status|metrics|sources\s+(?:list|types)|doctor|usage\s+report|route\s+--list-actions)\b",
    )
)
_HEAVY_SHELL_METACHARS = ("\n", "\r", ";", "&&", "||", "|", ">", "<<")
_DELEGATE_HINT = "Delegate via invoke_subagent or run_workflow, or ask the user to say 'do it inline'."


def _safe_int(val: Any, default: int = 0) -> int:
    """Coerce untrusted hook/state values to int without raising or accepting booleans."""
    if isinstance(val, bool) or val is None:
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _safe_bool(val: Any, default: bool = False) -> bool:
    """Coerce untrusted JSON/state values to bool safely."""
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        return True if low in ("true", "1", "yes") else (False if low in ("false", "0", "no", "") else default)
    return bool(val) if isinstance(val, (int, float)) else default


def _safe_path(raw: Any) -> Path | None:
    """Convert raw str/Path to Path, rejecting NUL bytes and unexpanded ${...} placeholders."""
    if not isinstance(raw, (str, Path)):
        return None
    text = str(raw).strip()
    if not text or "\x00" in text or (text.startswith("${") and text.endswith("}")):
        return None
    try:
        return Path(text)
    except ValueError:
        return None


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


def _split_yaml_flow(inner: str) -> list[str]:
    """Split comma-delimited YAML flow items while honoring quotes and nested brackets."""
    parts: list[str] = []
    buf: list[str] = []
    in_sq, in_dq, depth = False, False, 0
    for ch in inner:
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "[":
                depth += 1
            elif ch == "]" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _parse_yaml_scalar(val_raw: str) -> Any:
    if val_raw.startswith("[") and val_raw.endswith("]"):
        return [_unquote(p) for p in _split_yaml_flow(val_raw[1:-1]) if _unquote(p)]
    if val_raw.lower() in ("true", "yes", "false", "no"):
        return val_raw.lower() in ("true", "yes")
    if re.fullmatch(r"-?\d+", val_raw):
        return int(val_raw)
    return _unquote(val_raw)


def _parse_yaml_delegation_block(text: str) -> dict[str, Any]:
    """Pure-stdlib parser for the top-level ``delegation:`` section of ``.ai/harness.yaml``."""
    parsed: dict[str, Any] = {}
    in_section, section_indent, active_list_key = False, -1, None
    for raw_line in text.lstrip("\ufeff").splitlines():
        line = raw_line.expandtabs(2)
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if not in_section:
            if indent == 0 and ":" in stripped:
                top_key, _, top_rest = stripped.partition(":")
                if top_key.strip() == "delegation":
                    after = _strip_yaml_comment(top_rest)
                    if after.startswith("{") and after.endswith("}"):
                        for pair in _split_yaml_flow(after[1:-1]):
                            if ":" in pair:
                                fk, _, fv = pair.partition(":")
                                parsed[fk.strip()] = _parse_yaml_scalar(fv.strip())
                        break
                    in_section = True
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
        else:
            parsed[key] = _parse_yaml_scalar(val_raw)
    return parsed


def _is_locked_override(overrides: dict[str, Any], raw_yaml: str = "") -> bool:
    return _safe_bool(overrides.get("locked"), False) or _safe_bool(overrides.get("non_overridable"), False) or (
        bool(raw_yaml) and bool(_TOP_LOCK_RE.search(raw_yaml.lstrip("\ufeff")))
    )


def _apply_policy_overrides(policy: dict[str, Any], overrides: dict[str, Any], explicit_threshold: bool) -> bool:
    if not overrides:
        return explicit_threshold
    raw_mode = str(overrides.get("mode") or "").strip().lower()
    if raw_mode in _VALID_MODES:
        policy["mode"] = raw_mode
        if raw_mode == "off":
            policy["enabled"] = False
        elif overrides.get("enabled") is not False:
            policy["enabled"] = True
    if isinstance(overrides.get("enabled"), bool):
        if policy["mode"] == "off":
            if overrides["enabled"] and "mode" not in overrides:
                policy["mode"], policy["enabled"] = "hybrid", True
            else:
                policy["enabled"] = False
        else:
            policy["enabled"] = overrides["enabled"]
    if isinstance(overrides.get("stop_audit_enabled"), bool):
        policy["stop_audit_enabled"] = overrides["stop_audit_enabled"]
    raw_thr = overrides.get("soft_block_heavy_call_threshold")
    if isinstance(raw_thr, int) and not isinstance(raw_thr, bool):
        policy["soft_block_heavy_call_threshold"], explicit_threshold = max(1, raw_thr), True
    elif raw_mode in ("strict", "hybrid", "advisory") and not explicit_threshold:
        policy["soft_block_heavy_call_threshold"] = 2 if raw_mode == "strict" else 4
    raw_allow = overrides.get("coordinator_micro_command_allowance")
    if isinstance(raw_allow, int) and not isinstance(raw_allow, bool):
        policy["coordinator_micro_command_allowance"] = max(0, raw_allow)
    if isinstance(overrides.get("allow_inline_override_phrases"), list):
        cleaned = tuple(str(p).strip().lower() for p in overrides["allow_inline_override_phrases"] if str(p).strip())
        if cleaned:
            policy["allow_inline_override_phrases"] = cleaned
    return explicit_threshold


def _load_yaml_delegation_file(path: Path) -> tuple[dict[str, Any], str]:
    try:
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            return _parse_yaml_delegation_block(text), text
    except (OSError, ValueError):
        pass
    return {}, ""


def _load_home_config_delegation(home_dir: Path) -> dict[str, Any]:
    cfg_path = home_dir / "config.json"
    try:
        if cfg_path.is_file():
            parsed = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(parsed, dict) and isinstance(parsed.get("delegation"), dict):
                return parsed["delegation"]
    except (OSError, ValueError):
        pass
    return {}


def load_delegation_policy(workspace: Path | None) -> dict[str, Any]:
    """Load delegation policy (default OFF) across company tier, OMNIBUS_HOME/config.json, and .ai/harness.yaml."""
    policy: dict[str, Any] = {
        "enabled": False, "mode": "off", "soft_block_heavy_call_threshold": 4,
        "coordinator_micro_command_allowance": 2, "stop_audit_enabled": True,
        "allow_inline_override_phrases": DEFAULT_INLINE_OVERRIDE_PHRASES, "locked": False,
    }
    home_dir = _safe_path(os.environ.get("OMNIBUS_HOME", "")) or (Path.home() / ".omnibus")
    tiers_dir = _safe_path(os.environ.get("OMNIBUS_TIERS_DIR", "")) or (home_dir / "tiers")
    explicit_threshold, locked = False, False
    # 1. Company-tier harness policy (highest governance authority; may lock lower tiers out).
    for cand in (tiers_dir / "company-skills" / ".ai" / "harness.yaml", tiers_dir / "company" / "harness.yaml", tiers_dir / "company-skills" / "harness.yaml"):
        comp_ov, comp_raw = _load_yaml_delegation_file(cand)
        if comp_ov or (comp_raw and _TOP_LOCK_RE.search(comp_raw.lstrip("\ufeff"))):
            explicit_threshold = _apply_policy_overrides(policy, comp_ov, explicit_threshold)
            locked = _is_locked_override(comp_ov, comp_raw)
            break
    # 2. User/home config (OMNIBUS_HOME/config.json or ~/.omnibus/config.json) unless company-locked.
    if not locked:
        home_ov = _load_home_config_delegation(home_dir)
        if home_ov:
            explicit_threshold = _apply_policy_overrides(policy, home_ov, explicit_threshold)
            locked = _is_locked_override(home_ov)
    # 3. Repo-local .ai/harness.yaml overrides (ignored when locked at company or home level).
    ws = _safe_path(workspace)
    if ws is not None and not locked:
        repo_ov, _ = _load_yaml_delegation_file(ws / ".ai" / "harness.yaml")
        if repo_ov:
            _apply_policy_overrides(policy, repo_ov, explicit_threshold)
    policy["locked"] = locked
    return policy


def _effective_threshold(policy: dict[str, Any]) -> int:
    """Resolve effective heavy-call threshold without silently overriding explicit strict-mode configs."""
    default_val = 2 if str(policy.get("mode") or "hybrid") == "strict" else 4
    raw = policy.get("soft_block_heavy_call_threshold")
    return default_val if raw is None else max(1, _safe_int(raw, default_val))


def _resolve_workspace(payload: dict[str, Any]) -> Path | None:
    cwd_path = _safe_path(payload.get("cwd"))
    if cwd_path is not None:
        return cwd_path
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for item in ws_paths:
            cand = _safe_path(item)
            if cand is not None:
                return cand
    return None


def _detect_format(payload: dict[str, Any], requested: str = "auto") -> str:
    req = str(requested or "auto").strip().lower()
    if req in {"antigravity", "claude-code", "cursor", "generic"}:
        return req
    if any(k in payload for k in ("tool_name", "tool_input", "hook_event_name", "stop_hook_active")):
        return "claude-code"
    return "antigravity" if any(k in payload for k in _ANTIGRAVITY_KEYS) else "generic"


def _is_subagent_transcript_content(text: str) -> bool:
    """Return True only for inter-agent subagent headers, never bare Omnibus SessionStart banners."""
    has_msg, has_sender = "[Message]" in text, "sender=" in text
    if has_msg and has_sender:
        return True
    if "[Omnibus Active]" in text:
        return False
    return "<SYSTEM_MESSAGE>" in text and (has_msg or has_sender)


def _iter_initial_transcript_lines(tpath: Path, max_lines: int = 15, max_chars: int = 4096) -> list[str]:
    """Read up to ``max_lines`` non-empty transcript lines, draining oversized lines safely."""
    lines: list[str] = []
    try:
        if not tpath.is_file():
            return lines
        with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
            while len(lines) < max_lines:
                chunk = fh.readline(max_chars)
                if not chunk:
                    break
                stop_after = False
                if not chunk.endswith("\n"):
                    drained, rest = 0, ""
                    while drained < 64:
                        rest = fh.readline(max_chars)
                        drained += 1
                        if not rest or rest.endswith("\n"):
                            break
                    stop_after = drained >= 64 and bool(rest) and not rest.endswith("\n")
                stripped = chunk.strip()
                if stripped:
                    lines.append(stripped)
                if stop_after:
                    break
    except (OSError, ValueError):
        return []
    return lines


def is_subagent_session(payload: dict[str, Any]) -> bool:
    """Detect child subagent sessions via env role, system-message envelope, or initial transcript lines."""
    if os.environ.get("OMNIBUS_DELEGATION_ROLE", "").strip().lower() == "worker":
        return True
    last_input = str(payload.get("lastUserInput") or payload.get("prompt") or "").lstrip()
    if last_input.startswith(("<SYSTEM_MESSAGE>", "[Message]", "The following is a <SYSTEM_MESSAGE>")) and _is_subagent_transcript_content(last_input):
        return True
    tpath = _safe_path(payload.get("transcriptPath") or payload.get("transcript_path"))
    if tpath is None:
        return False
    for raw_line in _iter_initial_transcript_lines(tpath):
        try:
            rec = json.loads(raw_line)
        except ValueError:
            # Handle >4096B truncated JSON lines while still rejecting USER prompts first.
            header = raw_line.split('"content"', 1)[0]
            if ('"source"' in header and '"USER"' in header) or '"USER_INPUT"' in header:
                return False
            if _is_subagent_transcript_content(raw_line):
                return True
            continue
        if not isinstance(rec, dict):
            continue
        src, rtype = str(rec.get("source") or "").strip().upper(), str(rec.get("type") or "").strip().upper()
        # A genuine human prompt appearing before any [Message] + sender= entry proves main session.
        if src == "USER" or rtype == "USER_INPUT":
            return False
        if _is_subagent_transcript_content(str(rec.get("content") or "")):
            return True
    return False


def is_pure_question(text: str) -> bool:
    """Return True when a prompt is a pure informational Q&A turn without imperative work verbs."""
    raw = str(text or "").strip()
    return bool(raw) and (raw.endswith("?") or bool(_QUESTION_START_RE.search(raw))) and not bool(_IMPERATIVE_ACTION_RE.search(raw))


def classify_user_turn(last_user_input: str, policy: dict[str, Any] | None = None) -> dict[str, Any]:
    """Classify whether the current user turn explicitly requires delegation or allows inline execution."""
    raw = str(last_user_input or "").strip()
    fp = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    def _res(req: bool = False, reason: str = "", override: bool = False, pq: bool = False) -> dict[str, Any]:
        return {"delegation_required": req, "trigger_reason": reason, "inline_override": override, "is_pure_question": pq, "turn_fingerprint": fp}
    pure_q = is_pure_question(raw)
    if not raw:
        return _res()
    pol = policy if policy is not None else load_delegation_policy(None)
    norm_spaces = re.sub(r"[ \t]+", " ", raw.replace("\u2019", "'"))
    # Collapse newlines and escaped quotes so inline override phrases work even inside [Message] envelopes.
    low_flat = re.sub(r"\s+", " ", norm_spaces.replace("\\'", "'")).lower()
    for phrase in pol.get("allow_inline_override_phrases", DEFAULT_INLINE_OVERRIDE_PHRASES):
        norm = re.sub(r"\s+", " ", str(phrase).replace("\u2019", "'").strip()).lower()
        if norm and norm in low_flat:
            return _res(False, f"inline_override:{norm}", True, pure_q)
    if pure_q:
        return _res(pq=True)
    for reason_name, pattern in _EXPLICIT_TRIGGER_PATTERNS:
        if pattern.search(norm_spaces):
            return _res(True, reason_name)
    action_items = sum(1 for line in raw.splitlines() if _MULTI_ITEM_TASK_RE.search(line))
    if action_items >= 2:
        return _res(True, f"multi_item_prompt:{action_items}")
    return _res()


def is_lightweight_exec_command(command: str) -> bool:
    """Return True only for single lightweight coordinator setup/probe shell commands."""
    cmd = str(command or "").strip()
    if not cmd:
        return True
    sanitized = _HARMLESS_STDERR_RE.sub(" ", cmd).strip()
    if any(tok in sanitized for tok in _HEAVY_SHELL_METACHARS):
        return False
    return any(pat.search(_GIT_CALL_OP_RE.sub("git ", sanitized)) for pat in _LIGHT_CMD_PATTERNS)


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
    art_path = _safe_path(payload.get("artifactDirectoryPath"))
    if art_path is not None:
        return art_path / "scratch" / ".omnibus_delegation_state.json"
    base = _safe_path(data_dir)
    if base is None:
        env_data, env_home = _safe_path(os.environ.get("OMNIBUS_DATA_DIR", "")), _safe_path(os.environ.get("OMNIBUS_HOME", ""))
        base = env_data if env_data is not None else (env_home / "data" if env_home is not None else Path.home() / ".omnibus" / "data")
    conv_key = str(payload.get("conversationId") or payload.get("session_id") or payload.get("cwd") or "default").strip()
    return base / "delegation_state" / f"{hashlib.sha256(conv_key.encode('utf-8')).hexdigest()[:12]}.json"


def _fresh_state(cls: dict[str, Any]) -> dict[str, Any]:
    return {
        "turn_fingerprint": str(cls["turn_fingerprint"]), "delegation_required": bool(cls["delegation_required"]),
        "trigger_reason": str(cls["trigger_reason"]), "inline_override": bool(cls["inline_override"]),
        "is_pure_question": bool(cls.get("is_pure_question", False)), "delegated_subagents": 0,
        "asked_question": False, "main_thread_heavy_calls": 0, "main_thread_edits": 0,
        "main_thread_commands": 0, "pre_invocation_injected": False, "hoarding_nudged": False, "stop_continued": False,
    }


def _normalize_state(loaded: dict[str, Any], cls: dict[str, Any]) -> dict[str, Any]:
    """Merge untrusted persisted state over fresh defaults with strict type coercion."""
    merged = _fresh_state(cls)
    for skey in ("turn_fingerprint", "trigger_reason"):
        if skey in loaded and loaded[skey] is not None:
            merged[skey] = str(loaded[skey])
    for bkey in ("delegation_required", "inline_override", "is_pure_question", "asked_question", "pre_invocation_injected", "hoarding_nudged", "stop_continued"):
        if bkey in loaded:
            merged[bkey] = _safe_bool(loaded[bkey], bool(merged[bkey]))
    for ikey in ("delegated_subagents", "main_thread_heavy_calls", "main_thread_edits", "main_thread_commands"):
        if ikey in loaded:
            merged[ikey] = max(0, _safe_int(loaded[ikey], 0))
    return merged


def _load_and_sync_state(state_path: Path, last_user_input: str, policy: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    existing: dict[str, Any] | None = None
    try:
        if state_path.is_file():
            loaded = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
            existing = loaded if isinstance(loaded, dict) else None
    except (OSError, ValueError):
        existing = None
    raw_input = str(last_user_input or "").strip()
    if raw_input:
        cls = classify_user_turn(raw_input, policy)
        if existing is None or str(existing.get("turn_fingerprint") or "") != cls["turn_fingerprint"]:
            return _fresh_state(cls), True
        return _normalize_state(existing, cls), False
    empty_cls = classify_user_turn("", policy)
    return (_normalize_state(existing, empty_cls), False) if existing is not None else (_fresh_state(empty_cls), True)


def _save_state(state_path: Path, state: dict[str, Any]) -> bool:
    tmp_path: Path | None = None
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = state_path.with_name(f"{state_path.name}.{os.getpid()}.tmp")
        with open(tmp_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        os.replace(tmp_path, state_path)
        return True
    except (OSError, ValueError):
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass
        return False


def _active_policy(payload: dict[str, Any], *, skip_modes: tuple[str, ...] = ("off",)) -> dict[str, Any] | None:
    if is_subagent_session(payload):
        return None
    policy = load_delegation_policy(_resolve_workspace(payload))
    return None if (not policy["enabled"] or policy["mode"] in skip_modes) else policy


def _deny(rule: str, reason: str) -> dict[str, Any]:
    return {"decision": "deny", "rule": rule, "reason": reason}


def _load_turn(payload: dict[str, Any], data_dir: Path | str | None, policy: dict[str, Any]) -> tuple[Path, dict[str, Any], bool]:
    path = _resolve_state_path(payload, data_dir)
    state, dirty = _load_and_sync_state(path, str(payload.get("lastUserInput") or payload.get("prompt") or ""), policy)
    return path, state, dirty


def evaluate_pre_invocation(payload: dict[str, Any], data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Evaluate PreInvocation: inject one-time delegation reminder or pre-soft-block hoarding warning."""
    policy = _active_policy(payload)
    if policy is None:
        return {}
    state_path, state, dirty = _load_turn(payload, data_dir, policy)
    inv_num, threshold, message = _safe_int(payload.get("invocationNum"), 0), _effective_threshold(policy), ""
    heavy_calls = _safe_int(state.get("main_thread_heavy_calls"), 0)
    if (inv_num == 0 or dirty) and state["delegation_required"] and not state["inline_override"] and not state["pre_invocation_injected"]:
        state["pre_invocation_injected"], dirty = True, True
        message = f"[OMNIBUS_DELEGATION_ENFORCER] Coordinator-only turn detected ({state['trigger_reason']}, mode={policy['mode']}). {_DELEGATE_HINT}"
    elif inv_num > 0 and policy["mode"] in ("hybrid", "strict") and not state["inline_override"] and _safe_int(state.get("delegated_subagents"), 0) == 0 and heavy_calls >= max(1, threshold - 1) and not state["hoarding_nudged"]:
        state["hoarding_nudged"], dirty = True, True
        message = f"[MAIN_THREAD_HOARDING_WARNING] {heavy_calls}/{threshold} heavy calls ran on the main thread with 0 delegated subagents. {_DELEGATE_HINT}"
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
    if state["inline_override"] or _safe_int(state.get("delegated_subagents"), 0) > 0:
        return allow
    threshold, micro_allowance = _effective_threshold(policy), _safe_int(policy.get("coordinator_micro_command_allowance"), 2)
    cmds, heavy = _safe_int(state.get("main_thread_commands"), 0), _safe_int(state.get("main_thread_heavy_calls"), 0)
    if state["delegation_required"]:
        if weight == "write":
            return _deny("DELEGATION_REQUIRED_SIDE_TASK", f"[OMNIBUS_DELEGATION_ENFORCER] Blocked main-thread write ({tool_name}) on delegation-required turn ({state['trigger_reason']}) with 0 subagents spawned. {_DELEGATE_HINT}")
        if cmds < micro_allowance:
            return allow
        return _deny("DELEGATION_REQUIRED_SIDE_TASK", f"[OMNIBUS_DELEGATION_ENFORCER] Blocked main-thread command ({tool_name}) after {cmds}/{micro_allowance} coordinator micro-commands on delegation-required turn ({state['trigger_reason']}). {_DELEGATE_HINT}")
    if heavy >= threshold:
        return _deny("MAIN_THREAD_HOARDING_SOFT_BLOCK", f"[OMNIBUS_DELEGATION_ENFORCER] Soft-blocked {tool_name}: {heavy} heavy calls (>= {threshold}) ran on the main thread with 0 subagents spawned. {_DELEGATE_HINT}")
    return allow


def evaluate_delegation_post_tool_use(payload: dict[str, Any], tool_name: str, args: dict[str, Any], data_dir: Path | str | None = None) -> dict[str, Any]:
    """Track delegated subagents, ask_question calls, and main-thread heavy tool calls in PostToolUse."""
    policy = _active_policy(payload)
    if policy is None:
        return {}
    name, has_error = str(tool_name or "").strip().lower(), bool(str(payload.get("error") or "").strip())
    is_delegation, is_ask, weight = name in _DELEGATION_TOOLS, name == "ask_question", classify_tool_weight(name, args)
    if not (is_delegation or is_ask or weight in ("write", "heavy_exec")):
        return {}
    state_path, state, _ = _load_turn(payload, data_dir, policy)
    if is_delegation and not has_error:
        state["delegated_subagents"] = _safe_int(state.get("delegated_subagents"), 0) + 1
    elif is_ask and not has_error:
        state["asked_question"] = True
    elif weight in ("write", "heavy_exec"):
        state["main_thread_heavy_calls"] = _safe_int(state.get("main_thread_heavy_calls"), 0) + 1
        bucket = "main_thread_edits" if weight == "write" else "main_thread_commands"
        state[bucket] = _safe_int(state.get(bucket), 0) + 1
    _save_state(state_path, state)
    return {}


def evaluate_stop(payload: dict[str, Any], data_dir: Path | str | None = None, host_format: str = "auto") -> dict[str, Any]:
    """Audit normal turn termination so delegation-required turns cannot silently finish undelegated."""
    policy = _active_policy(payload, skip_modes=("off", "advisory"))
    if policy is None or not policy["stop_audit_enabled"]:
        return {}
    fmt = _detect_format(payload, host_format)
    if payload.get("continuationActive") or payload.get("stop_hook_active"):
        return {}
    term_reason = str(payload.get("terminationReason") or "").strip().upper()
    if (fmt == "antigravity" and term_reason != "NO_TOOL_CALL") or (term_reason and term_reason != "NO_TOOL_CALL"):
        return {}
    state_path, state, _ = _load_turn(payload, data_dir, policy)
    if _safe_int(state.get("main_thread_heavy_calls"), 0) == 0 and (
        bool(state.get("is_pure_question")) or is_pure_question(str(payload.get("lastUserInput") or payload.get("prompt") or ""))
    ):
        return {}
    if not (bool(state.get("delegation_required")) and _safe_int(state.get("delegated_subagents"), 0) == 0 and not bool(state.get("inline_override")) and not bool(state.get("asked_question")) and not bool(state.get("stop_continued"))):
        return {}
    state["stop_continued"] = True
    # Fail-open if persistence fails so an unwritable filesystem can never cause an infinite Stop loop.
    if not _save_state(state_path, state):
        return {}
    reason = (
        f"[OMNIBUS_DELEGATION_ENFORCER] This turn requested delegated/parallel work ({state['trigger_reason']}) "
        "but stopped with 0 subagents spawned. Spawn a subagent via invoke_subagent or run_workflow, or call "
        "ask_question to confirm inline execution with the user."
    )
    return {"decision": "block" if fmt == "claude-code" else "continue", "reason": reason}
