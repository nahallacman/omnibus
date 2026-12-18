# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib dispatch guard blocking hand-crafted Herdr spawns and worker pane keystrokes."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
from typing import Any, Mapping

_EXEC_TOOLS = frozenset({"run_command", "bash", "shell", "terminal"})
_CMD_CHAIN_SPLIT_RE = re.compile(r"&&|\|\||[;|\r\n]+")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_CMD_WRAPPER_BINS = frozenset({"env", "sudo", "command", "time", "nohup"})
_HERDR_KEYSTROKE_SUBCMDS = frozenset({"send-keys", "send", "type", "write", "input", "paste", "keys", "submit"})
_TMUX_KEYSTROKE_SUBCMDS = frozenset({"send-keys", "send", "paste-buffer"})
_PANE_KEYSTROKE_TOOL_RE = re.compile(r"(?i)^(?:herdr|tmux|pane)[_-](?:send[_-]?keys?|send[_-]?input|send[_-]?text|type)$")

_ALLOW: dict[str, str] = {"decision": "allow", "rule": "", "reason": ""}


def _deny(rule: str, reason: str) -> dict[str, str]:
    return {"decision": "deny", "rule": rule, "reason": reason}


def _is_guard_disabled() -> bool:
    return os.environ.get("OMNIBUS_DISPATCH_GUARD", "").strip().lower() in {"0", "false", "off"}


def _strip_wrappers(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens) and (_ENV_ASSIGN_RE.match(tokens[idx]) or tokens[idx].lower() in _CMD_WRAPPER_BINS):
        idx += 1
    return tokens[idx:]


def _is_handcrafted_herdr_model_spawn(exe: str, rest: list[str]) -> bool:
    if exe not in {"herdr", "herdr.exe"}:
        return False
    low = [t.lower() for t in rest]
    if "pane" not in low:
        return False
    pane_idx = low.index("pane")
    if "run" not in low[pane_idx + 1 :]:
        return False
    return any(tok == "--model" or tok.startswith("--model=") or tok == "-m" for tok in low[pane_idx + 1 :])


def _is_worker_pane_keystroke(exe: str, rest: list[str]) -> bool:
    low = [t.lower() for t in rest]
    if exe in {"herdr", "herdr.exe"} and "pane" in low:
        pane_idx = low.index("pane")
        if any(tok in _HERDR_KEYSTROKE_SUBCMDS for tok in low[pane_idx + 1 :]):
            return True
    if exe in {"tmux", "tmux.exe"} and any(tok in _TMUX_KEYSTROKE_SUBCMDS for tok in low):
        return True
    if exe in {"wezterm", "wezterm.exe"} and len(low) >= 2 and low[0] == "cli" and low[1] in {"send-text", "send"}:
        return True
    if exe in {"kitty", "zellij"} and any(tok in {"send-text", "write-chars", "write"} for tok in low):
        return True
    return False


def evaluate_dispatch_pre_tool_use(tool_name: str, args: Mapping[str, Any]) -> dict[str, str]:
    """Block hand-crafted ``herdr pane run ... --model`` spawns and automated worker-pane keystrokes."""
    if _is_guard_disabled():
        return dict(_ALLOW)
    norm_tool = str(tool_name or "").strip().lower()
    if _PANE_KEYSTROKE_TOOL_RE.match(norm_tool):
        return _deny(
            "WORKER_PANE_KEYSTROKES_BLOCKED",
            f"Blocked automated pane keystroke tool '{tool_name}'. Worker panes are autonomous; wait for completion or re-dispatch via 'omnibus dispatch <task_id>'.",
        )
    if norm_tool not in _EXEC_TOOLS:
        return dict(_ALLOW)
    cmd = str(args.get("CommandLine") or args.get("command") or "").strip()
    if not cmd:
        return dict(_ALLOW)

    for raw_seg in _CMD_CHAIN_SPLIT_RE.split(cmd):
        seg = raw_seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        sub = _strip_wrappers(tokens)
        if not sub:
            continue
        exe = Path(sub[0].replace("\\", "/")).name.lower()
        rest = sub[1:]
        if _is_handcrafted_herdr_model_spawn(exe, rest):
            return _deny(
                "HANDCRAFTED_HERDR_DISPATCH_BLOCKED",
                "Blocked hand-crafted 'herdr pane run ... --model' spawn. Use 'omnibus dispatch <task_id>' instead so tier gating, workspace isolation, and mount profiles are enforced.",
            )
        if _is_worker_pane_keystroke(exe, rest):
            return _deny(
                "WORKER_PANE_KEYSTROKES_BLOCKED",
                "Blocked automated keystrokes to worker panes. Worker panes are autonomous; wait for completion or re-dispatch via 'omnibus dispatch <task_id>'.",
            )
    return dict(_ALLOW)
