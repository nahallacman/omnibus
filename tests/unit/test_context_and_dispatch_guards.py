# SPDX-License-Identifier: Apache-2.0
"""Unit tests for pure-stdlib context_guard, dispatch_guard, and hooks.py python -S wiring."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from omnibus_engine.mcp.context_guard import (
    evaluate_context_pre_invocation,
    evaluate_context_pre_tool_use,
    extract_context_tokens,
)
from omnibus_engine.mcp.dispatch_guard import evaluate_dispatch_pre_tool_use
from omnibus_engine.mcp.hooks import (
    evaluate_pre_invocation,
    evaluate_pre_tool_use,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOK_SCRIPT = REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "hooks.py"


class ContextAndDispatchGuardsTest(unittest.TestCase):
    def test_context_guard_pre_invocation_thresholds_and_transcript_tail(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OMNIBUS_SUBAGENT", None)
            os.environ.pop("BRAIN_SUBAGENT", None)

            self.assertEqual(evaluate_context_pre_invocation({"contextTokens": 90_000}), {})

            warn = evaluate_context_pre_invocation({"contextTokens": 125_000}, host_format="antigravity")
            self.assertIn("125K/150K", warn["injectSteps"][0]["systemMessage"]["systemMessage"])

            urge = evaluate_context_pre_invocation({"contextTokens": 152_000}, host_format="claude-code")
            msg = urge["hookSpecificOutput"]["additionalContext"]
            self.assertIn("compact urge", msg)
            self.assertIn("/compact", msg)

            # Main coordinator (non-subagent) is not tool-denied at 165K or 180K.
            self.assertEqual(
                evaluate_context_pre_tool_use({"contextTokens": 180_000}, "write_file", {"Path": "x.py"})["decision"],
                "allow",
            )

        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td) / "transcript.jsonl"
            tpath.write_text(
                json.dumps({"step": 1, "usage": {"input_tokens": 1000}}) + "\n"
                + json.dumps({"step": 2, "usage": {"input_tokens": 130_000, "cache_read_input_tokens": 25_000}}) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertEqual(extract_context_tokens({"transcriptPath": str(tpath)}), 155_000)

    def test_context_guard_subagent_160k_checkpoint_grace_and_175k_hard_deny(self) -> None:
        for env_key in ("OMNIBUS_SUBAGENT", "BRAIN_SUBAGENT"):
            with patch.dict(os.environ, {env_key: "1"}, clear=False):
                # 165K: regular tools denied, single git status/add/commit allowed.
                pl_165 = {"contextTokens": 165_000}
                self.assertEqual(
                    evaluate_context_pre_tool_use(pl_165, "edit_file", {"Path": "a.py"})["decision"],
                    "deny",
                )
                self.assertEqual(
                    evaluate_context_pre_tool_use(pl_165, "run_command", {"CommandLine": "pytest tests/"})["decision"],
                    "deny",
                )
                # Chained git status && rm is denied!
                self.assertEqual(
                    evaluate_context_pre_tool_use(pl_165, "run_command", {"CommandLine": "git status && pytest"})["decision"],
                    "deny",
                )
                for ck_cmd in ("git status -sb", "git -C /repo add src/a.py", 'git commit -S -m "checkpoint"'):
                    grace = evaluate_context_pre_tool_use(pl_165, "run_command", {"CommandLine": ck_cmd})
                    self.assertEqual(grace["decision"], "allow", f"Expected grace for {ck_cmd}")
                    self.assertEqual(grace["rule"], "CONTEXT_CEILING_CHECKPOINT_GRACE")

                # 175K: hard deny even for git status/commit.
                pl_175 = {"contextTokens": 175_000}
                hard = evaluate_context_pre_tool_use(pl_175, "run_command", {"CommandLine": "git status"})
                self.assertEqual(hard["decision"], "deny")
                self.assertEqual(hard["rule"], "CONTEXT_CEILING_HARD_DENY")

    def test_dispatch_guard_blocks_handcrafted_herdr_and_pane_keystrokes(self) -> None:
        for bad_spawn in (
            "herdr pane run --model default-coding-model --cwd /tmp/ws",
            "env FOO=1 herdr pane run -m frontier-model",
            "git status && herdr pane run --model=refactor-model",
        ):
            res = evaluate_dispatch_pre_tool_use("run_command", {"CommandLine": bad_spawn})
            self.assertEqual(res["decision"], "deny", f"Expected block for: {bad_spawn}")
            self.assertEqual(res["rule"], "HANDCRAFTED_HERDR_DISPATCH_BLOCKED")
            self.assertIn("omnibus dispatch <task_id>", res["reason"])

        for bad_keys in (
            "herdr pane send-keys pane-1 'pytest'",
            "herdr pane send pane-1 hello",
            "tmux send-keys -t worker-1 C-c",
            "wezterm cli send-text --pane-id 2 ls",
        ):
            res = evaluate_dispatch_pre_tool_use("bash", {"command": bad_keys})
            self.assertEqual(res["decision"], "deny", f"Expected block for: {bad_keys}")
            self.assertEqual(res["rule"], "WORKER_PANE_KEYSTROKES_BLOCKED")

        self.assertEqual(
            evaluate_dispatch_pre_tool_use("herdr_send_keys", {"pane": "w1"})["decision"],
            "deny",
        )
        self.assertEqual(
            evaluate_dispatch_pre_tool_use("run_command", {"CommandLine": "omnibus dispatch TASK-1 --dry-run"})["decision"],
            "allow",
        )
        self.assertEqual(
            evaluate_dispatch_pre_tool_use("run_command", {"CommandLine": "herdr pane list"})["decision"],
            "allow",
        )

    def test_hooks_wiring_and_python_minus_s_subprocess_execution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_dir = root / "data"

            # In-process hooks wiring check
            pi = evaluate_pre_invocation(
                {"conversationId": "c1", "cwd": str(root), "contextTokens": 155_000},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertIn("injectSteps", pi)
            self.assertIn("compact urge", pi["injectSteps"][0]["systemMessage"]["systemMessage"])

            blocked_spawn = evaluate_pre_tool_use(
                {"toolCall": {"name": "run_command", "args": {"CommandLine": "herdr pane run --model foo"}}},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertEqual(blocked_spawn["decision"], "deny")
            self.assertIn("omnibus dispatch <task_id>", blocked_spawn["reason"])

            # Direct `python -S .../mcp/hooks.py` subprocess with zero PYTHONPATH
            clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            clean_env["OMNIBUS_SUBAGENT"] = "1"

            def _run_hook(event: str, payload: dict[str, object]) -> dict[str, object]:
                proc = subprocess.run(
                    [sys.executable, "-S", str(HOOK_SCRIPT), event, "--format", "antigravity", "--data-dir", str(data_dir)],
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    env=clean_env,
                    timeout=10,
                    check=True,
                )
                return json.loads(proc.stdout)

            pi_out = _run_hook("pre-invocation", {"conversationId": "c2", "contextTokens": 122_000})
            self.assertIn("122K/150K", pi_out["injectSteps"][0]["systemMessage"]["systemMessage"])

            deny_write = _run_hook(
                "pre-tool-use",
                {"contextTokens": 162_000, "toolCall": {"name": "write_file", "args": {"Path": str(root / "a.py")}}},
            )
            self.assertEqual(deny_write["decision"], "deny")

            grace_git = _run_hook(
                "pre-tool-use",
                {"contextTokens": 162_000, "toolCall": {"name": "run_command", "args": {"CommandLine": "git commit -m wip"}}},
            )
            self.assertEqual(grace_git["decision"], "allow")

            hard_git = _run_hook(
                "pre-tool-use",
                {"contextTokens": 176_000, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}},
            )
            self.assertEqual(hard_git["decision"], "deny")
