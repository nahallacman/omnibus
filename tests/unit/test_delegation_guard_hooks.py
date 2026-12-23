# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the Hybrid Mechanical Delegation Enforcer lifecycle hooks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from omnibus_engine.cli.cmd_integrations import apply_host_integration, build_host_config
from omnibus_engine.mcp.delegation_guard import (
    _effective_threshold,
    _save_state,
    classify_tool_weight,
    classify_user_turn,
    evaluate_delegation_post_tool_use,
    evaluate_delegation_pre_tool_use,
    evaluate_pre_invocation,
    evaluate_stop,
    is_lightweight_exec_command,
    is_pure_question,
    is_subagent_session,
    load_delegation_policy,
)
from omnibus_engine.mcp.hooks import (
    evaluate_post_tool_use,
    evaluate_pre_invocation as hooks_evaluate_pre_invocation,
    evaluate_pre_tool_use,
    evaluate_session_start,
    evaluate_stop as hooks_evaluate_stop,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOK_SCRIPT = REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "hooks.py"

_ALLOWED_AGY_PRE_INVOCATION_KEYS = frozenset({"injectSteps", "terminationBehavior"})
_ALLOWED_AGY_PRE_TOOL_KEYS = frozenset({"decision", "reason", "permissionOverrides", "overwrite"})
_ALLOWED_AGY_POST_TOOL_KEYS = frozenset({"overwriteResult"})
_ALLOWED_AGY_STOP_KEYS = frozenset({"decision", "reason"})


def _base_agy_payload(root: Path, user_input: str, *, conv_id: str = "conv-main-01") -> dict[str, object]:
    art_dir = root / "artifacts"
    art_dir.mkdir(parents=True, exist_ok=True)
    return {
        "conversationId": conv_id,
        "workspacePaths": [str(root)],
        "cwd": str(root),
        "artifactDirectoryPath": str(art_dir),
        "lastUserInput": user_input,
    }


class DelegationGuardHooksTest(unittest.TestCase):
    def setUp(self) -> None:
        # Opt into delegation enforcement across active behavioral tests; default-disabled is verified explicitly.
        self._env_patch = mock.patch.dict(os.environ, {"OMNIBUS_DELEGATION_GUARD": "1"}, clear=False)
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    def test_opt_in_default_disabled_without_harness_or_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            base = _base_agy_payload(root, "Do 1 and 3 as a side task.", conv_id="conv-opt-in-default")
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {"OMNIBUS_DELEGATION_GUARD", "OMNIBUS_GOVERNANCE_MODE"}
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                pol = load_delegation_policy(root)
                self.assertFalse(pol["enabled"])
                self.assertEqual(evaluate_pre_invocation({**base, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity"), {})
                self.assertEqual(
                    evaluate_pre_tool_use(
                        {**base, "toolCall": {"name": "write_file", "args": {"Path": str(root / "ok.py")}}},
                        data_dir=data_dir,
                        host_format="antigravity",
                    )["decision"],
                    "allow",
                )
                self.assertEqual(evaluate_stop({**base, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"), {})

                # Core raw KG context-bloat guard STILL blocks even when opt-in delegation guard is off.
                raw_kg = root / "knowledge-graph.json"
                raw_kg.write_text('{"nodes": []}\n', encoding="utf-8", newline="\n")
                self.assertEqual(
                    evaluate_pre_tool_use(
                        {**base, "toolCall": {"name": "read_file", "args": {"Path": str(raw_kg)}}},
                        data_dir=data_dir,
                        host_format="antigravity",
                    )["decision"],
                    "deny",
                )

                # Opting in via OMNIBUS_GOVERNANCE_MODE=strict activates enforcement on plain repos.
                with mock.patch.dict(os.environ, {"OMNIBUS_GOVERNANCE_MODE": "strict"}, clear=False):
                    self.assertTrue(load_delegation_policy(root)["enabled"])
                    self.assertEqual(
                        evaluate_delegation_pre_tool_use(base, "write_file", {"Path": str(root / "x.py")}, data_dir=data_dir)["decision"],
                        "deny",
                    )

                # Opting in via workspace .ai/harness.yaml enables delegation without env vars.
                ai_dir = root / ".ai"
                ai_dir.mkdir()
                (ai_dir / "harness.yaml").write_text("delegation:\n  mode: hybrid\n", encoding="utf-8", newline="\n")
                self.assertTrue(load_delegation_policy(root)["enabled"])
                self.assertEqual(
                    evaluate_delegation_pre_tool_use(base, "write_file", {"Path": str(root / "x.py")}, data_dir=data_dir)["decision"],
                    "deny",
                )

    def test_explicit_side_task_and_multitrack_hard_block_on_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"

            for prompt in (
                "Implement metrics caching as a side task.",
                "Please do 1 and 3 right now.",
                "Run tracks 1 and 2 in parallel.",
                "1. Implement rate limiter\n2. Add unit tests and verify build",
                "Update linting across repos via /teamwork",
            ):
                cls = classify_user_turn(prompt)
                self.assertTrue(cls["delegation_required"], f"Expected delegation_required for: {prompt}")
                self.assertFalse(cls["inline_override"])

            normal = classify_user_turn("Fix the typo in README.md")
            self.assertFalse(normal["delegation_required"])
            self.assertFalse(normal["inline_override"])

            base = _base_agy_payload(root, "Please do 1 and 3 right now.")
            pre_inv = evaluate_pre_invocation({**base, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity")
            self.assertTrue(set(pre_inv.keys()).issubset(_ALLOWED_AGY_PRE_INVOCATION_KEYS))
            self.assertIn("[OMNIBUS_DELEGATION_ENFORCER]", pre_inv["injectSteps"][0]["systemMessage"]["systemMessage"])

            # Debounced on subsequent invocation in same turn.
            pre_inv_2 = evaluate_pre_invocation({**base, "invocationNum": 1}, data_dir=data_dir, host_format="antigravity")
            self.assertEqual(pre_inv_2, {})

            # Main-thread write_file is immediately hard-blocked via hooks.evaluate_pre_tool_use.
            write_pl = {
                **base,
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "write_file", "args": {"Path": str(root / "app.py"), "Content": "x = 1\n"}},
            }
            out = evaluate_pre_tool_use(write_pl, data_dir=data_dir, host_format="antigravity")
            self.assertTrue(set(out.keys()).issubset(_ALLOWED_AGY_PRE_TOOL_KEYS))
            self.assertEqual(out["decision"], "deny")
            self.assertIn("invoke_subagent", out["reason"])

            # Direct evaluator returns exact rule name.
            raw_verdict = evaluate_delegation_pre_tool_use(base, "edit_file", {"Path": str(root / "app.py")}, data_dir=data_dir)
            self.assertEqual(raw_verdict["decision"], "deny")
            self.assertEqual(raw_verdict["rule"], "DELEGATION_REQUIRED_SIDE_TASK")

    def test_coordinator_micro_command_allowance_and_lightweight_probes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            base = _base_agy_payload(root, "Spin up a worker to refactor auth as a side task.")

            # Lightweight probes are always allowed and never consume heavy command allowance.
            for cmd in (
                "git status -sb",
                'git -C "C:/repo" worktree add wt-1',
                "git diff --stat",
                "ls -la",
                "Get-ChildItem src/",
                "kubectl get pods -n default",
                "docker images",
                "omnibus status",
                "omnibus route --list-actions",
            ):
                self.assertTrue(is_lightweight_exec_command(cmd), f"Expected lightweight: {cmd}")
                self.assertEqual(classify_tool_weight("run_command", {"CommandLine": cmd}), "light_exec")
                res = evaluate_delegation_pre_tool_use(base, "run_command", {"CommandLine": cmd}, data_dir=data_dir)
                self.assertEqual(res["decision"], "allow")
                evaluate_delegation_post_tool_use(base, "run_command", {"CommandLine": cmd}, data_dir=data_dir)

            # Heavy commands (and multi-statement or shell redirections) count against allowance (default 2).
            for heavy_cmd in ("pytest tests/", "git status; pytest", "echo hack > out.py"):
                self.assertFalse(is_lightweight_exec_command(heavy_cmd), f"Expected heavy: {heavy_cmd}")

            for i in range(2):
                cmd_args = {"CommandLine": f"python -m unittest test_{i}.py"}
                res = evaluate_delegation_pre_tool_use(base, "run_command", cmd_args, data_dir=data_dir)
                self.assertEqual(res["decision"], "allow", f"Micro-command #{i + 1} should be allowed")
                evaluate_delegation_post_tool_use(base, "run_command", cmd_args, data_dir=data_dir)

            # 3rd heavy command exceeds default coordinator_micro_command_allowance (2) -> deny.
            blocked = evaluate_delegation_pre_tool_use(base, "run_command", {"CommandLine": "pytest -q"}, data_dir=data_dir)
            self.assertEqual(blocked["decision"], "deny")
            self.assertEqual(blocked["rule"], "DELEGATION_REQUIRED_SIDE_TASK")

    def test_hybrid_hoarding_warning_at_3_soft_block_at_4_and_subagent_unlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            base = _base_agy_payload(root, "Fix the pagination bug in api.py")

            # Calls 1..3 allowed; PreInvocation warns at call 3 (threshold - 1) exactly once.
            for idx in range(3):
                pl = {**base, "toolCall": {"name": "edit_file", "args": {"Path": str(root / f"f{idx}.py")}}}
                pre = evaluate_pre_tool_use(pl, data_dir=data_dir, host_format="antigravity")
                self.assertEqual(pre["decision"], "allow")
                post = evaluate_post_tool_use(pl, data_dir=data_dir, host_format="antigravity")
                self.assertTrue(set(post.keys()).issubset(_ALLOWED_AGY_POST_TOOL_KEYS))
                self.assertEqual(post, {})

            warn = hooks_evaluate_pre_invocation({**base, "invocationNum": 3}, data_dir=data_dir, host_format="antigravity")
            self.assertTrue(set(warn.keys()).issubset(_ALLOWED_AGY_PRE_INVOCATION_KEYS))
            self.assertIn("[MAIN_THREAD_HOARDING_WARNING]", warn["injectSteps"][0]["systemMessage"]["systemMessage"])
            # Debounced warning does not repeat.
            self.assertEqual(
                hooks_evaluate_pre_invocation({**base, "invocationNum": 4}, data_dir=data_dir, host_format="antigravity"),
                {},
            )

            # Call 4 allowed, then call 5 soft-blocked (>= 4 heavy calls with 0 subagents).
            pl4 = {**base, "toolCall": {"name": "run_command", "args": {"CommandLine": "pytest tests/"}}}
            self.assertEqual(evaluate_pre_tool_use(pl4, data_dir=data_dir, host_format="antigravity")["decision"], "allow")
            evaluate_post_tool_use(pl4, data_dir=data_dir, host_format="antigravity")

            pl5 = {**base, "toolCall": {"name": "write_file", "args": {"Path": str(root / "extra.py")}}}
            v5 = evaluate_delegation_pre_tool_use(base, "write_file", {"Path": str(root / "extra.py")}, data_dir=data_dir)
            self.assertEqual(v5["decision"], "deny")
            self.assertEqual(v5["rule"], "MAIN_THREAD_HOARDING_SOFT_BLOCK")
            out5 = evaluate_pre_tool_use(pl5, data_dir=data_dir, host_format="antigravity")
            self.assertEqual(out5["decision"], "deny")
            self.assertIn("do it inline", out5["reason"])

            # Failed invoke_subagent does NOT unlock.
            evaluate_post_tool_use(
                {**base, "toolCall": {"name": "invoke_subagent", "args": {}}, "error": "quota exceeded"},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertEqual(evaluate_pre_tool_use(pl5, data_dir=data_dir, host_format="antigravity")["decision"], "deny")

            # Successful invoke_subagent (or run_workflow) unlocks main-thread follow-up!
            evaluate_post_tool_use(
                {**base, "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "self"}}},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertEqual(evaluate_pre_tool_use(pl5, data_dir=data_dir, host_format="antigravity")["decision"], "allow")

            # Also verify run_workflow unlocks on a fresh turn.
            wf_base = _base_agy_payload(root, "Do 1 and 2 in parallel.", conv_id="conv-wf")
            self.assertEqual(
                evaluate_delegation_pre_tool_use(wf_base, "write_file", {"Path": str(root / "a.py")}, data_dir=data_dir)["decision"],
                "deny",
            )
            evaluate_post_tool_use(
                {**wf_base, "toolCall": {"name": "run_workflow", "args": {"Description": "fan-out"}}},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertEqual(
                evaluate_delegation_pre_tool_use(wf_base, "write_file", {"Path": str(root / "a.py")}, data_dir=data_dir)["decision"],
                "allow",
            )

    def test_child_subagent_exemption_across_all_4_hooks_and_truncated_transcript(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"

            # 1. Real transcript.jsonl line 1 with source=SYSTEM, type=SYSTEM_MESSAGE, sender=...
            t1 = root / "transcript_short.jsonl"
            t1.write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "status": "DONE",
                    "content": "<SYSTEM_MESSAGE>\n[Message] sender=parent-001 content=Implement task as a side task",
                })
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            # 2. Long (>4096 bytes) line 1 that gets truncated by readline(4096).
            t2 = root / "transcript_long.jsonl"
            t2.write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "content": "[Message] sender=parent-001 content=" + ("detail " * 900),
                })
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            # 3. Normal user transcript line 1 (NOT a subagent).
            t_user = root / "transcript_user.jsonl"
            t_user.write_text(
                json.dumps({"step_index": 0, "source": "USER", "type": "USER_INPUT", "content": "Do 1 and 2"}) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertFalse(is_subagent_session({"transcriptPath": str(t_user), "lastUserInput": "Do 1 and 2"}))

            subagent_payloads = [
                {**_base_agy_payload(root, "Do 1 and 2 as a side task"), "transcriptPath": str(t1)},
                {**_base_agy_payload(root, "Do 1 and 2 as a side task"), "transcriptPath": str(t2)},
                _base_agy_payload(root, "<SYSTEM_MESSAGE>\n[Message] sender=p1 content=Do 1 and 2"),
                _base_agy_payload(root, "[Message] sender=p1 content=Do 1 and 2"),
            ]
            for pl in subagent_payloads:
                self.assertTrue(is_subagent_session(pl))
                self.assertEqual(evaluate_pre_invocation({**pl, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity"), {})
                self.assertEqual(
                    evaluate_pre_tool_use(
                        {**pl, "toolCall": {"name": "write_file", "args": {"Path": str(root / "ok.py")}}},
                        data_dir=data_dir,
                        host_format="antigravity",
                    )["decision"],
                    "allow",
                )
                self.assertEqual(
                    evaluate_post_tool_use(
                        {**pl, "toolCall": {"name": "write_file", "args": {"Path": str(root / "ok.py")}}},
                        data_dir=data_dir,
                        host_format="antigravity",
                    ),
                    {},
                )
                self.assertEqual(
                    evaluate_stop({**pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                    {},
                )

            # 4. OMNIBUS_DELEGATION_ROLE=worker env override also exempts all hooks.
            with mock.patch.dict(os.environ, {"OMNIBUS_DELEGATION_ROLE": "worker"}, clear=False):
                env_pl = _base_agy_payload(root, "Do 1 and 2 as a side task")
                self.assertTrue(is_subagent_session(env_pl))
                self.assertEqual(
                    evaluate_delegation_pre_tool_use(env_pl, "write_file", {"Path": str(root / "ok.py")}, data_dir=data_dir)["decision"],
                    "allow",
                )

            # 5. Security rules STILL run before delegation checks even inside a subagent session!
            raw_kg = root / "knowledge-graph.json"
            raw_kg.write_text('{"nodes": []}\n', encoding="utf-8", newline="\n")
            sub_sec = {
                **_base_agy_payload(root, "<SYSTEM_MESSAGE> worker"),
                "toolCall": {"name": "read_file", "args": {"Path": str(raw_kg)}},
            }
            self.assertEqual(evaluate_pre_tool_use(sub_sec, data_dir=data_dir, host_format="antigravity")["decision"], "deny")

    def test_inline_override_and_turn_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            inline_pl = _base_agy_payload(root, "Do 1 and 3 as a side task, but do it inline please.")

            self.assertEqual(evaluate_pre_invocation({**inline_pl, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity"), {})
            for idx in range(6):
                write_pl = {**inline_pl, "toolCall": {"name": "write_file", "args": {"Path": str(root / f"f{idx}.py")}}}
                self.assertEqual(evaluate_pre_tool_use(write_pl, data_dir=data_dir, host_format="antigravity")["decision"], "allow")
                evaluate_post_tool_use(write_pl, data_dir=data_dir, host_format="antigravity")
            self.assertEqual(
                evaluate_stop({**inline_pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )

            # Switching to a new user prompt resets turn fingerprint and re-enables enforcement.
            next_turn = _base_agy_payload(root, "Delegate API refactor and run tests in parallel.")
            res = evaluate_delegation_pre_tool_use(next_turn, "write_file", {"Path": str(root / "api.py")}, data_dir=data_dir)
            self.assertEqual(res["decision"], "deny")
            self.assertEqual(res["rule"], "DELEGATION_REQUIRED_SIDE_TASK")

    def test_stop_hook_single_fire_anti_loop_and_ask_question_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            base = _base_agy_payload(root, "Implement docs and tests as a side task.")

            # Non-NO_TOOL_CALL stops never continue.
            self.assertEqual(
                hooks_evaluate_stop({**base, "terminationReason": "USER_CANCELED"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )
            # continuationActive=True ALWAYS returns {} (anti-loop guarantee).
            self.assertEqual(
                hooks_evaluate_stop(
                    {**base, "terminationReason": "NO_TOOL_CALL", "continuationActive": True},
                    data_dir=data_dir,
                    host_format="antigravity",
                ),
                {},
            )
            # First NO_TOOL_CALL fires once with strict Antigravity keys.
            stop1 = hooks_evaluate_stop(
                {**base, "terminationReason": "NO_TOOL_CALL", "continuationActive": False},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertTrue(set(stop1.keys()).issubset(_ALLOWED_AGY_STOP_KEYS))
            self.assertEqual(stop1["decision"], "continue")
            self.assertIn("[OMNIBUS_DELEGATION_ENFORCER]", stop1["reason"])

            # Second NO_TOOL_CALL on same turn returns {} even without continuationActive (single-fire).
            stop2 = hooks_evaluate_stop(
                {**base, "terminationReason": "NO_TOOL_CALL", "continuationActive": False},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertEqual(stop2, {})

            # ask_question without error exempts Stop audit on a fresh turn.
            ask_base = _base_agy_payload(root, "Spin off a worker for track 1 and track 2.", conv_id="conv-ask")
            evaluate_post_tool_use(
                {**ask_base, "toolCall": {"name": "ask_question", "args": {}}, "error": "cancelled"},
                data_dir=data_dir,
                host_format="antigravity",
            )
            # Failed ask_question does NOT exempt; successful ask_question DOES exempt.
            evaluate_post_tool_use(
                {**ask_base, "toolCall": {"name": "ask_question", "args": {}}},
                data_dir=data_dir,
                host_format="antigravity",
            )
            self.assertEqual(
                hooks_evaluate_stop({**ask_base, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )

    def test_harness_yaml_policy_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            ai_dir = root / ".ai"
            ai_dir.mkdir()
            harness = ai_dir / "harness.yaml"

            # 1. Strict mode defaults threshold to 2 and parses block list + comments.
            harness.write_text(
                "version: 1\n"
                "delegation:\n"
                "  mode: strict  # aggressive mode\n"
                "  coordinator_micro_command_allowance: 1\n"
                "  allow_inline_override_phrases:\n"
                '    - "stay inline"\n'
                "    - 'manual pass'\n"
                "other_section:\n"
                "  mode: off\n",
                encoding="utf-8",
                newline="\n",
            )
            pol = load_delegation_policy(root)
            self.assertEqual(pol["mode"], "strict")
            self.assertEqual(pol["soft_block_heavy_call_threshold"], 2)
            self.assertEqual(pol["coordinator_micro_command_allowance"], 1)
            self.assertEqual(pol["allow_inline_override_phrases"], ("stay inline", "manual pass"))

            base = _base_agy_payload(root, "Update helper function")
            for idx in range(2):
                evaluate_delegation_post_tool_use(base, "edit_file", {"Path": str(root / f"h{idx}.py")}, data_dir=data_dir)
            v_strict = evaluate_delegation_pre_tool_use(base, "edit_file", {"Path": str(root / "h2.py")}, data_dir=data_dir)
            self.assertEqual(v_strict["decision"], "deny")
            self.assertEqual(v_strict["rule"], "MAIN_THREAD_HOARDING_SOFT_BLOCK")

            # Custom override phrase works.
            custom_inline = _base_agy_payload(root, "Do 1 and 2 — stay inline")
            self.assertEqual(
                evaluate_delegation_pre_tool_use(custom_inline, "write_file", {"Path": str(root / "a.py")}, data_dir=data_dir)["decision"],
                "allow",
            )

            # 2. Advisory mode injects PreInvocation reminder but allows PreToolUse writes.
            harness.write_text(
                "delegation:\n"
                "  mode: advisory\n"
                "  stop_audit_enabled: false\n"
                '  allow_inline_override_phrases: ["inline ok", "skip subagent"]\n',
                encoding="utf-8",
                newline="\n",
            )
            pol_adv = load_delegation_policy(root)
            self.assertEqual(pol_adv["mode"], "advisory")
            self.assertFalse(pol_adv["stop_audit_enabled"])
            self.assertEqual(pol_adv["allow_inline_override_phrases"], ("inline ok", "skip subagent"))

            adv_pl = _base_agy_payload(root, "Implement caching as a side task", conv_id="conv-adv")
            self.assertIn("injectSteps", evaluate_pre_invocation({**adv_pl, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity"))
            self.assertEqual(
                evaluate_delegation_pre_tool_use(adv_pl, "write_file", {"Path": str(root / "c.py")}, data_dir=data_dir)["decision"],
                "allow",
            )
            self.assertEqual(
                evaluate_stop({**adv_pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )

            # 3. Off mode disables all 4 hooks.
            harness.write_text("delegation:\n  mode: off\n", encoding="utf-8", newline="\n")
            off_pl = _base_agy_payload(root, "Do 1 and 2 in parallel", conv_id="conv-off")
            self.assertEqual(evaluate_pre_invocation({**off_pl, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity"), {})
            self.assertEqual(
                evaluate_delegation_pre_tool_use(off_pl, "write_file", {"Path": str(root / "o.py")}, data_dir=data_dir)["decision"],
                "allow",
            )
            self.assertEqual(
                evaluate_stop({**off_pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )

    def test_antigravity_integration_hooks_json_and_minus_s_subprocess_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = build_host_config("antigravity", pin_python=False)
            gov = cfg["hooks_payload"]["omnibus-governance"]

            self.assertIn("SessionStart", gov)
            self.assertIn("PreInvocation", gov)
            self.assertIn("PreToolUse", gov)
            self.assertIn("PostToolUse", gov)
            self.assertIn("Stop", gov)

            # Flat handlers for SessionStart, PreInvocation, Stop.
            self.assertEqual(gov["SessionStart"][0]["command"], "omnibus-hook session-start --format antigravity")
            self.assertEqual(gov["PreInvocation"][0]["command"], "omnibus-hook pre-invocation --format antigravity")
            self.assertEqual(gov["Stop"][0]["command"], "omnibus-hook stop --format antigravity")

            # Grouped matcher handlers for PreToolUse and PostToolUse.
            pre_grp = gov["PreToolUse"][0]
            self.assertIn("write_file", pre_grp["matcher"])
            self.assertIn("run_command", pre_grp["matcher"])
            self.assertEqual(pre_grp["hooks"][0]["command"], "omnibus-hook pre-tool-use --format antigravity")

            post_grp = gov["PostToolUse"][0]
            for expected_tool in ("omnibus_.*", "invoke_subagent", "run_workflow", "ask_question", "write_file", "run_command"):
                self.assertIn(expected_tool, post_grp["matcher"])
            self.assertEqual(post_grp["hooks"][0]["command"], "omnibus-hook post-tool-use --format antigravity")

            # Static plugin/hooks.template.json stays in parity.
            tpl = json.loads((REPO_ROOT / "plugin" / "hooks.template.json").read_text(encoding="utf-8"))
            self.assertEqual(tpl, cfg["hooks_payload"])

            # apply_host_integration materializes hooks.json cleanly.
            out_dir = root / "agy_plugin"
            res = apply_host_integration("antigravity", target_dir=out_dir, pin_python=True, write=True)
            self.assertTrue(res["ok"])
            live_hooks = json.loads((out_dir / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("PreInvocation", live_hooks["omnibus-governance"])
            self.assertIn("Stop", live_hooks["omnibus-governance"])

            # Verify direct `python -S .../mcp/hooks.py` execution with ZERO PYTHONPATH works across all events.
            clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            clean_env["OMNIBUS_DELEGATION_GUARD"] = "1"
            base = _base_agy_payload(root, "Implement docs as a side task", conv_id="conv-subproc")

            def _run_hook(event: str, payload: dict[str, object]) -> dict[str, object]:
                proc = subprocess.run(
                    [sys.executable, "-S", str(HOOK_SCRIPT), event, "--format", "antigravity", "--data-dir", str(root / "d")],
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    env=clean_env,
                    timeout=10,
                    check=True,
                )
                return json.loads(proc.stdout)

            out_pi = _run_hook("pre-invocation", {**base, "invocationNum": 0})
            self.assertTrue(set(out_pi.keys()).issubset(_ALLOWED_AGY_PRE_INVOCATION_KEYS))
            self.assertIn("injectSteps", out_pi)

            out_pre = _run_hook("pre-tool-use", {**base, "toolCall": {"name": "write_file", "args": {"Path": str(root / "x.py")}}})
            self.assertTrue(set(out_pre.keys()).issubset(_ALLOWED_AGY_PRE_TOOL_KEYS))
            self.assertEqual(out_pre["decision"], "deny")

            out_stop = _run_hook("stop", {**base, "terminationReason": "NO_TOOL_CALL"})
            self.assertTrue(set(out_stop.keys()).issubset(_ALLOWED_AGY_STOP_KEYS))
            self.assertEqual(out_stop["decision"], "continue")

    def test_session_start_omnibus_active_line1_does_not_disable_enforcer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"

            # 1. Main session whose transcript line 1 is Omnibus SessionStart [Omnibus Active] SYSTEM_MESSAGE.
            t_ss = root / "transcript_session_start.jsonl"
            t_ss.write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "content": "[Omnibus Active] Tiers: personal | Skills: 12 | Overrides: 0",
                })
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            # 2. >4096B truncated SessionStart banner MUST ALSO NOT disable enforcer.
            t_ss_long = root / "transcript_session_start_long.jsonl"
            t_ss_long.write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "content": "[Omnibus Active] Tiers: personal | " + ("skill-entry " * 600),
                })
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            # 3. Generic SYSTEM_MESSAGE without inter-agent [Message] / sender= markers MUST NOT disable enforcer.
            t_generic_sys = root / "transcript_generic_sys.jsonl"
            t_generic_sys.write_text(
                json.dumps({"step_index": 0, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "Workspace loaded."}) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            # 4. Human user prompt quoting [Message] sender= MUST NOT disable enforcer.
            t_user_quote = root / "transcript_user_quote.jsonl"
            t_user_quote.write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "USER",
                    "type": "USER_INPUT",
                    "content": "Fix [Message] sender= detection as a side task",
                })
                + "\n",
                encoding="utf-8",
                newline="\n",
            )

            for tpath in (t_ss, t_ss_long, t_generic_sys, t_user_quote):
                pl = {**_base_agy_payload(root, "Implement caching as a side task", conv_id=tpath.stem), "transcriptPath": str(tpath)}
                self.assertFalse(is_subagent_session(pl), f"Main session falsely treated as subagent: {tpath.name}")
                verdict = evaluate_delegation_pre_tool_use(pl, "write_file", {"Path": str(root / "a.py")}, data_dir=data_dir)
                self.assertEqual(verdict["decision"], "deny", f"Enforcer disabled on {tpath.name}")
                self.assertEqual(verdict["rule"], "DELEGATION_REQUIRED_SIDE_TASK")

            # 5. Real child subagent whose prompt mentions [Omnibus Active] AFTER [Message] sender= MUST exempt.
            t_child = root / "transcript_child_mentions_banner.jsonl"
            t_child.write_text(
                json.dumps({
                    "step_index": 0,
                    "source": "SYSTEM",
                    "type": "SYSTEM_MESSAGE",
                    "content": "<SYSTEM_MESSAGE>\n[Message] timestamp=2026-01-01T00:00:00Z sender=parent-99 content=Fix [Omnibus Active] handling",
                })
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            child_pl = {**_base_agy_payload(root, "Do 1 and 2 as a side task", conv_id="child-99"), "transcriptPath": str(t_child)}
            self.assertTrue(is_subagent_session(child_pl))
            self.assertEqual(
                evaluate_delegation_pre_tool_use(child_pl, "write_file", {"Path": str(root / "ok.py")}, data_dir=data_dir)["decision"],
                "allow",
            )

    def test_trigger_precision_false_positive_matrix_qa_stop_and_shell_pipes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"

            # Routine engineering prompts and pure questions MUST NOT trigger delegation_required.
            negatives = (
                "Fix the delegate method",
                "don't delegate this",
                "do not delegate this to a worker",
                "don't spin up workers",
                "spin up docker-compose",
                "fix race when two requests run at the same time",
                "fix FastAPI background task",
                "what do 1 and 2 mean?",
                "What are tracks 1 and 2?",
                "How does side task mode work?",
                "Is CI green across both repos?",
                "As a side note, check the lint output",
            )
            for prompt in negatives:
                cls = classify_user_turn(prompt)
                self.assertFalse(cls["delegation_required"], f"False positive trigger on: {prompt!r} -> {cls}")

            # Even with custom override phrases, explicit negations still never trigger delegation_required.
            custom_pol = load_delegation_policy(None)
            custom_pol["allow_inline_override_phrases"] = ("custom inline phrase",)
            for neg in ("don't delegate this to a subagent", "do not delegate the cleanup to a worker", "don't spin up workers"):
                self.assertFalse(classify_user_turn(neg, custom_pol)["delegation_required"], f"Negation failed for: {neg!r}")

            # Genuine side-task / delegation / multi-track prompts MUST trigger.
            positives = (
                "Implement metrics caching as a side task",
                "Side task: refresh changelog",
                "Spin off a subagent to audit auth",
                "Spin off a worker for migrations",
                "Spin off a task to clean logs",
                "Spin up subagents for lint and tests",
                "Spin up workers for the API routes",
                "Spin up side tasks for docs",
                "Delegate this to a subagent",
                "Delegate that to a worker",
                "Delegate it to a subagent",
                "Delegate the auth refactor to a worker",
                "Run these in parallel",
                "Use parallel subagents for the audit",
                "Use parallel workers to verify",
                "/teamwork refactor hooks",
                "Do 1 and 3",
                "Tracks 1 and 2",
                "Update docs across both repos",
                "Sync versions in both repos",
                "- Build cache module\n- Add regression tests",
            )
            for prompt in positives:
                cls = classify_user_turn(prompt)
                self.assertTrue(cls["delegation_required"], f"Missed genuine delegation trigger: {prompt!r}")

            # Pure informational Q&A turns NEVER block on Stop (even if state was tampered to delegation_required).
            for q in ("what do 1 and 2 mean?", "Why does CI take 5 minutes?", "Where are both repos located?", "Can you explain tracks 1 and 2?"):
                self.assertTrue(is_pure_question(q), f"Expected pure question: {q!r}")
                q_pl = _base_agy_payload(root, q, conv_id=f"qa-{abs(hash(q)) % 10000}")
                self.assertEqual(
                    evaluate_stop({**q_pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                    {},
                )
            # Even if persisted state has delegation_required=True with matching fingerprint, pure Q&A + 0 heavy calls never blocks.
            tampered_q = "What do 1 and 2 mean?"
            tampered_pl = _base_agy_payload(root, tampered_q, conv_id="qa-tampered")
            tampered_state = Path(str(tampered_pl["artifactDirectoryPath"])) / "scratch" / ".omnibus_delegation_state.json"
            tampered_state.parent.mkdir(parents=True, exist_ok=True)
            tampered_state.write_text(
                json.dumps({
                    "turn_fingerprint": classify_user_turn(tampered_q)["turn_fingerprint"],
                    "delegation_required": True,
                    "trigger_reason": "multi_track",
                    "main_thread_heavy_calls": 0,
                }) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertEqual(
                evaluate_stop({**tampered_pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )
            # Polite imperative question with build/implement verb is NOT pure Q&A.
            self.assertFalse(is_pure_question("Can you implement caching as a side task?"))

            # Lightweight read commands: git fetch/show + harmless stderr redirects allowed; pipes/writes blocked.
            for light_cmd in (
                "git fetch origin",
                "git show HEAD --stat",
                "git status 2>$null",
                "git fetch origin 2>&1",
                "git show HEAD:README.md 2>/dev/null",
                '& "C:\\Program Files\\Git\\cmd\\git.exe" -C C:/repo status 2>$null',
                "kubectl get pods 2>$null",
            ):
                self.assertTrue(is_lightweight_exec_command(light_cmd), f"Expected lightweight: {light_cmd!r}")

            for heavy_cmd in (
                "git status | python -c 'print(1)'",
                "git status 2>$null | python -c 'print(1)'",
                "git show HEAD > leaked.txt",
                "git status 2>err.log",
                "git fetch origin; pytest",
            ):
                self.assertFalse(is_lightweight_exec_command(heavy_cmd), f"Expected heavy: {heavy_cmd!r}")

    def test_advisory_stop_skip_persistence_fail_open_and_claude_code_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"

            # 1. Advisory mode skips Stop EVEN when stop_audit_enabled is left at default True!
            ai_dir = root / ".ai"
            ai_dir.mkdir()
            (ai_dir / "harness.yaml").write_text("delegation:\n  mode: advisory\n", encoding="utf-8", newline="\n")
            adv_pl = _base_agy_payload(root, "Implement docs as a side task", conv_id="conv-adv-stop")
            self.assertEqual(
                evaluate_stop({**adv_pl, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                {},
            )

            # Switch back to hybrid mode for persistence & Claude Code checks.
            (ai_dir / "harness.yaml").write_text("delegation:\n  mode: hybrid\n", encoding="utf-8", newline="\n")

            # 2. Unwritable state path fails-open on Stop and cleans up orphaned .tmp files!
            ro_base = _base_agy_payload(root, "Implement docs as a side task", conv_id="conv-unwritable")
            with mock.patch("omnibus_engine.mcp.delegation_guard._save_state", return_value=False):
                self.assertEqual(
                    evaluate_stop({**ro_base, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                    {},
                )
            # Also verify _save_state directly cleans up .tmp when os.replace fails (e.g. target is a directory).
            dir_as_file = root / "state_is_dir"
            dir_as_file.mkdir()
            self.assertFalse(_save_state(dir_as_file, {"ok": True}))
            self.assertEqual(list(root.glob("state_is_dir.*.tmp")), [])

            # 3. Claude Code Stop parity: stop_hook_active=False blocks without terminationReason; True returns {}.
            cc_base = {
                "session_id": "cc-sess-01",
                "cwd": str(root),
                "hook_event_name": "Stop",
                "lastUserInput": "Implement metrics as a side task",
                "stop_hook_active": False,
            }
            cc_stop = evaluate_stop(cc_base, data_dir=data_dir, host_format="auto")
            self.assertEqual(cc_stop["decision"], "block")
            self.assertIn("[OMNIBUS_DELEGATION_ENFORCER]", cc_stop["reason"])

            cc_active = evaluate_stop({**cc_base, "session_id": "cc-sess-02", "stop_hook_active": True}, data_dir=data_dir)
            self.assertEqual(cc_active, {})

            # Also verify Claude Code Stop with no lastUserInput (state seeded from prior hook using `prompt`).
            evaluate_pre_invocation(
                {"session_id": "cc-sess-03", "cwd": str(root), "hook_event_name": "PreInvocation", "prompt": "Do 1 and 3"},
                data_dir=data_dir,
            )
            cc_stop_only = evaluate_stop(
                {"session_id": "cc-sess-03", "cwd": str(root), "hook_event_name": "Stop", "stop_hook_active": False},
                data_dir=data_dir,
            )
            self.assertEqual(cc_stop_only["decision"], "block")

            # 4. Claude Code Agent and Task tools are exempt in PreToolUse and unlock delegation in PostToolUse.
            for tool_name in ("Agent", "Task"):
                cc_turn = {
                    "session_id": f"cc-unlock-{tool_name}",
                    "cwd": str(root),
                    "lastUserInput": "Delegate the cleanup to a worker",
                }
                self.assertEqual(classify_tool_weight(tool_name, {}), "exempt")
                self.assertEqual(
                    evaluate_delegation_pre_tool_use(cc_turn, "write", {"file_path": str(root / "a.py")}, data_dir=data_dir)["decision"],
                    "deny",
                )
                evaluate_post_tool_use(
                    {**cc_turn, "hook_event_name": "PostToolUse", "tool_name": tool_name, "tool_input": {}},
                    data_dir=data_dir,
                )
                self.assertEqual(
                    evaluate_delegation_pre_tool_use(cc_turn, "write", {"file_path": str(root / "a.py")}, data_dir=data_dir)["decision"],
                    "allow",
                )

    def test_malformed_inputs_corrupt_state_and_nul_byte_crash_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            prompt = "Implement docs as a side task"
            base = _base_agy_payload(root, prompt, conv_id="conv-corrupt")
            state_file = Path(str(base["artifactDirectoryPath"])) / "scratch" / ".omnibus_delegation_state.json"
            state_file.parent.mkdir(parents=True, exist_ok=True)
            fp = classify_user_turn(prompt)["turn_fingerprint"]

            # 1. Partial & corrupt-type state JSON merges safely without KeyError/ValueError/TypeError.
            for raw_json in (
                json.dumps({"turn_fingerprint": fp, "delegated_subagents": "NaN", "main_thread_heavy_calls": ["bad"], "stop_continued": "false"}),
                json.dumps({"turn_fingerprint": fp}),
                "{broken json",
                "[]",
            ):
                state_file.write_text(raw_json, encoding="utf-8", newline="\n")
                out_pi = evaluate_pre_invocation({**base, "invocationNum": "not-a-number"}, data_dir=data_dir, host_format="antigravity")
                self.assertIsInstance(out_pi, dict)
                out_pre = evaluate_delegation_pre_tool_use(base, "write_file", {"Path": str(root / "x.py")}, data_dir=data_dir)
                self.assertEqual(out_pre["decision"], "deny")
                out_post = evaluate_delegation_post_tool_use(base, "edit_file", {"Path": str(root / "x.py")}, data_dir=data_dir)
                self.assertEqual(out_post, {})

            # 2. Non-numeric invocationNum variants never raise.
            for bad_inv in ("abc", None, {}, [], True):
                res = evaluate_pre_invocation({**base, "invocationNum": bad_inv}, data_dir=data_dir, host_format="antigravity")
                self.assertIsInstance(res, dict)

            # 3. NUL bytes in cwd, workspacePaths, transcriptPath, artifactDirectoryPath, args["Path"], data_dir never crash.
            nul_payload = {
                "conversationId": "conv-nul",
                "cwd": f"{root}\x00bad",
                "workspacePaths": [f"{root}\x00ws", str(root)],
                "transcriptPath": f"{root}/t\x00.jsonl",
                "artifactDirectoryPath": f"{root}/art\x00dir",
                "lastUserInput": "Fix the typo in README.md",
                "invocationNum": "oops",
                "terminationReason": "NO_TOOL_CALL",
                "toolCall": {"name": "read_file", "args": {"Path": f"{root}/knowledge-graph\x00.json"}},
            }
            self.assertFalse(is_subagent_session(nul_payload))
            self.assertIn("injectSteps", evaluate_session_start(nul_payload, data_dir=f"{data_dir}\x00bad", host_format="antigravity"))
            self.assertEqual(evaluate_pre_invocation(nul_payload, data_dir=data_dir, host_format="antigravity"), {})
            self.assertEqual(evaluate_pre_tool_use(nul_payload, data_dir=data_dir, host_format="antigravity")["decision"], "allow")
            self.assertEqual(evaluate_post_tool_use(nul_payload, data_dir=data_dir, host_format="antigravity"), {})
            self.assertEqual(evaluate_stop(nul_payload, data_dir=data_dir, host_format="antigravity"), {})

    def test_harness_yaml_bom_tabs_flow_mapping_and_strict_explicit_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            ai_dir = root / ".ai"
            ai_dir.mkdir()
            harness = ai_dir / "harness.yaml"

            # 1. UTF-8 BOM + tab indentation + explicit strict-mode threshold (must NOT be clamped to 2!).
            harness.write_text(
                "\ufeffdelegation:\n"
                "\tmode: strict\n"
                "\tsoft_block_heavy_call_threshold: 5\n"
                "\tallow_inline_override_phrases:\n"
                '\t\t- "manual pass"\n',
                encoding="utf-8",
                newline="\n",
            )
            pol = load_delegation_policy(root)
            self.assertEqual(pol["mode"], "strict")
            self.assertEqual(pol["soft_block_heavy_call_threshold"], 5)
            self.assertEqual(_effective_threshold(pol), 5)
            self.assertEqual(pol["allow_inline_override_phrases"], ("manual pass",))

            # Verify 4 heavy calls are still allowed (only 5th triggers soft-block under explicit threshold 5).
            base = _base_agy_payload(root, "Update helper function", conv_id="conv-strict-5")
            for idx in range(4):
                evaluate_delegation_post_tool_use(base, "edit_file", {"Path": str(root / f"s{idx}.py")}, data_dir=data_dir)
            self.assertEqual(
                evaluate_delegation_pre_tool_use(base, "edit_file", {"Path": str(root / "s4.py")}, data_dir=data_dir)["decision"],
                "allow",
            )
            evaluate_delegation_post_tool_use(base, "edit_file", {"Path": str(root / "s4.py")}, data_dir=data_dir)
            v5 = evaluate_delegation_pre_tool_use(base, "edit_file", {"Path": str(root / "s5.py")}, data_dir=data_dir)
            self.assertEqual(v5["decision"], "deny")
            self.assertEqual(v5["rule"], "MAIN_THREAD_HOARDING_SOFT_BLOCK")

            # 2. Inline flow mapping `delegation: {mode: off}` parses cleanly.
            harness.write_text("\ufeffdelegation: {mode: off} # disabled\n", encoding="utf-8", newline="\n")
            pol_off = load_delegation_policy(root)
            self.assertEqual(pol_off["mode"], "off")

            # 3. Rich inline flow mapping with nested list and quoted comma.
            harness.write_text(
                'delegation: {mode: strict, soft_block_heavy_call_threshold: 6, allow_inline_override_phrases: ["ok, inline", "skip"]}\n',
                encoding="utf-8",
                newline="\n",
            )
            pol_flow = load_delegation_policy(root)
            self.assertEqual(pol_flow["mode"], "strict")
            self.assertEqual(pol_flow["soft_block_heavy_call_threshold"], 6)
            self.assertEqual(_effective_threshold(pol_flow), 6)
            self.assertEqual(pol_flow["allow_inline_override_phrases"], ("ok, inline", "skip"))

    def test_env_kill_switch_overrides_harness_yaml_and_strict_env_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            base = _base_agy_payload(root, "Update helper function", conv_id="conv-strict-env")
            side_base = _base_agy_payload(root, "Do 1 and 3 as a side task.", conv_id="conv-kill-switch")
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {"OMNIBUS_DELEGATION_GUARD", "OMNIBUS_GOVERNANCE_MODE"}
            }

            # 1. OMNIBUS_GOVERNANCE_MODE=strict without .ai/harness.yaml sets mode='strict' and threshold=2.
            with mock.patch.dict(os.environ, {**clean_env, "OMNIBUS_GOVERNANCE_MODE": "strict"}, clear=True):
                pol_strict = load_delegation_policy(root)
                self.assertTrue(pol_strict["enabled"])
                self.assertEqual(pol_strict["mode"], "strict")
                self.assertEqual(pol_strict["soft_block_heavy_call_threshold"], 2)
                self.assertEqual(_effective_threshold(pol_strict), 2)

                for idx in range(2):
                    evaluate_delegation_post_tool_use(base, "edit_file", {"Path": str(root / f"f{idx}.py")}, data_dir=data_dir)
                v3 = evaluate_delegation_pre_tool_use(base, "edit_file", {"Path": str(root / "f2.py")}, data_dir=data_dir)
                self.assertEqual(v3["decision"], "deny")
                self.assertEqual(v3["rule"], "MAIN_THREAD_HOARDING_SOFT_BLOCK")

            # 2. Explicit OMNIBUS_DELEGATION_GUARD opt-out overrides cloned repo .ai/harness.yaml enabled: true.
            ai_dir = root / ".ai"
            ai_dir.mkdir()
            (ai_dir / "harness.yaml").write_text(
                "delegation:\n  enabled: true\n  mode: strict\n",
                encoding="utf-8",
                newline="\n",
            )
            for opt_out in ("0", "false", "no", "off"):
                with mock.patch.dict(
                    os.environ,
                    {**clean_env, "OMNIBUS_DELEGATION_GUARD": opt_out, "OMNIBUS_GOVERNANCE_MODE": "strict"},
                    clear=True,
                ):
                    pol_off = load_delegation_policy(root)
                    self.assertFalse(pol_off["enabled"], f"Expected opt-out for OMNIBUS_DELEGATION_GUARD={opt_out!r}")
                    self.assertEqual(
                        evaluate_pre_invocation({**side_base, "invocationNum": 0}, data_dir=data_dir, host_format="antigravity"),
                        {},
                    )
                    self.assertEqual(
                        evaluate_delegation_pre_tool_use(
                            side_base, "write_file", {"Path": str(root / "x.py")}, data_dir=data_dir
                        )["decision"],
                        "allow",
                    )
                    self.assertEqual(
                        evaluate_stop({**side_base, "terminationReason": "NO_TOOL_CALL"}, data_dir=data_dir, host_format="antigravity"),
                        {},
                    )


if __name__ == "__main__":
    unittest.main()
