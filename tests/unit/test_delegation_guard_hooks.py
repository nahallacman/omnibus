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
    classify_tool_weight,
    classify_user_turn,
    evaluate_delegation_post_tool_use,
    evaluate_delegation_pre_tool_use,
    evaluate_pre_invocation,
    evaluate_stop,
    is_lightweight_exec_command,
    is_subagent_session,
    load_delegation_policy,
)
from omnibus_engine.mcp.hooks import (
    evaluate_post_tool_use,
    evaluate_pre_invocation as hooks_evaluate_pre_invocation,
    evaluate_pre_tool_use,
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


if __name__ == "__main__":
    unittest.main()
