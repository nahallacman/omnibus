# SPDX-License-Identifier: Apache-2.0
"""Unit tests for advisory PreInvocation fast-path hints, adoption metrics, and Tier-0 expansion."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from omnibus_engine.mcp.fast_path_hints import classify_fast_path_hint, evaluate_fast_path_pre_invocation
from omnibus_engine.mcp.hooks import evaluate_pre_invocation_hook, evaluate_session_start
from omnibus_engine.mcp.metrics import MetricsLedger, format_metrics_markdown
from omnibus_engine.workflows.decision_cascade import decide_task_route

REPO_ROOT = Path(__file__).resolve().parents[2]


class TokenSavingsFastPathsTest(unittest.TestCase):
    def test_fast_path_hints_trigger_across_categories_and_host_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            with mock.patch.dict(os.environ, {"OMNIBUS_FAST_PATH_HINTS": "1"}, clear=False):
                # 1. Antigravity format -> tier0_ops
                r_ops = evaluate_fast_path_pre_invocation(
                    {"conversationId": "c1", "invocationNum": 0, "lastUserInput": "check git status"},
                    data_dir=data_dir,
                    host_format="antigravity",
                )
                self.assertIn("injectSteps", r_ops)
                msg_ops = r_ops["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertIn("omnibus_decide", msg_ops)

                # 2. Claude Code format -> kg_lookup
                r_lkp = evaluate_fast_path_pre_invocation(
                    {"hook_event_name": "PreInvocation", "invocationNum": 0, "prompt": "find the runbook for tls rotation"},
                    data_dir=data_dir,
                    host_format="claude-code",
                )
                self.assertIn("hookSpecificOutput", r_lkp)
                self.assertIn("omnibus_ask", r_lkp["hookSpecificOutput"]["additionalContext"])

                # 3. Generic format -> kg_ingest
                r_ing = evaluate_fast_path_pre_invocation(
                    {"invocationNum": 0, "prompt": "save this runbook to my obsidian vault"},
                    data_dir=data_dir,
                    host_format="generic",
                )
                self.assertIn("context", r_ing)
                self.assertIn("omnibus_ingest", r_ing["context"])

            ledger_file = data_dir / "omnibus_metrics.jsonl"
            self.assertTrue(ledger_file.is_file())
            events = [json.loads(line) for line in ledger_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            cats = [ev["category"] for ev in events if ev.get("event") == "hook_fast_path_hint"]
            self.assertEqual(cats, ["tier0_ops", "kg_lookup", "kg_ingest"])

    def test_fast_path_hints_silent_for_edits_subagents_followups_nul_and_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            self.assertIsNone(classify_fast_path_hint("Fix the typo in README.md"))
            self.assertIsNone(classify_fast_path_hint("Implement a new endpoint and check git status"))
            self.assertIsNone(classify_fast_path_hint("bad\x00input check git status"))
            self.assertIsNone(classify_fast_path_hint("   "))

            # invocationNum > 0 and bool True must stay silent.
            self.assertEqual(
                evaluate_fast_path_pre_invocation({"invocationNum": 1, "lastUserInput": "check git status"}, data_dir=data_dir),
                {},
            )
            self.assertEqual(
                evaluate_fast_path_pre_invocation({"invocationNum": True, "lastUserInput": "check git status"}, data_dir=data_dir),
                {},
            )
            # Subagent turns stay silent.
            self.assertEqual(
                evaluate_fast_path_pre_invocation(
                    {"invocationNum": 0, "lastUserInput": "<SYSTEM_MESSAGE> [Message] check git status"},
                    data_dir=data_dir,
                ),
                {},
            )
            # NUL-byte payload stays silent.
            self.assertEqual(
                evaluate_fast_path_pre_invocation(
                    {"invocationNum": 0, "lastUserInput": "check git status\x00"},
                    data_dir=data_dir,
                ),
                {},
            )
            # Opt-out env var suppresses all hints.
            for opt_out in ("0", "false", "no", "off"):
                with mock.patch.dict(os.environ, {"OMNIBUS_FAST_PATH_HINTS": opt_out}, clear=False):
                    self.assertEqual(
                        evaluate_fast_path_pre_invocation(
                            {"invocationNum": 0, "lastUserInput": "check git status"},
                            data_dir=data_dir,
                        ),
                        {},
                    )

    def test_hook_precedence_and_session_start_workflow_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            with mock.patch.dict(os.environ, {"OMNIBUS_DELEGATION_GUARD": "1"}, clear=False):
                # Delegation-required turn must win over fast-path hint.
                del_out = evaluate_pre_invocation_hook(
                    {
                        "conversationId": "c-del",
                        "cwd": str(root),
                        "invocationNum": 0,
                        "lastUserInput": "Do 1 and 2 as a side task and save runbook to obsidian",
                    },
                    data_dir=data_dir,
                    host_format="antigravity",
                )
                msg = del_out["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertIn("OMNIBUS_DELEGATION_ENFORCER", msg)

                # Non-delegated ops turn falls through cleanly to fast-path hint.
                fp_out = evaluate_pre_invocation_hook(
                    {
                        "conversationId": "c-fp",
                        "cwd": str(root),
                        "invocationNum": 0,
                        "lastUserInput": "check git status",
                    },
                    data_dir=data_dir,
                    host_format="antigravity",
                )
                fp_msg = fp_out["injectSteps"][0]["systemMessage"]["systemMessage"]
                self.assertIn("Omnibus Fast-Path", fp_msg)

            ss = evaluate_session_start({"cwd": str(root)}, data_dir=data_dir, host_format="generic")
            self.assertIn("omnibus_ask", ss["context"])
            self.assertIn("omnibus_decide", ss["context"])
            self.assertIn("omnibus_ingest", ss["context"])

    def test_metrics_obsidian_sync_and_adoption_scorecard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = MetricsLedger(Path(tmp) / "omnibus_metrics.jsonl")
            ledger.record(
                "source_sync",
                source_type="obsidian_vault",
                status="ok",
                files_scanned=142,
                nodes_indexed=142,
                edges_indexed=80,
                secrets_redacted=2,
            )
            ledger.record("mcp_call", tool="omnibus_ask", ok=True, raw_bytes=200000, payload_bytes=4000, bytes_avoided=196000)
            ledger.record("mcp_call", tool="omnibus_decide", ok=True, raw_bytes=24000, payload_bytes=280, bytes_avoided=23720)
            ledger.record("mcp_call", tool="omnibus_ingest", ok=True, raw_bytes=0, payload_bytes=400, bytes_avoided=0)
            ledger.record("hook_pre_tool_use", tool="read_file", decision="allow", bytes_avoided=0)
            ledger.record("hook_pre_tool_use", tool="read_file", decision="allow", bytes_avoided=0)
            ledger.record("hook_pre_tool_use", tool="read_file", decision="allow", bytes_avoided=0)
            ledger.record("hook_pre_tool_use", tool="run_command", decision="allow", bytes_avoided=0)
            ledger.record("hook_pre_tool_use", tool="read_file", decision="deny", rule="RAW_KG_CONTEXT_BLOAT_GUARD", bytes_avoided=4000)
            ledger.record("hook_fast_path_hint", category="tier0_ops", host_format="antigravity", latency_ms=0.2)

            summary = ledger.summarize()
            self.assertEqual(summary["obsidian"]["harvests"], 1)
            self.assertEqual(summary["obsidian"]["notes_indexed"], 142)
            self.assertEqual(summary["obsidian"]["edges_indexed"], 80)
            self.assertEqual(summary["obsidian"]["secrets_redacted"], 2)

            adopt = summary["adoption"]
            self.assertEqual(adopt["kg_lookups"], 1)
            self.assertEqual(adopt["tier0_decisions"], 1)
            self.assertEqual(adopt["direct_writes"], 1)
            self.assertEqual(adopt["file_reads_observed"], 4)
            self.assertEqual(adopt["shell_cmds_observed"], 1)
            self.assertEqual(adopt["lookup_to_read_pct"], 20.0)
            self.assertEqual(adopt["tier0_to_cmd_pct"], 50.0)
            self.assertEqual(adopt["fast_path_hints"], 1)
            self.assertEqual(adopt["fast_path_hints_by_category"], {"tier0_ops": 1})
            # 8000 (ask capped) + 5930 (decide) + 6000 (ingest) + 1000 (blocked read) + 2000 (source_sync) = 22930
            self.assertEqual(adopt["realistic_tokens_saved"], 22930)

            md = format_metrics_markdown(summary)
            self.assertIn("Est. Real Savings:", md)
            self.assertIn("Fast-Path Adoption:", md)
            self.assertIn("142 notes", md)

    def test_tier0_decide_expansion_and_kg_grounding_preserved(self) -> None:
        r_tok = decide_task_route("check omnibus token savings")
        self.assertEqual(r_tok["target_tier"], "tier_0")
        self.assertEqual(r_tok["llm_tokens_cloud"], 0)
        self.assertEqual(r_tok["action_id"], "omnibus_kg_ask")

        r_obs = decide_task_route("search obsidian vault notes")
        self.assertEqual(r_obs["target_tier"], "tier_0")
        self.assertEqual(r_obs["llm_tokens_cloud"], 0)

        def _fake_query(_q: str, _lim: int) -> dict[str, object]:
            return {"matched_nodes": [{"id": "svc:payments", "label": "Payments API", "summary": "Payments owner."}]}

        r_kg = decide_task_route("who owns the payments api service?", query_fn=_fake_query)
        self.assertEqual(r_kg["layer_resolved"], "0B_kg_grounded")
        self.assertEqual(r_kg["target_tier"], "tier_0")
        self.assertEqual(r_kg["context_slice"][0]["id"], "svc:payments")

    def test_plugin_rules_and_curator_docs_hygiene(self) -> None:
        agents_text = (REPO_ROOT / "plugin" / "rules" / "AGENTS.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(agents_text.split()), 150)
        for token in ("omnibus_ask", "omnibus_decide", "omnibus_ingest"):
            self.assertIn(token, agents_text)

        curator_text = (REPO_ROOT / "plugin" / "agents" / "omnibus-curator.md").read_text(encoding="utf-8")
        self.assertIn("call_mcp_tool", curator_text)
        self.assertIn("omnibus_omnibus", curator_text)


if __name__ == "__main__":
    unittest.main()
