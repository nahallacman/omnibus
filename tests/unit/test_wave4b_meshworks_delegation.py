# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Wave 4B optional Meshworks delegation and standalone fallbacks."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omnibus_engine.integrations import meshworks_client, npu_probe, task_cast
from omnibus_engine.mcp import delegation_guard
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.workflows import decision_cascade, local_action_executors, local_action_router


class Wave4BMeshworksDelegationTests(unittest.TestCase):
    """Verify Wave 4B delegates cleanly to Meshworks while keeping standalone fallbacks green."""

    def test_has_meshworks_submodule_and_unlocked_capabilities(self) -> None:
        st = meshworks_client.meshworks_status()
        caps = set(st["unlocked_capabilities"])
        for expected in (
            "tier0_decision_cascade",
            "local_action_routing",
            "hybrid_delegation_guard",
            "npu_accelerator_probe",
        ):
            self.assertIn(expected, caps)

        self.assertFalse(meshworks_client.has_meshworks_submodule("unknown_alias"))
        with mock.patch("importlib.util.find_spec", return_value=SimpleNamespace()):
            self.assertTrue(meshworks_client.has_meshworks_submodule("mw_decision_cascade"))
        with mock.patch("importlib.util.find_spec", return_value=None):
            self.assertFalse(meshworks_client.has_meshworks_submodule("mw_decision_cascade"))
        with mock.patch("importlib.util.find_spec", side_effect=ImportError("blocked")):
            self.assertFalse(meshworks_client.has_meshworks_submodule("mw_local_router"))

    def test_delegation_routing_to_meshworks_client_and_guard(self) -> None:
        with mock.patch.object(meshworks_client, "has_meshworks_submodule", return_value=True):
            with mock.patch.object(
                meshworks_client, "probe_local_accelerators", return_value={"accelerator": "mock_npu"}
            ) as m_npu:
                self.assertEqual(npu_probe.probe_local_accelerators()["accelerator"], "mock_npu")
                m_npu.assert_called_once()

            lbl = SecurityLabel(rank=30, compartments=frozenset())
            with mock.patch.object(
                meshworks_client, "select_safe_cast_tier", return_value={"tier": "small_local", "clamped_by_mls": True}
            ) as m_sel:
                res = task_cast.select_safe_cast_tier(requested_tier="carbon_high", security_label=lbl)
                self.assertTrue(res["clamped_by_mls"])
                m_sel.assert_called_once()

            with mock.patch.object(
                meshworks_client, "dispatch_task_cast", return_value={"executed": False, "selection": {"tier": "small_local"}}
            ) as m_disp:
                d_res = task_cast.dispatch_task_cast(target="svc", prompt="check", tier="carbon_high", security_label=lbl, dry_run=True)
                self.assertFalse(d_res["executed"])
                m_disp.assert_called_once()

            with mock.patch.object(
                meshworks_client, "decide_task_route", return_value={"schema_version": decision_cascade.DECISION_RECEIPT_SCHEMA}
            ) as m_dec:
                r = decision_cascade.decide_task_route("check git status")
                self.assertEqual(r["schema_version"], decision_cascade.DECISION_RECEIPT_SCHEMA)
                self.assertEqual(m_dec.call_args.kwargs["schema_version"], decision_cascade.DECISION_RECEIPT_SCHEMA)

            with mock.patch.object(
                meshworks_client, "execute_allowlisted_action", return_value={"ok": True, "executed": True}
            ) as m_exec:
                clean_env = {"OMNIBUS_GITLAB_API_URL": "", "GITLAB_BASE_URL": ""}
                with mock.patch.dict(os.environ, clean_env, clear=False):
                    e_res = local_action_executors.execute_allowlisted_action("git_status", request_text="git status", dry_run=True)
                self.assertTrue(e_res["ok"])
                self.assertIs(m_exec.call_args.kwargs["kg_ask_fn"], local_action_executors._omnibus_kg_ask_cb)
                self.assertIs(m_exec.call_args.kwargs["kg_ingest_fn"], local_action_executors._omnibus_kg_ingest_cb)

            with mock.patch.object(
                meshworks_client, "route_local_action", return_value={"ok": True, "stage_used": "jev_zero_llm"}
            ) as m_rt:
                clean_env = {"OMNIBUS_GITLAB_API_URL": "", "GITLAB_BASE_URL": ""}
                with mock.patch.dict(os.environ, clean_env, clear=False):
                    rt_res = local_action_router.route_local_action("check git status", dry_run=True)
                self.assertTrue(rt_res["ok"])
                self.assertIs(m_rt.call_args.kwargs["kg_ask_fn"], local_action_executors._omnibus_kg_ask_cb)
                self.assertIs(m_rt.call_args.kwargs["kg_ingest_fn"], local_action_executors._omnibus_kg_ingest_cb)

        fake_mw_dg = mock.Mock()
        fake_mw_dg.evaluate_pre_invocation.return_value = {"injectSteps": []}
        fake_mw_dg.evaluate_delegation_pre_tool_use.return_value = {"decision": "allow", "rule": "", "reason": ""}
        fake_mw_dg.evaluate_delegation_post_tool_use.return_value = {}
        fake_mw_dg.evaluate_stop.return_value = {}
        with mock.patch.object(delegation_guard, "_get_meshworks_delegation_guard", return_value=fake_mw_dg):
            pl = {"conversationId": "c1", "lastUserInput": "hi"}
            delegation_guard.evaluate_pre_invocation(pl)
            delegation_guard.evaluate_delegation_pre_tool_use(pl, "write_file", {"Path": "a.py"})
            delegation_guard.evaluate_delegation_post_tool_use(pl, "invoke_subagent", {})
            delegation_guard.evaluate_stop(pl)

        self.assertEqual(fake_mw_dg.evaluate_pre_invocation.call_args.kwargs["banner_tag"], "OMNIBUS_DELEGATION_ENFORCER")
        self.assertEqual(fake_mw_dg.evaluate_pre_invocation.call_args.kwargs["state_filename"], ".omnibus_delegation_state.json")
        self.assertEqual(fake_mw_dg.evaluate_delegation_pre_tool_use.call_args.kwargs["banner_tag"], "OMNIBUS_DELEGATION_ENFORCER")
        self.assertEqual(fake_mw_dg.evaluate_delegation_post_tool_use.call_args.kwargs["state_filename"], ".omnibus_delegation_state.json")
        self.assertEqual(fake_mw_dg.evaluate_stop.call_args.kwargs["banner_tag"], "OMNIBUS_DELEGATION_ENFORCER")

    def test_standalone_fallbacks_without_meshworks(self) -> None:
        with mock.patch.object(meshworks_client, "has_meshworks_submodule", return_value=False):
            probe = npu_probe.probe_local_accelerators()
            self.assertIn("recommended_local_tier", probe)

            rec = decision_cascade.decide_task_route("check git status for uncommitted files")
            self.assertEqual(rec["layer_resolved"], "0B_calibrated_tree")
            self.assertEqual(rec["target_tier"], "tier_0")

            rt = local_action_router.route_local_action("check git status", dry_run=True)
            self.assertTrue(rt["ok"])
            self.assertEqual(rt["action_id"], "git_status")

            ex = local_action_executors.execute_allowlisted_action("git_status", request_text="git status", dry_run=True)
            self.assertTrue(ex["ok"])

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            delegation_guard, "_get_meshworks_delegation_guard", return_value=None
        ), mock.patch.dict(os.environ, {"OMNIBUS_DELEGATION_GUARD": "1"}, clear=False):
            pl = {"cwd": tmp, "conversationId": "fb-1", "lastUserInput": "Spin off a background subagent to fix bugs", "invocationNum": 0}
            out = delegation_guard.evaluate_pre_invocation(pl, data_dir=Path(tmp) / "state", host_format="antigravity")
            self.assertIn("injectSteps", out)

    def test_live_delegation_when_wave4a_meshworks_present(self) -> None:
        if not meshworks_client.has_meshworks_submodule("mw_decision_cascade"):
            self.skipTest("meshworks Wave 4A submodules not installed in this runtime")

        probe = npu_probe.probe_local_accelerators()
        self.assertIn("recommended_local_tier", probe)

        rec = decision_cascade.decide_task_route("check git status for uncommitted files")
        self.assertEqual(rec["schema_version"], decision_cascade.DECISION_RECEIPT_SCHEMA)
        self.assertEqual(rec["target_tier"], "tier_0")

        rt = local_action_router.route_local_action("check git status", dry_run=True)
        self.assertTrue(rt["ok"])
        self.assertEqual(rt["action_id"], "git_status")

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"OMNIBUS_DELEGATION_GUARD": "1"}, clear=False
        ):
            pl = {"cwd": tmp, "conversationId": "live-1", "lastUserInput": "Spin off a background subagent to audit tests", "invocationNum": 0}
            out = delegation_guard.evaluate_pre_invocation(pl, data_dir=Path(tmp) / "state", host_format="antigravity")
            self.assertIn("OMNIBUS_DELEGATION_ENFORCER", out["injectSteps"][0]["systemMessage"]["systemMessage"])


if __name__ == "__main__":
    unittest.main()
