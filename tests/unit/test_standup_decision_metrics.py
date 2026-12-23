# SPDX-License-Identifier: Apache-2.0
"""Tests for decision-model savings/cost metrics, standup reporting, MCP tool, and plugin skill."""

from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from omnibus_engine.cli.main import main as cli_main
from omnibus_engine.mcp.metrics import DEFAULT_MAX_EVENTS, MetricsLedger, estimate_cloud_usd_saved
from omnibus_engine.mcp.server import OmnibusMCPServer
from omnibus_engine.store.sqlite_store import SQLiteStore
from omnibus_engine.workflows.standup import generate_standup_report

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestStandupDecisionMetrics(unittest.TestCase):
    def test_metrics_aggregates_decision_cascade_window_and_noise_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            metrics_path = Path(tmp) / "omnibus_metrics.jsonl"
            ledger = MetricsLedger(metrics_path)
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            old_iso = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

            lines = [
                json.dumps({
                    "ts": old_iso,
                    "event": "cli_decide",
                    "tool": "omnibus_decide",
                    "ok": True,
                    "layer_resolved": "0B_calibrated_tree",
                    "target_tier": "tier_0",
                    "cloud_tokens_saved": 99999,
                    "bytes_avoided": 399996,
                }),
                json.dumps({
                    "ts": now_iso,
                    "event": "cli_decide",
                    "tool": "omnibus_decide",
                    "ok": True,
                    "blocked": False,
                    "mls_clamped": True,
                    "layer_resolved": "0C_semantic_cache",
                    "target_tier": "tier_1_local",
                    "llm_tokens_local": 50,
                    "cloud_tokens_saved": 3000,
                    "bytes_avoided": 12000,
                }),
                json.dumps({
                    "ts": now_iso,
                    "event": "cli_route",
                    "tool": "omnibus_route_local",
                    "ok": True,
                    "bytes_avoided": 7200,
                }),
                json.dumps({
                    "ts": now_iso,
                    "event": "mcp_call",
                    "tool": "omnibus_decide",
                    "ok": True,
                    "blocked": True,
                    "mls_clamped": False,
                    "layer_resolved": "0A_governance",
                    "target_tier": "tier_0",
                    "llm_tokens_local": 0,
                    "cloud_tokens_saved": 2000,
                    "raw_bytes": 8000,
                    "payload_bytes": 200,
                    "bytes_avoided": 7800,
                }),
            ]
            # Append 5,500 hook events to prove older default 5,000 cap no longer evicts decisions.
            for _ in range(5500):
                lines.append(json.dumps({"ts": now_iso, "event": "hook_pre_tool_use", "tool": "read_file", "decision": "allow"}))
            metrics_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

            self.assertGreaterEqual(DEFAULT_MAX_EVENTS, 10000)
            summary = ledger.summarize(since_days=1, usd_per_1m_tokens=4.0)
            dec = summary["decision_cascade"]
            self.assertEqual(dec["decisions_total"], 2)
            self.assertEqual(dec["route_local_calls"], 1)
            self.assertEqual(dec["mls_clamped_count"], 1)
            self.assertEqual(dec["blocked_count"], 1)
            self.assertEqual(dec["local_tokens_used"], 50)
            self.assertEqual(dec["cloud_tokens_saved"], 5000)
            self.assertEqual(dec["local_llm_cost_usd"], 0.0)
            self.assertEqual(dec["estimated_usd_saved"], estimate_cloud_usd_saved(5000, usd_per_1m_tokens=4.0))
            self.assertEqual(dec["by_layer"], {"0A_governance": 1, "0C_semantic_cache": 1})
            self.assertEqual(dec["by_target_tier"], {"tier_0": 1, "tier_1_local": 1})

    def test_mcp_decide_standup_and_cli_decide_telemetry_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            data_dir.mkdir(parents=True)
            srv = OmnibusMCPServer(data_dir=data_dir)

            r_dec = srv._call_tool(
                "omnibus_decide",
                {"request": "design cross-repo architecture migration and threat model", "mls_rank": 30},
            )
            self.assertFalse(r_dec["isError"])

            r_stand = srv._call_tool("omnibus_standup", {"days": 7, "usd_per_1m_tokens": 5.0})
            self.assertFalse(r_stand["isError"])
            sc = r_stand["structuredContent"]
            self.assertEqual(sc["decision_cascade"]["decisions_total"], 1)
            self.assertEqual(sc["decision_cascade"]["mls_clamped_count"], 1)
            self.assertEqual(sc["decision_cascade"]["usd_per_1m_tokens"], 5.0)
            md = r_stand["content"][0]["text"]
            self.assertIn("## Decision Model Savings & Cost", md)
            self.assertIn("$0.00", md)
            self.assertIn("0C_semantic_cache", md)

            # Strict schema rejects unknown args and invalid types.
            self.assertTrue(srv._call_tool("omnibus_standup", {"bogus": 1})["isError"])
            self.assertTrue(srv._call_tool("omnibus_standup", {"short": "yes"})["isError"])
            self.assertTrue(srv._call_tool("omnibus_standup", {"days": 0})["isError"])

            # CLI `omnibus decide` writes cli_decide telemetry cleanly.
            with mock.patch.dict("os.environ", {"OMNIBUS_DATA_DIR": str(data_dir)}):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["decide", "check git status in working tree", "--no-local-llm"])
                self.assertEqual(rc, 0)
            ledger = MetricsLedger(data_dir / "omnibus_metrics.jsonl")
            events = ledger.read_events()
            self.assertTrue(any(e.get("event") == "cli_decide" and e.get("layer_resolved") == "0B_calibrated_tree" for e in events))

            # Direct generate_standup_report includes decision_cascade.
            store = SQLiteStore(data_dir / "state.db")
            try:
                rep = generate_standup_report(store, days=1, data_dir=data_dir)
                self.assertEqual(rep["decision_cascade"]["decisions_total"], 2)
                self.assertIn("## Decision Model Savings & Cost", rep["markdown"])
            finally:
                store.close()

    def test_plugin_and_bundle_standup_skill_parity(self) -> None:
        src_skill = REPO_ROOT / "plugin" / "skills" / "omnibus-standup" / "SKILL.md"
        bun_skill = REPO_ROOT / "src" / "omnibus_engine" / "plugin_bundle" / "skills" / "omnibus-standup" / "SKILL.md"
        self.assertEqual(src_skill.read_bytes(), bun_skill.read_bytes())
        src_pj = json.loads((REPO_ROOT / "plugin" / "plugin.json").read_text(encoding="utf-8"))
        bun_pj = json.loads((REPO_ROOT / "src" / "omnibus_engine" / "plugin_bundle" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(src_pj["suggestedPrompts"], bun_pj["suggestedPrompts"])
        self.assertTrue(any("standup" in p.lower() for p in src_pj["suggestedPrompts"]))

    def test_default_data_dir_unifies_store_standup_and_metrics_without_env(self) -> None:
        import os

        from omnibus_engine.mcp.metrics import resolve_metrics_path
        from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
        from omnibus_engine.store.factory import create_store
        from omnibus_engine.workflows.bootstrap import bootstrap_workstation

        clean_env_keys = (
            "OMNIBUS_DATA_DIR",
            "OMNIBUS_HOME",
            "OMNIBUS_STATE_ROOT",
            "OMNIBUS_STORE_DSN",
            "OMNIBUS_DATABASE_URL",
        )
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            omnibus_dir = fake_home / ".omnibus"
            omnibus_dir.mkdir(parents=True)
            cfg_path = omnibus_dir / "config.json"
            cfg_path.write_text(json.dumps({"tiers_dir": str(omnibus_dir / "tiers")}) + "\n", encoding="utf-8")

            env_patch = {k: "" for k in clean_env_keys}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                for key in clean_env_keys:
                    os.environ.pop(key, None)
                with mock.patch.object(Path, "home", return_value=fake_home):
                    expected_data = omnibus_dir / "data"
                    self.assertEqual(resolve_runtime_data_dir(), expected_data)
                    self.assertEqual(resolve_metrics_path(), expected_data / "omnibus_metrics.jsonl")

                    store = create_store()
                    try:
                        store.save_task({
                            "id": "task-unify-1",
                            "title": "Verify unified data dir",
                            "status": "open",
                            "project_id": "omnibus",
                        })
                    finally:
                        store.close()

                    MetricsLedger().record(
                        "cli_decide",
                        tool="omnibus_decide",
                        ok=True,
                        layer_resolved="0B_calibrated_tree",
                        target_tier="tier_0",
                        cloud_tokens_saved=1200,
                        bytes_avoided=4800,
                    )

                    srv = OmnibusMCPServer(data_dir=None)
                    res = srv._call_tool("omnibus_standup", {"days": 1})
                    self.assertFalse(res["isError"])
                    sc = res["structuredContent"]
                    self.assertEqual(len(sc["open_tasks"]), 1)
                    self.assertEqual(sc["decision_cascade"]["decisions_total"], 1)

                    # Custom config.json data_dir is honored identically across runtime, store, and metrics.
                    custom_data = fake_home / "custom-omnibus-data"
                    cfg_path.write_text(
                        json.dumps({"tiers_dir": str(omnibus_dir / "tiers"), "data_dir": str(custom_data)}) + "\n",
                        encoding="utf-8",
                    )
                    self.assertEqual(resolve_runtime_data_dir(), custom_data)
                    self.assertEqual(resolve_metrics_path(), custom_data / "omnibus_metrics.jsonl")
                    custom_store = create_store()
                    try:
                        self.assertEqual(custom_store.list_tasks(), [])
                        self.assertTrue(custom_data.is_dir())
                    finally:
                        custom_store.close()

                    # bootstrap_workstation persists data_dir in config.json and creates the directory.
                    init_home = fake_home / ".omnibus-init"
                    boot = bootstrap_workstation(home=init_home)
                    expected_init_data = init_home / "data"
                    self.assertEqual(Path(boot["data_dir"]), expected_init_data)
                    self.assertTrue(expected_init_data.is_dir())
                    init_cfg = json.loads((init_home / "config.json").read_text(encoding="utf-8"))
                    self.assertEqual(Path(init_cfg["data_dir"]), expected_init_data)


if __name__ == "__main__":
    unittest.main()
