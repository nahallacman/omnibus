# SPDX-License-Identifier: Apache-2.0
"""Tests for Omnibus vendor-neutral MCP server, multi-host lifecycle hooks, adapters, and metrics."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from omnibus_engine.cli.cmd_integrations import SUPPORTED_HOSTS, apply_host_integration, build_host_config
from omnibus_engine.mcp.app_ui import APP_MIME_TYPE, APP_RESOURCE_URI, load_app_html
from omnibus_engine.mcp.hooks import (
    detect_host_format,
    evaluate_policy_decision,
    evaluate_post_tool_use,
    evaluate_pre_tool_use,
    evaluate_session_start,
)
from omnibus_engine.mcp.server import OmnibusMCPServer, _read_message, _write_message


class McpHooksAdaptersAndMetricsTest(unittest.TestCase):
    def test_mcp_handshake_tools_resources_and_airgapped_ui_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv = OmnibusMCPServer(data_dir=Path(tmp))
            init = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertIsNotNone(init)
            assert init is not None
            self.assertEqual(init["result"]["serverInfo"]["name"], "omnibus-engine")
            self.assertIn("tools", init["result"]["capabilities"])
            self.assertIn("resources", init["result"]["capabilities"])

            self.assertIsNone(srv.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))

            tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            assert tools_resp is not None
            tools = {t["name"]: t for t in tools_resp["result"]["tools"]}
            self.assertEqual(len(tools), 18)
            self.assertIn("omnibus_ask", tools)
            self.assertIn("omnibus_decide", tools)
            self.assertIn("omnibus_standup", tools)
            self.assertIn("omnibus_ingest", tools)
            self.assertIn("omnibus_queue", tools)
            self.assertIn("omnibus_route_local", tools)
            self.assertIn("omnibus_sources", tools)
            self.assertIn("omnibus_relations", tools)
            self.assertIn("omnibus_browse_vault", tools)
            self.assertEqual(tools["omnibus_open_inspector"]["_meta"]["ui"]["resourceUri"], APP_RESOURCE_URI)

            res_list = srv.handle_request({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
            assert res_list is not None
            self.assertEqual(res_list["result"]["resources"][0]["uri"], APP_RESOURCE_URI)
            self.assertEqual(res_list["result"]["resources"][0]["mimeType"], APP_MIME_TYPE)

            res_read = srv.handle_request(
                {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": APP_RESOURCE_URI}}
            )
            assert res_read is not None
            html = res_read["result"]["contents"][0]["text"]
            self.assertIn("ui/initialize", html)
            self.assertIn("ui/open-link", html)
            self.assertIn("errorBanner", html)
            self.assertNotIn("http://", html)
            self.assertNotIn("https://", html)
            self.assertNotIn("innerHTML", html)
            self.assertEqual(html, load_app_html())

    def test_stdio_framing_supports_jsonl_and_content_length(self) -> None:
        sample = {"jsonrpc": "2.0", "id": 7, "method": "ping"}
        buf_jsonl = io.BytesIO()
        _write_message(buf_jsonl, sample, "jsonl")
        buf_jsonl.seek(0)
        decoded, mode = _read_message(buf_jsonl)
        self.assertEqual(mode, "jsonl")
        self.assertEqual(decoded, sample)

        buf_lsp = io.BytesIO()
        _write_message(buf_lsp, sample, "lsp")
        buf_lsp.seek(0)
        decoded2, mode2 = _read_message(buf_lsp)
        self.assertEqual(mode2, "lsp")
        self.assertEqual(decoded2, sample)

    def test_precedence_overrides_obsidian_harvest_and_empirical_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus_home"
            tiers = home / "tiers"
            for tier in ("company", "group", "personal"):
                (tiers / f"{tier}-skills").mkdir(parents=True)

            big_nodes = [
                {
                    "id": f"svc:service-{i:03d}",
                    "label": f"Service {i:03d}",
                    "kind": "service",
                    "tier": "company",
                    "summary": f"Operational runbook and topology metadata for service-{i:03d} " + ("x" * 120),
                }
                for i in range(120)
            ]
            (tiers / "company-skills" / "curated-graph.json").write_text(
                json.dumps({"nodes": big_nodes, "edges": []}, indent=2) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            (tiers / "company-skills" / "deploy-guide").mkdir()
            (tiers / "company-skills" / "deploy-guide" / "SKILL.md").write_text(
                "---\nid: deploy-guide\nname: Deploy Guide\ndescription: Company default rollout.\n---\n# Default\n",
                encoding="utf-8",
                newline="\n",
            )
            (tiers / "company-skills" / "sec-floor").mkdir()
            (tiers / "company-skills" / "sec-floor" / "SKILL.md").write_text(
                "---\nid: sec-floor\nname: Security Floor\nnon_overridable: true\ndescription: Pinned MLS floor.\n---\n# Locked\n",
                encoding="utf-8",
                newline="\n",
            )
            (tiers / "personal-skills" / "deploy-guide").mkdir()
            (tiers / "personal-skills" / "deploy-guide" / "SKILL.md").write_text(
                "---\nid: deploy-guide\nname: Deploy Guide\ndescription: Personal staging override.\n---\n# Override\n",
                encoding="utf-8",
                newline="\n",
            )
            (tiers / "personal-skills" / "sec-floor").mkdir()
            (tiers / "personal-skills" / "sec-floor" / "SKILL.md").write_text(
                "---\nid: sec-floor\nname: Weakened Floor\ndescription: Should be blocked.\n---\n# Blocked\n",
                encoding="utf-8",
                newline="\n",
            )

            vault = root / "my_vault"
            (vault / ".obsidian").mkdir(parents=True)
            (vault / "Private").mkdir(parents=True)
            (vault / ".obsidian" / "workspace.md").write_text("# Ignored\n", encoding="utf-8", newline="\n")
            (vault / "Private" / "diary.md").write_text("# Secret Diary\n", encoding="utf-8", newline="\n")
            (vault / "Architecture.md").write_text(
                "---\ntitle: Architecture\nkind: runbook\nmls_rank: 10\ntags: [k8s, gitops]\n---\n"
                "Links to [[Rollout Notes]] and avoids leaking glpat-SYNTHETIC1234567890.\n",
                encoding="utf-8",
                newline="\n",
            )
            (vault / "Rollout Notes.md").write_text(
                "# Rollout Notes\nAlways verify readiness probes.\n",
                encoding="utf-8",
                newline="\n",
            )

            env_patch = {
                "OMNIBUS_HOME": str(home),
                "OMNIBUS_TIERS_DIR": str(tiers),
                "OMNIBUS_DATA_DIR": str(home / "data"),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False), mock.patch.object(Path, "home", return_value=root):
                srv = OmnibusMCPServer(data_dir=home / "data")

                ov_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "omnibus_resolve_overrides", "arguments": {}},
                })
                assert ov_resp is not None
                ov = ov_resp["result"]["structuredContent"]
                self.assertEqual(ov["overrides_count"], 1)
                self.assertEqual(ov["locks_count"], 1)
                self.assertEqual(ov["blocked_count"], 1)

                q_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "omnibus_query", "arguments": {"query": "service-042", "limit": 5}},
                })
                assert q_resp is not None
                self.assertFalse(q_resp["result"]["isError"])
                self.assertIn("svc:service-042", q_resp["result"]["content"][0]["text"])

                obs_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {"name": "omnibus_harvest_obsidian", "arguments": {"vault": str(vault)}},
                })
                assert obs_resp is not None
                obs = obs_resp["result"]["structuredContent"]
                self.assertEqual(obs["notes_indexed"], 2)
                self.assertGreaterEqual(obs["edges_indexed"], 1)
                self.assertGreaterEqual(obs["secrets_redacted"], 1)
                self.assertTrue(obs.get("persisted_to"))

                # Harvested Obsidian notes must be immediately queryable through omnibus_query.
                q_obs = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 120,
                    "method": "tools/call",
                    "params": {"name": "omnibus_query", "arguments": {"query": "Rollout Notes", "limit": 5}},
                })
                assert q_obs is not None
                self.assertFalse(q_obs["result"]["isError"])
                self.assertIn("obsidian-note:", q_obs["result"]["content"][0]["text"])
                matched_obs = q_obs["result"]["structuredContent"]["matched_nodes"][0]
                self.assertIn("/explore?node=", matched_obs["opscryer_url"])

                # Multi-hop relation traversal emits hop rings and OpsCryer deep links.
                rel_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 121,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_relations",
                        "arguments": {
                            "node": matched_obs["id"],
                            "depth": 2,
                            "opscryer_url": "http://127.0.0.1:8088",
                        },
                    },
                })
                assert rel_resp is not None
                self.assertFalse(rel_resp["result"]["isError"])
                rel_sc = rel_resp["result"]["structuredContent"]
                self.assertTrue(rel_sc["found"])
                self.assertGreaterEqual(rel_sc["total_related_nodes"], 1)
                self.assertIn("http://127.0.0.1:8088/explore?", rel_sc["opscryer_url"])
                self.assertIn("view=local_links", rel_sc["opscryer_url"])
                self.assertIn("view=world_map_2d", rel_sc["opscryer_map_url"])

                # Vault browser discovers harvested vault, hides non-.md files, redacts secrets, and blocks Private/.
                (vault / "secrets.kdbx").write_text("binary-placeholder", encoding="utf-8", newline="\n")
                br_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 122,
                    "method": "tools/call",
                    "params": {"name": "omnibus_browse_vault", "arguments": {"action": "browse", "path": str(vault)}},
                })
                assert br_resp is not None
                self.assertFalse(br_resp["result"]["isError"])
                br = br_resp["result"]["structuredContent"]
                md_names = {f["name"] for f in br["markdown_files"]}
                self.assertIn("Architecture.md", md_names)
                self.assertNotIn("secrets.kdbx", md_names)
                self.assertTrue(any(d["name"] == "Private" and d["excluded"] for d in br["directories"]))

                pv_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 123,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_browse_vault",
                        "arguments": {"action": "preview", "path": str(vault / "Architecture.md"), "vault_root": str(vault)},
                    },
                })
                assert pv_resp is not None
                pv = pv_resp["result"]["structuredContent"]
                self.assertTrue(pv["ok"])
                self.assertIn("[REDACTED_TOKEN]", pv["excerpt"])
                self.assertNotIn("glpat-SYNTHETIC1234567890", pv["excerpt"])
                self.assertIn("/explore?node=", pv["opscryer_url"])

                priv_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 124,
                    "method": "tools/call",
                    "params": {"name": "omnibus_browse_vault", "arguments": {"action": "preview", "path": str(vault / "Private" / "diary.md")}},
                })
                assert priv_resp is not None
                self.assertTrue(priv_resp["result"]["isError"])

                obs_rec = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_observe",
                        "arguments": {
                            "subject": "svc:service-042",
                            "symptom": "Cold start 502",
                            "resolution": "Raise readiness initialDelaySeconds",
                            "tier": "personal",
                        },
                    },
                })
                assert obs_rec is not None
                self.assertFalse(obs_rec["result"]["isError"])

                met_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {"name": "omnibus_metrics", "arguments": {}},
                })
                assert met_resp is not None
                met = met_resp["result"]["structuredContent"]
                self.assertGreaterEqual(met["mcp"]["calls"], 4)
                self.assertGreater(met["context_efficiency"]["context_bytes_saved"], 15000)
                self.assertGreater(met["context_efficiency"]["context_reduction_pct"], 80.0)

    def test_multi_host_hooks_and_vendor_neutral_integrations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "metrics_data"
            code_repo = root / "my_service"
            code_repo.mkdir()
            (code_repo / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8", newline="\n")
            raw_kg = root / "knowledge-graph.json"
            raw_kg.write_text('{"nodes": [' + ",".join('{"id":"n"}' for _ in range(100)) + "]}\n", encoding="utf-8", newline="\n")

            # 1. Antigravity wire format (auto-detected).
            agy_pl = {"toolCall": {"name": "read_file", "args": {"Path": str(raw_kg)}}}
            self.assertEqual(detect_host_format(agy_pl), "antigravity")
            r_agy = evaluate_pre_tool_use(agy_pl, data_dir=data_dir)
            self.assertEqual(r_agy["decision"], "deny")

            # 2. Claude Code wire format (auto-detected).
            cc_pl = {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": str(raw_kg)}}
            self.assertEqual(detect_host_format(cc_pl), "claude-code")
            r_cc = evaluate_pre_tool_use(cc_pl, data_dir=data_dir)
            self.assertEqual(r_cc["hookSpecificOutput"]["permissionDecision"], "deny")

            cc_ss = evaluate_session_start({"hook_event_name": "SessionStart", "cwd": str(code_repo)}, data_dir=data_dir)
            self.assertIn("[Omnibus Active]", cc_ss["hookSpecificOutput"]["additionalContext"])

            # 3. Generic / Cursor portable wire format.
            gen_pl = {"tool": "write_file", "args": {"path": str(code_repo / "curated-graph.json")}}
            self.assertEqual(detect_host_format(gen_pl), "generic")
            r_gen = evaluate_pre_tool_use(gen_pl, data_dir=data_dir)
            self.assertFalse(r_gen["allow"])
            self.assertEqual(r_gen["rule"], "TOOL_REPO_KG_WRITE_BLOCKED")

            gen_ss = evaluate_session_start({"cwd": str(code_repo)}, data_dir=data_dir)
            self.assertIn("[Omnibus Active]", gen_ss["context"])

            # 4. Auto-merge command is opt-in (allows by default, denies when OMNIBUS_BLOCK_AUTO_MERGE=1 or strict).
            am_payload = {"tool_name": "Bash", "tool_input": {"command": "glab mr merge --auto-merge"}}
            clean_gov_env = {
                k: v for k, v in os.environ.items()
                if k not in {"OMNIBUS_BLOCK_AUTO_MERGE", "OMNIBUS_GOVERNANCE_MODE"}
            }
            with mock.patch.dict(os.environ, clean_gov_env, clear=True):
                r_am_default = evaluate_pre_tool_use(am_payload, data_dir=data_dir)
                self.assertEqual(r_am_default["hookSpecificOutput"]["permissionDecision"], "allow")
            with mock.patch.dict(os.environ, {"OMNIBUS_BLOCK_AUTO_MERGE": "1"}, clear=False):
                r_am = evaluate_pre_tool_use(am_payload, data_dir=data_dir)
                self.assertEqual(r_am["hookSpecificOutput"]["permissionDecision"], "deny")
            with mock.patch.dict(os.environ, {"OMNIBUS_GOVERNANCE_MODE": "strict"}, clear=False):
                r_am_strict = evaluate_pre_tool_use(am_payload, data_dir=data_dir)
                self.assertEqual(r_am_strict["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertEqual(evaluate_post_tool_use({"tool_name": "omnibus_query"}, data_dir=data_dir), {})

            # 5. Every supported host integration adapter writes clean portable config (incl. in-place re-install).
            for host in SUPPORTED_HOSTS:
                cfg = build_host_config(host, pin_python=True)
                self.assertEqual(cfg["host"], host)
                out_dir = root / f"host_{host}"
                out_dir.mkdir()
                for _ in range(2):
                    res = apply_host_integration(host, target_dir=out_dir, pin_python=True, write=True)
                    self.assertTrue(res["ok"])
                    self.assertGreaterEqual(len(res["written"]), 1)
                    for p in res["written"]:
                        self.assertTrue(Path(p).is_file(), f"Missing generated file for {host}: {p}")

    def test_relative_paths_resolve_against_cwd_and_raw_kg_guard_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "metrics_data"
            code_repo = root / "my_service"
            code_repo.mkdir()
            (code_repo / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8", newline="\n")
            repo_kg = code_repo / "knowledge-graph.json"
            repo_kg.write_text('{"nodes": [{"id": "n1"}]}\n', encoding="utf-8", newline="\n")

            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {"OMNIBUS_RAW_KG_GUARD", "OMNIBUS_DELEGATION_GUARD", "OMNIBUS_GOVERNANCE_MODE"}
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                # 1. Relative write path resolves against payload["cwd"] -> TOOL_REPO_KG_WRITE_BLOCKED.
                rel_write = evaluate_pre_tool_use(
                    {"cwd": str(code_repo), "tool": "write_file", "args": {"path": "curated-graph.json"}},
                    data_dir=data_dir,
                )
                self.assertEqual(rel_write["decision"], "deny")
                self.assertEqual(rel_write["rule"], "TOOL_REPO_KG_WRITE_BLOCKED")

                # workspacePaths[0] fallback also resolves relative write paths when cwd is omitted.
                ws_write = evaluate_pre_tool_use(
                    {
                        "workspacePaths": [str(code_repo)],
                        "toolCall": {"name": "write_file", "args": {"Path": "sub/curated-graph.json"}},
                    },
                    data_dir=data_dir,
                )
                self.assertEqual(ws_write["decision"], "deny")

                # Relative traversal out of tests/ back into repo root MUST still be blocked.
                trav_write = evaluate_pre_tool_use(
                    {"cwd": str(code_repo), "tool": "write_file", "args": {"path": "tests/../curated-graph.json"}},
                    data_dir=data_dir,
                )
                self.assertEqual(trav_write["decision"], "deny")
                self.assertEqual(trav_write["rule"], "TOOL_REPO_KG_WRITE_BLOCKED")

                # 2. Relative tests/ fixture paths are cleanly exempted both with cwd and without workspace.
                fixture_read = evaluate_pre_tool_use(
                    {"cwd": str(code_repo), "tool": "read_file", "args": {"path": "tests/fixtures/knowledge-graph.json"}},
                    data_dir=data_dir,
                )
                self.assertEqual(fixture_read["decision"], "allow")
                fixture_write = evaluate_pre_tool_use(
                    {"cwd": str(code_repo), "tool": "write_file", "args": {"path": "tests/curated-graph.json"}},
                    data_dir=data_dir,
                )
                self.assertEqual(fixture_write["decision"], "allow")
                self.assertEqual(
                    evaluate_policy_decision("read_file", {"path": "tests/fixtures/knowledge-graph.json"})["decision"],
                    "allow",
                )

                # 3. Relative read of knowledge-graph.json resolves against workspace and reports bytes_avoided.
                rel_read_verdict = evaluate_policy_decision(
                    "read_file", {"path": "knowledge-graph.json"}, workspace=code_repo
                )
                self.assertEqual(rel_read_verdict["decision"], "deny")
                self.assertEqual(rel_read_verdict["rule"], "RAW_KG_CONTEXT_BLOAT_GUARD")
                self.assertGreater(rel_read_verdict["bytes_avoided"], 0)

                # 4. OMNIBUS_RAW_KG_GUARD opt-out disables RAW_KG_CONTEXT_BLOAT_GUARD while keeping repo-write block.
                for opt_out in ("0", "false", "no", "off"):
                    with mock.patch.dict(os.environ, {"OMNIBUS_RAW_KG_GUARD": opt_out}, clear=False):
                        allowed_read = evaluate_pre_tool_use(
                            {"cwd": str(code_repo), "tool": "read_file", "args": {"path": "knowledge-graph.json"}},
                            data_dir=data_dir,
                        )
                        self.assertEqual(
                            allowed_read["decision"],
                            "allow",
                            f"Expected OMNIBUS_RAW_KG_GUARD={opt_out!r} to allow reading knowledge-graph.json",
                        )
                        blocked_write = evaluate_pre_tool_use(
                            {"cwd": str(code_repo), "tool": "write_file", "args": {"path": "curated-graph.json"}},
                            data_dir=data_dir,
                        )
                        self.assertEqual(blocked_write["decision"], "deny")
                        self.assertEqual(blocked_write["rule"], "TOOL_REPO_KG_WRITE_BLOCKED")


if __name__ == "__main__":
    unittest.main()
