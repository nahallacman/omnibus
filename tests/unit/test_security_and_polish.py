# SPDX-License-Identifier: Apache-2.0
"""Security hardening (CRIT-01/02, HIGH-01..05) and v2.0.0 polish regression tests."""

from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
import inspect
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import tomllib
from typing import Any, Iterator
import unittest
from unittest.mock import patch

import omnibus_engine
from omnibus_engine.cli.cmd_integrations import (
    _resolve_hook_command,
    apply_host_integration,
    build_host_config,
    run_doctor,
    uninstall_host_integration,
)
from omnibus_engine.cli.main import main as cli_main
from omnibus_engine.harvesters.registry import HarvesterRegistry, load_harvester_pipeline
from omnibus_engine.harvesters.sources import register_source, resolve_sources_file
from omnibus_engine.harvesters.vault_browser import (
    browse_vault_directory,
    preview_vault_markdown,
    remember_obsidian_vault,
)
from omnibus_engine.kg.central_mode import CentralModeSettings, load_central_graph_view
from omnibus_engine.kg.curator import query_unified_knowledge, traverse_relations
from omnibus_engine.mcp import hooks as hooks_mod
from omnibus_engine.mcp.ask_tools import handle_omnibus_ask
from omnibus_engine.mcp.delegation_guard import (
    classify_user_turn,
    is_subagent_session,
    load_delegation_policy,
)
from omnibus_engine.mcp.server import OmnibusMCPServer
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store import factory as store_factory

REPO_ROOT = Path(__file__).resolve().parents[2]
APP_HTML_PATH = REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "assets" / "omnibus-app.html"


@contextmanager
def _isolated_omnibus_env(root: Path, extra: dict[str, str] | None = None) -> Iterator[dict[str, Path]]:
    """Point all Omnibus state/tier/data paths into a clean temporary directory."""
    home = root / "omnibus_home"
    data = root / "omnibus_data"
    tiers = home / "tiers"
    home.mkdir(parents=True, exist_ok=True)
    data.mkdir(parents=True, exist_ok=True)
    tiers.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    os.chmod(data, 0o700)

    env_updates: dict[str, str] = {
        "OMNIBUS_HOME": str(home),
        "OMNIBUS_DATA_DIR": str(data),
        "OMNIBUS_TIERS_DIR": str(tiers),
        "OMNIBUS_CENTRAL_URL": "local",
    }
    if extra:
        env_updates.update(extra)

    cleared_keys = (
        "OMNIBUS_COMPANY_KG_FILE",
        "OMNIBUS_GROUP_KG_FILE",
        "OMNIBUS_PERSONAL_KG_FILE",
        "OMNIBUS_SOURCES_FILE",
        "OMNIBUS_MCP_CLEARANCE",
        "OMNIBUS_MCP_CLEARANCE_RANK",
        "OMNIBUS_CLEARANCE",
        "OMNIBUS_CLEARANCE_RANK",
        "OMNIBUS_MCP_CLEARANCE_COMPARTMENTS",
        "OMNIBUS_CLEARANCE_COMPARTMENTS",
        "OMNIBUS_MCP_LEASE",
        "OMNIBUS_ACCESS_LEASE",
        "OMNIBUS_LEASE_SIGNING_KEY",
        "OMNIBUS_MCP_CLOUD_HOST",
        "OMNIBUS_DELEGATION_ROLE",
        "OMNIBUS_PLUGIN_DIR",
    )
    saved = {k: os.environ.get(k) for k in set(cleared_keys) | set(env_updates.keys())}
    try:
        for k in cleared_keys:
            os.environ.pop(k, None)
        for k, v in env_updates.items():
            os.environ[k] = v
        yield {"home": home, "data": data, "tiers": tiers}
    finally:
        for k, old in saved.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old


def _write_tier_doc(path: Path, tier: str, nodes: list[dict[str, Any]], edges: list[dict[str, Any]] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema_version": "2.0.0",
        "tier": tier,
        "nodes": nodes,
        "edges": edges or [],
        "observations": [],
    }
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def _make_sample_vault(vault_dir: Path) -> dict[str, Path]:
    (vault_dir / ".obsidian").mkdir(parents=True, exist_ok=True)
    pub = vault_dir / "public-guide.md"
    pub.write_text(
        "---\ntitle: Public Guide\nmls_rank: 0\n---\n# Public Guide\nSafe public runbook.\n",
        encoding="utf-8",
    )
    internal = vault_dir / "internal-ops.md"
    internal.write_text(
        "---\ntitle: Internal Ops\nmls_rank: 10\n---\n# Internal Ops\nInternal rank 10 note.\n",
        encoding="utf-8",
    )
    conf = vault_dir / "confidential-plan.md"
    conf.write_text(
        "---\ntitle: Confidential Plan\nmls_rank: 20\n---\n# Confidential Plan\nRank 20 secret plan.\n",
        encoding="utf-8",
    )
    return {"public": pub, "internal": internal, "confidential": conf}


def _mcp_tool_call(server: OmnibusMCPServer, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments or {}},
    })
    assert resp is not None
    return resp["result"]


class TestCrit01FailClosedAndCloudClamp(unittest.TestCase):
    """CRIT-01: clearance=None fails closed to rank 0 and cloud hosts clamp < 20."""

    def _seed_mls_graph(self, root: Path) -> dict[str, Path]:
        nodes = [
            {
                "id": "svc-public",
                "label": "Public Gateway",
                "kind": "service",
                "tier": "personal",
                "summary": "Public rank 0 service for gateway routing.",
                "security_label": {"rank": 0, "compartments": []},
            },
            {
                "id": "svc-internal",
                "label": "Internal Billing",
                "kind": "service",
                "tier": "personal",
                "summary": "Internal rank 10 billing service for gateway routing.",
                "security_label": {"rank": 10, "compartments": []},
            },
            {
                "id": "svc-confidential",
                "label": "Confidential Vault",
                "kind": "service",
                "tier": "personal",
                "summary": "Confidential rank 20 vault service for gateway routing.",
                "security_label": {"rank": 20, "compartments": []},
            },
            {
                "id": "svc-secret",
                "label": "Secret Enclave",
                "kind": "service",
                "tier": "personal",
                "summary": "Secret rank 40 enclave service for gateway routing.",
                "security_label": {"rank": 40, "compartments": []},
            },
        ]
        edges = [
            {"source": "svc-public", "target": "svc-internal", "relation": "calls", "tier": "personal"},
            {"source": "svc-public", "target": "svc-confidential", "relation": "calls", "tier": "personal"},
            {"source": "svc-internal", "target": "svc-secret", "relation": "calls", "tier": "personal"},
        ]
        personal_path = _write_tier_doc(root / "personal-kg.json", "personal", nodes, edges)
        company_path = _write_tier_doc(root / "company-kg.json", "company", [])
        group_path = _write_tier_doc(root / "group-kg.json", "group", [])
        return {"company": company_path, "group": group_path, "personal": personal_path}

    def test_clearance_none_fails_closed_to_rank_zero_across_read_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-crit01-none-") as td:
            root = Path(td)
            tier_paths = self._seed_mls_graph(root)
            vault_dir = root / "vault"
            notes = _make_sample_vault(vault_dir)

            with _isolated_omnibus_env(
                root,
                extra={
                    "OMNIBUS_PERSONAL_KG_FILE": str(tier_paths["personal"]),
                    "OMNIBUS_GROUP_KG_FILE": str(tier_paths["group"]),
                    "OMNIBUS_COMPANY_KG_FILE": str(tier_paths["company"]),
                },
            ) as paths:
                q_res = query_unified_knowledge("", tier_paths=tier_paths, home=paths["home"], clearance=None)
                q_ids = {n["id"] for n in q_res["matched_nodes"]}
                self.assertEqual(q_ids, {"svc-public"})

                ask_res = handle_omnibus_ask({"question": "What services handle gateway routing?"}, clearance=None)
                ask_ids = {n["id"] for n in ask_res["matched_nodes"]}
                self.assertIn("svc-public", ask_ids)
                self.assertTrue(ask_ids.isdisjoint({"svc-internal", "svc-confidential", "svc-secret"}))

                rel_res = traverse_relations("svc-public", tier_paths=tier_paths, home=paths["home"], clearance=None)
                self.assertTrue(rel_res["found"])
                self.assertEqual(rel_res["total_related_nodes"], 0)

                remember_obsidian_vault(vault_dir, home=paths["home"])
                b_res = browse_vault_directory(vault_dir, home=paths["home"], user_home=root, clearance=None)
                listed = {item["name"] for item in b_res["markdown_files"]}
                self.assertEqual(listed, {"public-guide.md"})

                prev_pub = preview_vault_markdown(notes["public"], home=paths["home"], user_home=root, clearance=None)
                self.assertTrue(prev_pub["ok"])
                with self.assertRaisesRegex(PermissionError, "MLS_CLEARANCE_DENIED"):
                    preview_vault_markdown(notes["internal"], home=paths["home"], user_home=root, clearance=None)
                with self.assertRaisesRegex(PermissionError, "MLS_CLEARANCE_DENIED"):
                    preview_vault_markdown(notes["confidential"], home=paths["home"], user_home=root, clearance=None)

    def test_cloud_mcp_server_clamps_clearance_below_rank_20(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-crit01-cloud-") as td:
            root = Path(td)
            tier_paths = self._seed_mls_graph(root)
            vault_dir = root / "vault"
            notes = _make_sample_vault(vault_dir)

            with _isolated_omnibus_env(
                root,
                extra={
                    "OMNIBUS_PERSONAL_KG_FILE": str(tier_paths["personal"]),
                    "OMNIBUS_GROUP_KG_FILE": str(tier_paths["group"]),
                    "OMNIBUS_COMPANY_KG_FILE": str(tier_paths["company"]),
                    "OMNIBUS_MCP_CLEARANCE": "secret",
                },
            ) as paths:
                remember_obsidian_vault(vault_dir, home=paths["home"])
                srv = OmnibusMCPServer(data_dir=paths["data"], is_cloud_host=True)
                self.assertLess(srv.clearance.rank, 20)
                self.assertEqual(srv.clearance.rank, 19)

                q_out = _mcp_tool_call(srv, "omnibus_query", {"query": "", "limit": 20})
                self.assertFalse(q_out["isError"])
                q_ids = {n["id"] for n in q_out["structuredContent"]["matched_nodes"]}
                self.assertEqual(q_ids, {"svc-public", "svc-internal"})

                ask_out = _mcp_tool_call(srv, "omnibus_ask", {"question": "Which services handle gateway routing?"})
                self.assertFalse(ask_out["isError"])
                ask_ids = {n["id"] for n in ask_out["structuredContent"]["matched_nodes"]}
                self.assertTrue(ask_ids.isdisjoint({"svc-confidential", "svc-secret"}))

                rel_out = _mcp_tool_call(srv, "omnibus_relations", {"node": "svc-public", "depth": 2})
                self.assertFalse(rel_out["isError"])
                rel_ids = {
                    item["id"]
                    for hop_items in (rel_out["structuredContent"].get("hops") or {}).values()
                    for item in hop_items
                }
                self.assertEqual(rel_ids, {"svc-internal"})

                browse_out = _mcp_tool_call(srv, "omnibus_browse_vault", {"action": "browse", "path": str(vault_dir)})
                self.assertFalse(browse_out["isError"])
                listed = {f["name"] for f in browse_out["structuredContent"]["markdown_files"]}
                self.assertEqual(listed, {"public-guide.md", "internal-ops.md"})

                prev_int = _mcp_tool_call(srv, "omnibus_browse_vault", {"action": "preview", "path": str(notes["internal"])})
                self.assertFalse(prev_int["isError"])

                prev_conf = _mcp_tool_call(srv, "omnibus_browse_vault", {"action": "preview", "path": str(notes["confidential"])})
                self.assertTrue(prev_conf["isError"])
                self.assertIn("MLS_CLEARANCE_DENIED", prev_conf["structuredContent"]["error"])

    def test_load_central_graph_view_cloud_host_strips_rank_20_and_above(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-crit01-central-") as td:
            root = Path(td)
            cfg = CentralModeSettings(
                url="https://central.example.test",
                cache_dir=root / "cache",
                machine_id="test-host",
                home=root / "home",
            )
            fake_cached = {
                "nodes": {
                    "n-pub": {"label": "Public", "security_label": {"rank": 0, "compartments": []}},
                    "n-int": {"label": "Internal", "security_label": {"rank": 19, "compartments": []}},
                    "n-conf": {"label": "Confidential", "security_label": {"rank": 20, "compartments": []}},
                    "n-sec": {"label": "Secret", "security_label": {"rank": 40, "compartments": []}},
                },
                "edges": [
                    {"source": "n-pub", "target": "n-int", "relation": "links"},
                    {"source": "n-pub", "target": "n-conf", "relation": "links"},
                    {"source": "n-int", "target": "n-sec", "relation": "links"},
                ],
            }
            with (
                patch("omnibus_engine.kg.central_mode.resolve_local_cache_key", return_value=b"k" * 32),
                patch("omnibus_engine.api.central_sync.load_aead_local_cache", return_value=fake_cached),
            ):
                view = load_central_graph_view(cfg, include_live=False, is_cloud_host=True)
            self.assertEqual(set(view["nodes"].keys()), {"n-pub", "n-int"})
            self.assertEqual(len(view["edges"]), 1)
            self.assertEqual(view["edges"][0]["target"], "n-int")


class TestCrit02MCPWriteBoundary(unittest.TestCase):
    """CRIT-02: MCP write boundaries for queue, shared tiers, and sources."""

    def test_mcp_queue_rejects_approve_reject_clear_and_direct(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-crit02-queue-") as td:
            root = Path(td)
            with _isolated_omnibus_env(root) as paths:
                srv = OmnibusMCPServer(data_dir=paths["data"])

                enq = _mcp_tool_call(srv, "omnibus_queue", {
                    "action": "enqueue",
                    "operation": "add-node",
                    "payload": {"id": "svc-candidate", "label": "Candidate", "tier": "company"},
                    "rationale": "Proposal for CLI review",
                })
                self.assertFalse(enq["isError"])
                self.assertTrue(enq["structuredContent"]["ok"])
                qid = enq["structuredContent"]["queue_id"]

                lst = _mcp_tool_call(srv, "omnibus_queue", {"action": "list"})
                self.assertFalse(lst["isError"])
                self.assertEqual(lst["structuredContent"]["pending_count"], 1)

                for bad_action in ("approve", "reject", "clear"):
                    res = _mcp_tool_call(srv, "omnibus_queue", {"action": bad_action, "queue_id": qid})
                    self.assertTrue(res["isError"], f"Expected {bad_action} to be rejected")
                    self.assertIn("MCP_QUEUE_ACTION_DENIED", res["structuredContent"]["error"])

                direct_res = _mcp_tool_call(srv, "omnibus_queue", {
                    "action": "enqueue",
                    "operation": "add-node",
                    "payload": {"id": "svc-x", "tier": "personal"},
                    "direct": True,
                })
                self.assertTrue(direct_res["isError"])
                self.assertIn("MCP_DIRECT_WRITE_DENIED", direct_res["structuredContent"]["error"])

    def test_mcp_write_tools_reject_group_and_company_allow_personal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-crit02-tiers-") as td:
            root = Path(td)
            with _isolated_omnibus_env(root) as paths:
                srv = OmnibusMCPServer(data_dir=paths["data"])

                for tier in ("group", "company"):
                    r_node = _mcp_tool_call(srv, "omnibus_add_node", {"id": "n1", "label": "N1", "tier": tier})
                    self.assertTrue(r_node["isError"])
                    self.assertIn("MCP_SHARED_TIER_WRITE_DENIED", r_node["structuredContent"]["error"])

                    r_edge = _mcp_tool_call(srv, "omnibus_add_edge", {"source": "n1", "target": "n2", "tier": tier})
                    self.assertTrue(r_edge["isError"])
                    self.assertIn("MCP_SHARED_TIER_WRITE_DENIED", r_edge["structuredContent"]["error"])

                    r_obs = _mcp_tool_call(srv, "omnibus_observe", {
                        "subject": "n1", "symptom": "high latency", "resolution": "restart", "tier": tier,
                    })
                    self.assertTrue(r_obs["isError"])
                    self.assertIn("MCP_SHARED_TIER_WRITE_DENIED", r_obs["structuredContent"]["error"])

                ok_node = _mcp_tool_call(srv, "omnibus_add_node", {"id": "n1", "label": "Personal Node", "tier": "personal"})
                self.assertFalse(ok_node["isError"])
                ok_edge = _mcp_tool_call(srv, "omnibus_add_edge", {"source": "n1", "target": "n2", "tier": "personal"})
                self.assertFalse(ok_edge["isError"])
                ok_obs = _mcp_tool_call(srv, "omnibus_observe", {
                    "subject": "n1", "symptom": "timeout", "resolution": "tuned pool", "tier": "personal",
                })
                self.assertFalse(ok_obs["isError"])

    def test_mcp_sources_rejects_mutations_allows_readonly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-crit02-src-") as td:
            root = Path(td)
            with _isolated_omnibus_env(root) as paths:
                srv = OmnibusMCPServer(data_dir=paths["data"])

                for mut in ("add", "remove", "sync"):
                    res = _mcp_tool_call(srv, "omnibus_sources", {"action": mut, "id": "demo"})
                    self.assertTrue(res["isError"], f"Expected sources {mut} to be rejected")
                    self.assertIn("MCP_SOURCES_MUTATION_DENIED", res["structuredContent"]["error"])

                for ro in ("list", "types", "status"):
                    res = _mcp_tool_call(srv, "omnibus_sources", {"action": ro})
                    self.assertFalse(res["isError"], f"Expected sources {ro} to succeed")
                    self.assertTrue(res["structuredContent"]["ok"])


class TestHigh01To05SecurityGuards(unittest.TestCase):
    """HIGH-01 through HIGH-05 security controls."""

    def test_high01_malformed_hook_json_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-high01-") as td:
            tmp_dir = Path(td)
            for bad_stdin in ("{not-valid-json", "[1, 2, 3]", "x" * (hooks_mod._MAX_STDIN_BYTES + 10)):
                out_buf = io.StringIO()
                with patch.object(sys, "stdin", io.StringIO(bad_stdin)), redirect_stdout(out_buf):
                    rc = hooks_mod.main(["pre-tool-use", "--format", "generic", "--data-dir", str(tmp_dir)])
                parsed = json.loads(out_buf.getvalue().strip())
                self.assertTrue(rc != 0 or parsed.get("decision") == "deny")
                self.assertEqual(parsed.get("decision"), "deny")
                self.assertFalse(parsed.get("allow"))
                self.assertEqual(parsed.get("rule"), "MALFORMED_HOOK_PAYLOAD")

    def test_high02_symlink_traversal_and_exec_boundaries_denied(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-high02-") as td:
            tmp_dir = Path(td)
            kg_file = tmp_dir / "external" / "curated-graph.json"
            kg_file.parent.mkdir(parents=True, exist_ok=True)
            kg_file.write_text('{"nodes": []}\n', encoding="utf-8")
            link_path = tmp_dir / "innocent-notes.txt"
            link_path.symlink_to(kg_file)

            with _isolated_omnibus_env(tmp_dir) as paths:
                v_sym = hooks_mod.evaluate_pre_tool_use(
                    {"tool": "read_file", "args": {"Path": str(link_path)}},
                    data_dir=paths["data"],
                    host_format="generic",
                )
                self.assertEqual(v_sym["decision"], "deny")
                self.assertEqual(v_sym["rule"], "RAW_KG_CONTEXT_BLOAT_GUARD")

                v_cmd_kg = hooks_mod.evaluate_pre_tool_use(
                    {"tool": "run_command", "args": {"CommandLine": f"cat {kg_file}"}},
                    data_dir=paths["data"],
                    host_format="generic",
                )
                self.assertEqual(v_cmd_kg["decision"], "deny")
                self.assertEqual(v_cmd_kg["rule"], "RAW_KG_CONTEXT_BLOAT_GUARD")

                v_helm = hooks_mod.evaluate_pre_tool_use(
                    {"tool": "run_command", "args": {"CommandLine": "helm install myrel ./chart"}},
                    data_dir=paths["data"],
                    host_format="generic",
                )
                self.assertEqual(v_helm["decision"], "deny")
                self.assertEqual(v_helm["rule"], "HARNESS_BOUNDARY_DENIED")

                v_k8s = hooks_mod.evaluate_pre_tool_use(
                    {"tool": "run_command", "args": {"CommandLine": "kubectl get sec -A"}},
                    data_dir=paths["data"],
                    host_format="generic",
                )
                self.assertEqual(v_k8s["decision"], "deny")
                self.assertEqual(v_k8s["rule"], "HARNESS_BOUNDARY_DENIED")

    def test_high03_vault_root_confinement_requires_explicit_registration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-high03-") as td:
            root = Path(td)
            vault_dir = root / "my-vault"
            notes = _make_sample_vault(vault_dir)

            with _isolated_omnibus_env(root) as paths:
                with self.assertRaises(PermissionError):
                    browse_vault_directory(Path.home(), home=paths["home"], user_home=root, clearance=SecurityLabel(0))
                with self.assertRaises(PermissionError):
                    browse_vault_directory(vault_dir, home=paths["home"], user_home=root, clearance=SecurityLabel(0))
                with self.assertRaises(PermissionError):
                    preview_vault_markdown(notes["public"], home=paths["home"], user_home=root, clearance=SecurityLabel(0))

                srv = OmnibusMCPServer(data_dir=paths["data"])
                unreg = _mcp_tool_call(srv, "omnibus_harvest_obsidian", {"vault": str(vault_dir)})
                self.assertTrue(unreg["isError"])
                self.assertIn("MCP_VAULT_NOT_REGISTERED", unreg["structuredContent"]["error"])

                remember_obsidian_vault(vault_dir, home=paths["home"])
                b_ok = browse_vault_directory(vault_dir, home=paths["home"], user_home=root, clearance=SecurityLabel(0))
                self.assertTrue(b_ok["ok"])
                p_ok = preview_vault_markdown(notes["public"], home=paths["home"], user_home=root, clearance=SecurityLabel(0))
                self.assertTrue(p_ok["ok"])
                h_ok = _mcp_tool_call(srv, "omnibus_harvest_obsidian", {"vault": str(vault_dir)})
                self.assertFalse(h_ok["isError"])
                self.assertTrue(h_ok["structuredContent"]["ok"])

    def test_high04_nested_list_dlp_secret_rejected_and_sources_0600(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-high04-") as td:
            root = Path(td)
            docs_dir = root / "docs"
            docs_dir.mkdir(parents=True, exist_ok=True)
            fake_pat = "glpat-" + ("a" * 24)

            with _isolated_omnibus_env(root) as paths:
                with self.assertRaisesRegex(ValueError, "SOURCE_SECRET_REJECTED"):
                    register_source(
                        source_id="bad-nested-src",
                        source_type="markdown_docs",
                        config={"path": str(docs_dir), "nested": [["ok", {"items": [f"prefix {fake_pat}"]}]]},
                        home=paths["home"],
                    )

                res = register_source(
                    source_id="clean-docs",
                    source_type="markdown_docs",
                    config={"path": str(docs_dir), "token_env": "MY_DOCS_TOKEN"},
                    home=paths["home"],
                )
                self.assertTrue(res["ok"])
                src_file = resolve_sources_file(home=paths["home"])
                self.assertTrue(src_file.is_file())
                mode = stat.S_IMODE(os.stat(src_file).st_mode)
                self.assertEqual(mode, 0o600)

    def test_high05_pin_python_shlex_quote_merge_and_entry_points_default(self) -> None:
        cfg_vscode = build_host_config("vscode")
        self.assertEqual(cfg_vscode["payload"]["servers"]["omnibus"]["command"], sys.executable)

        with patch("omnibus_engine.cli.cmd_integrations._validated_python_executable", return_value="/opt/my python/bin/python3"):
            hook_cmd = _resolve_hook_command("pre-tool-use", host_format="antigravity")
        self.assertTrue(hook_cmd.startswith("'/opt/my python/bin/python3' -m omnibus_engine.mcp.hooks"))

        with tempfile.TemporaryDirectory(prefix="omnibus-high05-") as td:
            ws = Path(td)
            vscode_cfg = ws / ".vscode" / "mcp.json"
            vscode_cfg.parent.mkdir(parents=True, exist_ok=True)
            vscode_cfg.write_text(json.dumps({"servers": {"other-server": {"command": "other"}}}), encoding="utf-8")

            apply_host_integration("vscode", target_dir=ws)
            merged = json.loads(vscode_cfg.read_text(encoding="utf-8"))
            self.assertIn("other-server", merged["servers"])
            self.assertIn("omnibus", merged["servers"])

        sig = inspect.signature(load_harvester_pipeline)
        self.assertIs(sig.parameters["include_entry_points"].default, False)
        with patch.object(HarvesterRegistry, "load_entry_points") as mock_ep:
            load_harvester_pipeline(include_connectors=False)
            mock_ep.assert_not_called()


class TestPolishUsageParityAndPluginDir(unittest.TestCase):
    """v2.0.0 polish: delegation guard, doctor --security, uninstall, HTML, usage, version parity, resolve_plugin_dir."""

    def test_delegation_guard_defaults_off_subagent_detection_and_inline_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-polish-del-") as td:
            root = Path(td)
            ws = root / "workspace"
            ws.mkdir(parents=True, exist_ok=True)
            with _isolated_omnibus_env(root):
                pol = load_delegation_policy(ws)
                self.assertFalse(pol["enabled"])
                self.assertEqual(pol["mode"], "off")

                sub_transcript = root / "subagent.jsonl"
                sub_transcript.write_text(
                    json.dumps({"type": "SYSTEM_MESSAGE", "content": "[Omnibus Active] Tiers: personal"}) + "\n"
                    + json.dumps({"type": "SYSTEM_MESSAGE", "content": "[Message] timestamp=2026-01-01 sender=parent-1 content=Run audit"}) + "\n",
                    encoding="utf-8",
                )
                self.assertTrue(is_subagent_session({"transcriptPath": str(sub_transcript)}))

                human_transcript = root / "human.jsonl"
                human_transcript.write_text(
                    json.dumps({"type": "SYSTEM_MESSAGE", "content": "[Omnibus Active] Tiers: personal"}) + "\n"
                    + json.dumps({"source": "USER", "type": "USER_INPUT", "content": "Review the failing build"}) + "\n",
                    encoding="utf-8",
                )
                self.assertFalse(is_subagent_session({"transcriptPath": str(human_transcript)}))

                envelope_prompt = (
                    "[Message] timestamp=2026-01-01 sender=user\n"
                    "content=Spin off a parallel subagent to patch this\n"
                    "actually do it inline on this turn."
                )
                cls = classify_user_turn(envelope_prompt, policy={"allow_inline_override_phrases": ("do it inline",)})
                self.assertTrue(cls["inline_override"])
                self.assertFalse(cls["delegation_required"])

    def test_doctor_security_returns_ok_and_cli_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-polish-doc-") as td:
            root = Path(td)
            with _isolated_omnibus_env(root) as paths:
                report = run_doctor(security=True, data_dir=paths["data"])
                self.assertTrue(report["ok"], f"Doctor failed: {report}")
                by_name = {c["name"]: c for c in report["checks"]}
                for sec_name in ("security_cloud_clamp", "security_mcp_write_boundary", "security_zero_egress"):
                    self.assertIn(sec_name, by_name)
                    self.assertTrue(by_name[sec_name]["ok"], f"Check {sec_name} failed: {by_name[sec_name]}")

                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["doctor", "--security", "--data-dir", str(paths["data"])])
                self.assertEqual(rc, 0)
                cli_report = json.loads(buf.getvalue())
                self.assertTrue(cli_report["ok"])

    def test_uninstall_preserves_sibling_mcp_hooks_and_codex_sections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-polish-uninst-") as td:
            ws = Path(td)

            # VS Code
            vscode_file = ws / ".vscode" / "mcp.json"
            vscode_file.parent.mkdir(parents=True, exist_ok=True)
            vscode_file.write_text(json.dumps({"servers": {"other-server": {"command": "node"}}}), encoding="utf-8")
            apply_host_integration("vscode", target_dir=ws)
            uninstall_host_integration("vscode", target_dir=ws)
            vs_after = json.loads(vscode_file.read_text(encoding="utf-8"))
            self.assertIn("other-server", vs_after["servers"])
            self.assertNotIn("omnibus", vs_after["servers"])

            # Cursor
            cursor_file = ws / ".cursor" / "mcp.json"
            cursor_file.parent.mkdir(parents=True, exist_ok=True)
            cursor_file.write_text(json.dumps({"mcpServers": {"other-server": {"command": "node"}}}), encoding="utf-8")
            apply_host_integration("cursor", target_dir=ws)
            uninstall_host_integration("cursor", target_dir=ws)
            cu_after = json.loads(cursor_file.read_text(encoding="utf-8"))
            self.assertIn("other-server", cu_after["mcpServers"])
            self.assertNotIn("omnibus", cu_after["mcpServers"])

            # Claude Code (.mcp.json + .claude/settings.local.json)
            cc_mcp = ws / ".mcp.json"
            cc_mcp.write_text(json.dumps({"mcpServers": {"other-server": {"command": "uvx"}}}), encoding="utf-8")
            cc_hooks = ws / ".claude" / "settings.local.json"
            cc_hooks.parent.mkdir(parents=True, exist_ok=True)
            cc_hooks.write_text(
                json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "custom-guard"}]}]}}),
                encoding="utf-8",
            )
            apply_host_integration("claude-code", target_dir=ws)
            uninstall_host_integration("claude-code", target_dir=ws)
            cc_mcp_after = json.loads(cc_mcp.read_text(encoding="utf-8"))
            self.assertIn("other-server", cc_mcp_after["mcpServers"])
            self.assertNotIn("omnibus", cc_mcp_after["mcpServers"])
            cc_hooks_after = json.loads(cc_hooks.read_text(encoding="utf-8"))
            self.assertEqual(len(cc_hooks_after["hooks"]["PreToolUse"]), 1)
            self.assertEqual(cc_hooks_after["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "custom-guard")

            # Codex config.toml
            codex_dir = ws / "codex"
            codex_dir.mkdir(parents=True, exist_ok=True)
            codex_toml = codex_dir / "config.toml"
            codex_toml.write_text('[mcp_servers.other]\ncommand = "other-bin"\nargs = []\n', encoding="utf-8")
            apply_host_integration("codex", target_dir=codex_dir)
            uninstall_host_integration("codex", target_dir=codex_dir)
            toml_after = codex_toml.read_text(encoding="utf-8")
            self.assertIn("[mcp_servers.other]", toml_after)
            self.assertNotIn("[mcp_servers.omnibus]", toml_after)

    def test_webview_html_tab_preserve_error_badge_and_zero_external_urls(self) -> None:
        html = APP_HTML_PATH.read_text(encoding="utf-8")
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIn("let activeTab =", html)
        self.assertIn("switchTab(activeTab)", html)
        self.assertIn("{ tab: activeTab }", html)
        self.assertIn(".badge.error", html)
        self.assertIn('"badge error"', html)

    def test_usage_annotate_and_report_external_data_dir_and_deterministic_outputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-polish-usage-") as td:
            root = Path(td)
            tasks_json = root / "tasks.json"
            tasks_json.write_text(
                json.dumps({
                    "tasks": [{
                        "id": "TASK-101",
                        "project": "demo-app",
                        "title": "Harden security checks",
                        "status": "done",
                        "priority": "P1",
                        "dispatch_tier": "T1",
                        "locked_scope": "src/a.py",
                        "updated_at": "2026-04-10T12:00:00Z",
                    }],
                }),
                encoding="utf-8",
            )
            empty_agy = root / "agy"
            empty_omp = root / "omp"
            empty_gem = root / "gem"
            empty_agy.mkdir()
            empty_omp.mkdir()
            empty_gem.mkdir()

            with _isolated_omnibus_env(root) as paths:
                ann_buf = io.StringIO()
                with redirect_stdout(ann_buf):
                    rc_ann = cli_main([
                        "usage", "annotate",
                        "--task-id", "TASK-101",
                        "--complexity-rating", "High",
                        "--category", "security",
                        "--notes", "Security hardening",
                    ])
                self.assertEqual(rc_ann, 0)
                ann_path = paths["data"] / "usage_annotations.jsonl"
                self.assertTrue(ann_path.is_file())
                self.assertFalse(ann_path.resolve().is_relative_to(REPO_ROOT.resolve()))

                rep_buf = io.StringIO()
                with redirect_stdout(rep_buf):
                    rc_rep = cli_main([
                        "usage", "report",
                        "--start-date", "2026-04-08",
                        "--end-date", "2026-04-12",
                        "--tasks-json", str(tasks_json),
                        "--agy-dir", str(empty_agy),
                        "--omp-dir", str(empty_omp),
                        "--gemini-dir", str(empty_gem),
                    ])
                self.assertEqual(rc_rep, 0)
                reports_dir = paths["data"] / "reports"
                json_out = reports_dir / "weekly_token_complexity.json"
                md_out = reports_dir / "weekly_token_complexity_report_draft.md"
                csv_out = reports_dir / "weekly_token_complexity.csv"
                self.assertTrue(json_out.is_file())
                self.assertTrue(md_out.is_file())
                self.assertTrue(csv_out.is_file())
                self.assertFalse(reports_dir.resolve().is_relative_to(REPO_ROOT.resolve()))

                rep_doc = json.loads(json_out.read_text(encoding="utf-8"))
                self.assertTrue(rep_doc["reconciliation"]["exact_match"])
                self.assertEqual(len(rep_doc["tasks"]), 1)
                self.assertEqual(rep_doc["tasks"][0]["complexity_source"], "annotation")
                self.assertEqual(rep_doc["tasks"][0]["complexity_band"], "High")

                md_text = md_out.read_text(encoding="utf-8")
                self.assertIn("Deterministic 0-Token Report", md_text)
                self.assertIn("EXACT MATCH", md_text)

    def test_version_parity_across_manifests_module_and_html(self) -> None:
        pyproject_ver = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        plugin_ver = json.loads((REPO_ROOT / "plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
        module_ver = omnibus_engine.__version__
        html = APP_HTML_PATH.read_text(encoding="utf-8")
        m = re.search(r"""appInfo\s*:\s*\{[^}]*\bversion\s*:\s*["']([^"']+)["']""", html)
        self.assertIsNotNone(m)
        html_ver = m.group(1) if m else ""
        self.assertEqual(pyproject_ver, "2.0.0")
        self.assertEqual(plugin_ver, "2.0.0")
        self.assertEqual(module_ver, "2.0.0")
        self.assertEqual(html_ver, "2.0.0")

    def test_resolve_plugin_dir_env_override_and_fallback_without_root_plugin(self) -> None:
        from omnibus_engine.store.factory import resolve_plugin_dir

        with tempfile.TemporaryDirectory(prefix="omnibus-plugin-dir-") as td:
            root = Path(td)
            custom_plugin = root / "custom-plugin"
            custom_plugin.mkdir(parents=True, exist_ok=True)
            (custom_plugin / "plugin.json").write_text('{"name": "omnibus", "version": "2.0.0"}\n', encoding="utf-8")
            empty_root = root / "wheel-install-root"
            empty_root.mkdir(parents=True, exist_ok=True)

            with _isolated_omnibus_env(root, extra={"OMNIBUS_PLUGIN_DIR": str(custom_plugin)}):
                self.assertEqual(resolve_plugin_dir().resolve(), custom_plugin.resolve())

            with _isolated_omnibus_env(root), patch.object(store_factory, "OMNIBUS_ROOT", empty_root):
                resolved = resolve_plugin_dir()
                self.assertTrue((resolved / "plugin.json").is_file(), f"Expected plugin.json in {resolved}")


if __name__ == "__main__":
    unittest.main()
