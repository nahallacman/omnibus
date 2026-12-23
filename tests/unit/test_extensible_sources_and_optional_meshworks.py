# SPDX-License-Identifier: Apache-2.0
"""Tests for extensible multi-source harvesters, 4-layer Git repos, corpus savings, and optional Meshworks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from omnibus_engine.harvesters.git_layers import (
    harvest_four_layer_git_repos,
    harvest_git_repository,
)
from omnibus_engine.harvesters.markdown_docs import harvest_markdown_directory
from omnibus_engine.harvesters.registry import (
    HarvestContext,
    HarvesterPlugin,
    HarvesterRegistry,
    HarvestResult,
    load_harvester_pipeline,
)
from omnibus_engine.harvesters.sources import (
    list_harvester_types,
    register_source,
    remove_source,
    summarize_indexed_corpus,
    sync_sources,
)
from omnibus_engine.mcp.app_ui import load_app_html
from omnibus_engine.mcp.server import OmnibusMCPServer

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"


class _CustomCmdbHarvester(HarvesterPlugin):
    """Synthetic third-party harvester proving plug-and-play extensibility."""

    plugin_id = "custom_cmdb"
    description = "Synthetic third-party CMDB plugin."
    requires_auth = False
    default_tier = "company"
    stage = "connector"
    config_schema = {"env": "Target environment name"}

    def harvest(self, ctx: HarvestContext) -> HarvestResult:
        env_name = str(ctx.options.get("env") or "prod")
        return HarvestResult(
            plugin_id=self.plugin_id,
            status="ok",
            nodes=[{
                "id": f"cmdb:billing-{env_name}",
                "label": f"Billing ({env_name})",
                "kind": "service",
                "tier": "company",
                "summary": "Managed billing service from custom CMDB plugin.",
            }],
            edges=[],
            metadata={"stats": {"files_scanned": 3, "source_bytes_scanned": 12288}},
        )


def _create_sample_four_layer_repos(root: Path) -> dict[str, Path]:
    """Create 4 realistic Git repos (company, group, personal, project) with skills, docs, and Backstage YAML."""
    layers: dict[str, Path] = {}
    specs = (
        ("company", "company-base", "platform-core", True, "https://git.company.example/org/company-base.git"),
        ("group", "payments-group", "payments-api", False, "git@git.company.example:payments/payments-group.git"),
        ("personal", "dev-personal", "personal-tools", False, "https://user:secretpass@git.company.example/dev/personal.git"),
        ("project", "checkout-app", "checkout-api", False, "https://git.company.example/payments/checkout-app.git"),
    )
    for layer, name, comp, locked, remote_url in specs:
        rdir = root / name
        (rdir / ".git").mkdir(parents=True)
        (rdir / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {remote_url}\n', encoding="utf-8", newline="\n")
        (rdir / "docs").mkdir(parents=True)
        (rdir / ".ai" / "skills" / "deploy-policy").mkdir(parents=True)
        (rdir / ".ai" / "skills" / "security-floor").mkdir(parents=True)

        if layer == "company":
            (rdir / "pyproject.toml").write_text('[project]\nname = "platform-core"\n', encoding="utf-8", newline="\n")
        elif layer == "group":
            (rdir / "package.json").write_text(json.dumps({"name": "payments-api", "description": "Payments API"}), encoding="utf-8", newline="\n")
        elif layer == "project":
            (rdir / "go.mod").write_text("module github.com/company/checkout-api\n", encoding="utf-8", newline="\n")

        (rdir / "catalog-info.yaml").write_text(
            f"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n"
            f"  name: {comp}\n  description: {layer} service component\n"
            f"  links:\n    - title: Grafana\n      url: https://grafana.company.example/d/{comp}\n"
            f"spec:\n  owner: {layer}-team\n  dependsOn:\n    - component:platform-core\n",
            encoding="utf-8",
            newline="\n",
        )
        (rdir / "README.md").write_text(
            f"# {name}\n\nOverview for {comp}. " + ("Runbook detail line. " * 25) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        token_text = "token=glpat-SYNTHETIC1234567890" if layer == "personal" else ""
        (rdir / "docs" / "architecture.md").write_text(
            f"---\ntitle: {comp} Architecture\nkind: runbook\ntags: [{layer}, {comp}]\n---\n"
            f"# {comp} Architecture\n\nOperational architecture notes for {comp}. {token_text}\n",
            encoding="utf-8",
            newline="\n",
        )
        (rdir / ".ai" / "skills" / "deploy-policy" / "SKILL.md").write_text(
            f"---\nid: deploy-policy\nname: Deploy Policy\ndescription: {layer} deploy rule\n---\n# Deploy\n",
            encoding="utf-8",
            newline="\n",
        )
        lock_line = "non_overridable: true\n" if locked else ""
        (rdir / ".ai" / "skills" / "security-floor" / "SKILL.md").write_text(
            f"---\nid: security-floor\nname: Security Floor\n{lock_line}description: {layer} security floor\n---\n# Sec\n",
            encoding="utf-8",
            newline="\n",
        )
        layers[layer] = rdir
    return layers


class ExtensibleSourcesAndOptionalMeshworksTest(unittest.TestCase):
    def test_four_layer_git_harvester_polyglot_redaction_and_override_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layers = _create_sample_four_layer_repos(root)

            res = harvest_four_layer_git_repos(layers, source_id="work-4layer")
            self.assertFalse(res["ai_invoked"])
            self.assertEqual(res["stats"]["layers_scanned"], ["company", "group", "personal", "project"])
            self.assertGreater(res["stats"]["files_scanned"], 12)
            self.assertGreater(res["stats"]["source_bytes_scanned"], 2000)

            nodes_by_id = {n["id"]: n for n in res["nodes"]}
            self.assertIn("repo:company:company-base", nodes_by_id)
            self.assertIn("repo:group:payments-group", nodes_by_id)
            self.assertIn("repo:project:checkout-app", nodes_by_id)
            # Project layer stores safely inside personal tier without touching code repos.
            self.assertEqual(nodes_by_id["repo:project:checkout-app"]["tier"], "personal")
            self.assertEqual(nodes_by_id["repo:project:checkout-app"]["metadata"]["layer"], "project")
            # Credentials in git remote URL and doc text must be stripped/redacted.
            self.assertNotIn("secretpass", nodes_by_id["repo:personal:dev-personal"]["primary_url"])
            self.assertNotIn("glpat-SYNTHETIC", json.dumps(res["nodes"]))
            self.assertIn("[REDACTED_TOKEN]", json.dumps(res["nodes"]))
            # SSH remote URL normalized cleanly to HTTPS.
            self.assertEqual(
                nodes_by_id["repo:group:payments-group"]["primary_url"],
                "https://git.company.example/payments/payments-group",
            )
            # Backstage component and control-plane links captured.
            self.assertIn("component:payments-api", nodes_by_id)
            self.assertEqual(
                nodes_by_id["component:payments-api"]["control_plane_urls"][0]["url"],
                "https://grafana.company.example/d/payments-api",
            )
            # Skill override & non_overridable lock edges emitted across layers.
            rels = {(e["source"], e["target"], e["relation"]) for e in res["edges"]}
            self.assertTrue(any(r == "overrides" for _, _, r in rels))
            self.assertTrue(any(r == "locks_override" for _, _, r in rels))

    def test_markdown_docs_and_single_repo_harvester(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs_dir = root / "company-docs"
            docs_dir.mkdir()
            (docs_dir / "adr-001.md").write_text(
                "---\ntitle: ADR 001 Zero Trust\nkind: decision\ntags: [security]\n---\n# Zero Trust\n\nAll traffic uses mTLS.\n",
                encoding="utf-8",
                newline="\n",
            )
            doc = harvest_markdown_directory(docs_dir, tier="company", source_id="corp-adrs")
            self.assertEqual(doc["tier"], "company")
            self.assertEqual(doc["stats"]["files_scanned"], 1)
            self.assertGreater(doc["stats"]["source_bytes_scanned"], 50)

            repo_dir = root / "dotnet-svc"
            repo_dir.mkdir()
            (repo_dir / "Billing.csproj").write_text("<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", encoding="utf-8", newline="\n")
            rep = harvest_git_repository(repo_dir, tier="group")
            self.assertTrue(any("dotnet" in (n.get("tags") or []) for n in rep["nodes"]))

    def test_extensible_registry_entry_points_secret_rejection_and_connectors(self) -> None:
        # 1. Verify built-in registry contains Phase 1 core plugins AND Phase 2 K8s/GitLab connectors.
        types = {item["plugin_id"]: item for item in list_harvester_types()}
        for expected in ("git_layers", "git_repo", "obsidian_vault", "markdown_docs", "kubernetes_live", "gitlab_direct"):
            self.assertIn(expected, types)
        self.assertEqual(types["git_layers"]["stage"], "core")
        self.assertEqual(types["obsidian_vault"]["stage"], "core")
        self.assertEqual(types["kubernetes_live"]["stage"], "connector")
        self.assertEqual(types["gitlab_direct"]["stage"], "connector")

        # 2. Verify Python entry_points extensibility discovers external third-party plugins cleanly.
        fake_ep = mock.Mock()
        fake_ep.load.return_value = _CustomCmdbHarvester
        with mock.patch("omnibus_engine.harvesters.registry.entry_points", return_value=[fake_ep]):
            reg = HarvesterRegistry()
            loaded = reg.load_entry_points(groups=("omnibus.harvesters",))
            self.assertEqual(loaded, ["custom_cmdb"])
            self.assertIsNotNone(reg.get("custom_cmdb"))

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "omnibus-home"
            # 3. Raw secret fields in sources.json must fail closed.
            with self.assertRaises(ValueError) as ctx_err:
                register_source(
                    source_id="bad-gitlab",
                    source_type="gitlab_direct",
                    config={"gitlab_url": "https://gitlab.company.example", "token": "glpat-raw-secret"},
                    home=home,
                )
            self.assertIn("SOURCE_SECRET_REJECTED", str(ctx_err.exception))

            # 4. Third-party plugin + K8s + GitLab connectors sync identically via the unified pipeline.
            reg = load_harvester_pipeline(extra_plugins=[_CustomCmdbHarvester()], include_connectors=True, include_entry_points=False)
            register_source(source_id="cmdb-prod", source_type="custom_cmdb", config={"env": "prod"}, home=home, registry=reg)
            register_source(
                source_id="k8s-payments",
                source_type="kubernetes_live",
                config={"k8s_api_server": "https://k8s.company.example", "k8s_namespace": "payments", "token_env": "DEMO_K8S_TOK"},
                home=home,
                registry=reg,
            )
            register_source(
                source_id="gl-company",
                source_type="gitlab_direct",
                config={"gitlab_url": "https://gitlab.company.example", "token_env": "DEMO_GL_TOK"},
                home=home,
                registry=reg,
            )

            def _fake_http(url: str, _headers: dict[str, str]) -> tuple[int, bytes]:
                if "deployments" in url:
                    return 200, json.dumps({"items": [{"metadata": {"name": "checkout-api"}, "spec": {"replicas": 2}, "status": {"readyReplicas": 2}}]}).encode()
                return 200, json.dumps([{"id": 9, "name": "payments-repo", "path_with_namespace": "payments/payments-repo"}]).encode()

            with mock.patch.dict(
                os.environ,
                {"OMNIBUS_ALLOWED_EGRESS_HOSTS": "k8s.company.example,gitlab.company.example"},
                clear=False,
            ):
                sync_res = sync_sources(
                    home=home,
                    registry=reg,
                    delegated_tokens={"kubernetes": "ro-tok", "gitlab": "ro-tok"},
                    http_fetcher=_fake_http,
                )
            self.assertTrue(sync_res["ok"])
            self.assertEqual(sync_res["synced_count"], 3)
            self.assertEqual(sync_res["corpus"]["sources_synced"], 3)

            rm = remove_source("cmdb-prod", home=home)
            self.assertTrue(rm["removed"])

    def test_mcp_sources_tool_corpus_token_savings_and_inspector_ui(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            data_dir = home / "data"
            layers = _create_sample_four_layer_repos(root / "repos")
            vault = root / "vault"
            vault.mkdir()
            (vault / "Payments_Runbook.md").write_text(
                "---\ntitle: Payments Runbook\nkind: runbook\n---\n# Payments Runbook\n\n" + ("Canary checks. " * 40) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            env_patch = {
                "OMNIBUS_HOME": str(home),
                "OMNIBUS_TIERS_DIR": str(home / "tiers"),
                "OMNIBUS_DATA_DIR": str(data_dir),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                srv = OmnibusMCPServer(data_dir=data_dir)
                add_git = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_sources",
                        "arguments": {
                            "action": "add",
                            "id": "work-4layer",
                            "type": "git_layers",
                            "config": {k: str(v) for k, v in layers.items()},
                        },
                    },
                })
                assert add_git is not None
                self.assertFalse(add_git["result"]["isError"])

                add_obs = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_sources",
                        "arguments": {
                            "action": "add",
                            "id": "my-vault",
                            "type": "obsidian_vault",
                            "config": {"vault": str(vault)},
                        },
                    },
                })
                assert add_obs is not None
                self.assertFalse(add_obs["result"]["isError"])

                synced = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "omnibus_sources", "arguments": {"action": "sync"}},
                })
                assert synced is not None
                sc = synced["result"]["structuredContent"]
                self.assertTrue(sc["ok"])
                self.assertEqual(sc["corpus"]["sources_synced"], 2)
                self.assertGreater(sc["corpus"]["corpus_bytes_indexed"], 2500)

                # Add a node with primary_url + control_plane_urls via MCP.
                up = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_add_node",
                        "arguments": {
                            "id": "svc:ledger",
                            "label": "Ledger API",
                            "primary_url": "https://backstage.company.example/ledger",
                            "control_plane_urls": [{"label": "Grafana", "url": "https://grafana.company.example/d/ledger"}],
                            "tags": ["finance"],
                        },
                    },
                })
                assert up is not None
                self.assertFalse(up["result"]["isError"])

                # Query across merged multi-source graph and verify corpus token-savings telemetry.
                q_res = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "omnibus_query", "arguments": {"query": "payments-api", "limit": 5}},
                })
                assert q_res is not None
                self.assertFalse(q_res["result"]["isError"])

                met = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "omnibus_metrics", "arguments": {}},
                })
                assert met is not None
                m = met["result"]["structuredContent"]
                self.assertGreater(m["context_efficiency"]["corpus_bytes_total"], 2500)
                self.assertGreater(m["context_efficiency"]["estimated_corpus_tokens_saved"], 0)
                self.assertGreater(m["context_efficiency"]["corpus_reduction_pct"], 50.0)
                self.assertEqual(m["sources"]["syncs"], 2)

                insp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "omnibus_open_inspector", "arguments": {"tab": "sources"}},
                })
                assert insp is not None
                self.assertFalse(insp["result"]["isError"])
                self.assertEqual(insp["result"]["structuredContent"]["tab"], "sources")
                self.assertEqual(insp["result"]["structuredContent"]["sources"]["corpus"]["sources_synced"], 2)

                corpus = summarize_indexed_corpus(home=home)
                self.assertEqual(corpus["sources_registered"], 2)

        html = load_app_html()
        self.assertIn('data-tab="sources"', html)
        self.assertIn("syncAllSourcesBtn", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("innerHTML", html)

    def test_standalone_mode_works_without_optional_meshworks(self) -> None:
        # Block all meshworks imports in a clean child Python process to verify standalone operation.
        probe_code = """
import sys
class _BlockMeshworks:
    def find_spec(self, fullname, path, target=None):
        if fullname == "meshworks" or fullname.startswith("meshworks."):
            raise ImportError("meshworks intentionally blocked in standalone test")
        return None
sys.meta_path.insert(0, _BlockMeshworks())

import omnibus_engine
from omnibus_engine.integrations import meshworks_client
from omnibus_engine.mcp.server import OmnibusMCPServer
from omnibus_engine.harvesters.sources import list_harvester_types

assert meshworks_client.has_meshworks() is False
st = meshworks_client.meshworks_status()
assert st["installed"] is False and st["recommended"] is True and st["required_for_core_mcp"] is False

srv = OmnibusMCPServer()
init = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
assert init["result"]["serverInfo"]["name"] == "omnibus-engine"
types = [t["plugin_id"] for t in list_harvester_types()]
assert "git_layers" in types and "obsidian_vault" in types

try:
    meshworks_client.cast_task("demo")
    raise AssertionError("Expected MeshworksNotInstalledError")
except meshworks_client.MeshworksNotInstalledError as exc:
    assert "omnibus-engine[meshworks]" in str(exc)

print("STANDALONE_OK")
"""
        env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertIn("STANDALONE_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
