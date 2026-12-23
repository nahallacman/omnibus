# SPDX-License-Identifier: Apache-2.0
"""Offline unit tests for personal-tier Obsidian vault harvesting, external graph, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.cli.main import main as cli_main
from omnibus_engine.harvesters import (
    HarvestContext,
    ObsidianVaultHarvester,
    harvest_obsidian_vault,
    load_harvester_pipeline,
    run_harvester_pipeline,
)
from omnibus_engine.kg.external_graphs import ExternalGraphRegistry, ExternalGraphSourceSpec
from omnibus_engine.security.boundary_linter import lint_graph_payload
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.sqlite_store import SQLiteStore


def _write_md(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    return path


class ObsidianVaultHarvesterTest(unittest.TestCase):
    def _build_sample_vault(self, root: Path) -> Path:
        vault = root / "My Vault"
        vault.mkdir()
        _write_md(
            vault / "Home.md",
            "---\n"
            "title: Engineering Home\n"
            "tags: [Index, '#Core']\n"
            "aliases:\n"
            "  - Start Here\n"
            "  - Main Hub\n"
            "status: active\n"
            "kind: moc\n"
            "domain: company_org\n"
            "primary_url: https://docs.example.org/home\n"
            "tier: company\n"
            "brain_refs:\n"
            "  - svc:omnibus-api\n"
            "mls_rank: 150\n"
            "compartments: [OPS_Core, 'Sec Team']\n"
            "---\n"
            "Overview connecting [[Deploy Guide|Deployment]] and [[Alpha Note#Rollback]].\n"
            "See also [Relative Doc](./guides/sub/Alpha%20Note.md) and #architecture.\n"
            "```python\n"
            "#fake_code_tag\n"
            "link = '[[NotALink]]'\n"
            "```\n"
            "Inline `#also_ignored` and `[[AlsoIgnored]]` must be skipped.\n",
        )
        _write_md(
            vault / "guides" / "Deploy Guide.md",
            "---\n"
            "title: Deploy Guide\n"
            "url: javascript:alert(1)\n"
            "kind: runbook\n"
            "mls_rank: -12\n"
            "---\n"
            "Runbook for deployments with #ops/k8s and link back to [[Start Here]].\n"
            "Also check [Home Note](../Home.md#top) and [Escape](../../../outside.md).\n",
        )
        _write_md(
            vault / "guides" / "sub" / "Alpha Note.md",
            "---\n"
            "aliases: [AlphaAlias]\n"
            "primary_url: file:///etc/passwd\n"
            "mls_rank: 40\n"
            "compartments: [restricted-ops]\n"
            "---\n"
            "# Alpha Service Notes\n"
            "Links to [[Deploy Guide]] via wikilink and #deep-dive.\n",
        )
        _write_md(
            vault / "Broken.md",
            "---\n"
            "title: [unclosed yaml\n"
            "---\n"
            "# Recovered Title\n"
            "Malformed frontmatter still yields [[AlphaAlias]] and #resilient.\n",
        )
        # Excluded directories (root and nested, plus both Private/private) must never be harvested.
        _write_md(vault / ".obsidian" / "workspace.md", "# Hidden Config\nShould not appear.\n")
        _write_md(vault / "Private" / "Diary.md", "# Private Note\nMust stay excluded.\n")
        _write_md(vault / "guides" / "private" / "lower.md", "# Lower Private\nMust stay excluded.\n")
        _write_md(vault / ".git" / "hooks.md", "# Git Internal\nMust stay excluded.\n")
        _write_md(vault / ".trash" / "Deleted.md", "# Deleted\nMust stay excluded.\n")
        _write_md(vault / "node_modules" / "pkg.md", "# Dependency\nMust stay excluded.\n")
        return vault

    def test_frontmatter_links_tags_hierarchy_and_strict_personal_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = self._build_sample_vault(Path(tmp))
            doc = harvest_obsidian_vault(vault)

            self.assertEqual(doc["tier"], "personal")
            self.assertFalse(doc["ai_invoked"])
            self.assertEqual(doc["source_id"], "obsidian-vault:my-vault")
            self.assertEqual(doc["stats"]["files_scanned"], 4)
            self.assertGreaterEqual(doc["stats"]["skipped_excluded"], 5)

            nodes_by_id = {n["id"]: n for n in doc["nodes"]}
            # Every harvested node is strictly locked to personal tier and obsidian_vault source.
            for node in doc["nodes"]:
                self.assertEqual(node["tier"], "personal")
                self.assertEqual(node["source_system"], "obsidian_vault")
                self.assertNotIn("obsidian://", node.get("primary_url", ""))

            # Vault root + folder hierarchy + drilldown_children.
            vault_node = nodes_by_id["obsidian-vault:my-vault"]
            self.assertEqual(vault_node["kind"], "folder")
            self.assertEqual(vault_node["domain"], "processes_workflows")
            self.assertIn("obsidian-folder:my-vault:guides", vault_node["drilldown_children"])
            self.assertIn("obsidian-note:my-vault:home", vault_node["drilldown_children"])
            self.assertIn("obsidian-note:my-vault:broken", vault_node["drilldown_children"])

            guides_node = nodes_by_id["obsidian-folder:my-vault:guides"]
            self.assertEqual(guides_node["kind"], "folder")
            self.assertIn("obsidian-folder:my-vault:guides/sub", guides_node["drilldown_children"])
            self.assertIn("obsidian-note:my-vault:guides/deploy-guide", guides_node["drilldown_children"])

            # Excluded folders never produce nodes.
            for excluded_marker in (".obsidian", "private", "diary", "deleted", "node_modules"):
                self.assertFalse(any(excluded_marker in nid for nid in nodes_by_id), f"Leaked {excluded_marker}")

            # Home note frontmatter, MLS clamping, safe primary_url, local_uri, and tags.
            home = nodes_by_id["obsidian-note:my-vault:home"]
            self.assertEqual(home["label"], "Engineering Home")
            self.assertEqual(home["kind"], "moc")
            self.assertEqual(home["domain"], "company_org")
            self.assertEqual(home["status"], "active")
            self.assertEqual(home["primary_url"], "https://docs.example.org/home")
            self.assertEqual(home["security_label"], {"rank": 100, "compartments": ["ops_core", "sec-team"]})
            self.assertEqual(home["metadata"]["aliases"], ["Start Here", "Main Hub"])
            self.assertEqual(home["metadata"]["local_uri"], "obsidian://open?vault=My%20Vault&file=Home.md")
            self.assertIn("index", home["tags"])
            self.assertIn("core", home["tags"])
            self.assertIn("architecture", home["tags"])
            self.assertNotIn("fake_code_tag", home["tags"])
            self.assertNotIn("also_ignored", home["tags"])

            # Unsafe primary_url schemes (javascript: and file:) are rejected and cleared.
            deploy = nodes_by_id["obsidian-note:my-vault:guides/deploy-guide"]
            self.assertEqual(deploy["primary_url"], "")
            self.assertEqual(deploy["kind"], "runbook")
            self.assertEqual(deploy["security_label"]["rank"], 0)
            self.assertIn("ops/k8s", deploy["tags"])

            alpha = nodes_by_id["obsidian-note:my-vault:guides/sub/alpha-note"]
            self.assertEqual(alpha["label"], "Alpha Service Notes")
            self.assertEqual(alpha["primary_url"], "")
            self.assertEqual(alpha["security_label"], {"rank": 40, "compartments": ["restricted-ops"]})

            # Malformed YAML recovered cleanly without crashing.
            broken = nodes_by_id["obsidian-note:my-vault:broken"]
            self.assertEqual(broken["label"], "Recovered Title")
            self.assertIn("resilient", broken["tags"])
            self.assertTrue(any("Malformed YAML" in w for w in doc["warnings"]))

            # Verify edges: wikilink references (alias + heading), markdown links_to, brain_refs relates_to.
            edge_triples = {(e["source"], e["target"], e["relation"]): e for e in doc["edges"]}
            self.assertIn(("obsidian-note:my-vault:home", "obsidian-note:my-vault:guides/deploy-guide", "references"), edge_triples)
            alpha_ref = edge_triples[("obsidian-note:my-vault:home", "obsidian-note:my-vault:guides/sub/alpha-note", "references")]
            self.assertEqual(alpha_ref["metadata"].get("heading"), "Rollback")
            self.assertIn(("obsidian-note:my-vault:home", "obsidian-note:my-vault:guides/sub/alpha-note", "links_to"), edge_triples)
            self.assertIn(("obsidian-note:my-vault:guides/deploy-guide", "obsidian-note:my-vault:home", "references"), edge_triples)
            self.assertIn(("obsidian-note:my-vault:guides/deploy-guide", "obsidian-note:my-vault:home", "links_to"), edge_triples)
            self.assertIn(("obsidian-note:my-vault:broken", "obsidian-note:my-vault:guides/sub/alpha-note", "references"), edge_triples)
            self.assertIn(("obsidian-note:my-vault:home", "svc:omnibus-api", "relates_to"), edge_triples)

            # include_local_uri=False omits local_uri cleanly.
            no_uri = harvest_obsidian_vault(vault, include_local_uri=False)
            for node in no_uri["nodes"]:
                self.assertNotIn("local_uri", node["metadata"])

            # Bell-LaPadula boundary gate: personal graph passes personal tier, blocked from company tier.
            self.assertTrue(lint_graph_payload(doc, target_tier="personal")["ok"])
            company_lint = lint_graph_payload(doc, target_tier="company")
            self.assertFalse(company_lint["ok"])
            self.assertTrue(any(v["code"] == "NO_WRITE_DOWN_PROVENANCE" for v in company_lint["violations"]))

    def test_symlink_and_escape_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = _write_md(root / "outside_secret.md", "# Outside Secret\nNever read this.\n")
            vault = root / "vault"
            vault.mkdir()
            safe = _write_md(vault / "safe.md", "# Safe Note\nAllowed content.\n")

            # 1. Test real filesystem symlink when OS allows creating symlinks.
            link_path = vault / "escape_link.md"
            symlink_created = False
            try:
                link_path.symlink_to(outside)
                symlink_created = True
            except OSError:
                symlink_created = False

            if symlink_created:
                doc = harvest_obsidian_vault(vault)
                self.assertEqual(doc["stats"]["files_scanned"], 1)
                self.assertGreaterEqual(doc["stats"]["skipped_symlinks"], 1)
                self.assertFalse(any("escape" in n["id"] for n in doc["nodes"]))
                link_path.unlink()

            # 2. Deterministic refusal check for both is_symlink() and outside-vault resolve() on every OS.
            suspect = _write_md(vault / "suspect.md", "# Suspect\nShould be refused.\n")
            real_is_symlink = Path.is_symlink

            def fake_is_symlink(self_path: Path) -> bool:
                if self_path.name == "suspect.md":
                    return True
                return real_is_symlink(self_path)

            with patch.object(Path, "is_symlink", fake_is_symlink):
                doc_sym = harvest_obsidian_vault(vault)
            self.assertEqual(doc_sym["stats"]["files_scanned"], 1)
            self.assertEqual(doc_sym["stats"]["skipped_symlinks"], 1)
            self.assertIn("obsidian-note:vault:safe", {n["id"] for n in doc_sym["nodes"]})
            self.assertNotIn("obsidian-note:vault:suspect", {n["id"] for n in doc_sym["nodes"]})

            real_resolve = Path.resolve

            def fake_resolve(self_path: Path, strict: bool = False) -> Path:
                if self_path.name == suspect.name:
                    return outside.resolve()
                return real_resolve(self_path, strict=strict)

            with patch.object(Path, "resolve", fake_resolve):
                doc_esc = harvest_obsidian_vault(vault)
            self.assertEqual(doc_esc["stats"]["files_scanned"], 1)
            self.assertEqual(doc_esc["stats"]["skipped_symlinks"], 1)
            self.assertTrue(safe.is_file())

    def test_secret_redaction_in_summaries_and_dlp_hygiene(self) -> None:
        gl_tok = "glpat-" + "A" * 24
        gh_tok = "ghp_" + "B" * 30
        sk_tok = "sk-" + "C" * 28
        aws_tok = "AKIA" + "9" * 16
        bearer_tok = "Bearer " + "D" * 32
        cred_url = "https://devuser:" + "Sup3rSecretPass" + "@git.example.com/org/repo.git"
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        pem_ftr = "-----END " + "RSA PRIVATE KEY-----"

        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "secrets-vault"
            vault.mkdir()
            _write_md(
                vault / "tokens.md",
                f"# Ops Notes\n"
                f"Use {gl_tok} or {gh_tok} or {sk_tok} and {aws_tok} with {bearer_tok} at {cred_url}.\n",
            )
            _write_md(
                vault / "pem.md",
                f"# Key Dump\n"
                f"{pem_hdr}\n"
                f"MIIEowIBAAKCAQEASuperSecretPemPayloadLine\n"
                f"{pem_ftr}\n"
                f"Remaining safe text.\n",
            )

            doc = harvest_obsidian_vault(vault)
            serialized = json.dumps(doc)
            for secret in (gl_tok, gh_tok, sk_tok, aws_tok, "D" * 32, "Sup3rSecretPass", "SuperSecretPemPayloadLine", pem_hdr):
                self.assertNotIn(secret, serialized)

            nodes = {n["id"]: n for n in doc["nodes"]}
            self.assertIn("[REDACTED_TOKEN]", nodes["obsidian-note:secrets-vault:tokens"]["summary"])
            self.assertIn("[REDACTED_PRIVATE_KEY]", nodes["obsidian-note:secrets-vault:pem"]["summary"])
            self.assertTrue(lint_graph_payload(doc, target_tier="personal")["ok"])

    def test_incremental_mtime_and_size_cache_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "cached-vault"
            note = _write_md(vault / "note.md", "# Note One\nInitial content.\n")
            cache: dict[str, dict[str, object]] = {}

            first = harvest_obsidian_vault(vault, cache=cache)
            self.assertEqual(first["stats"]["cache_misses"], 1)
            self.assertEqual(first["stats"]["cache_hits"], 0)

            # Second pass must hit cache without invoking Path.read_text at all.
            with patch.object(Path, "read_text", side_effect=AssertionError("read_text should not be called on cache hit")):
                second = harvest_obsidian_vault(vault, cache=cache)
            self.assertEqual(second["stats"]["cache_hits"], 1)
            self.assertEqual(second["stats"]["cache_misses"], 0)
            self.assertEqual(first["graph_revision"], second["graph_revision"])

            # Mutating file size invalidates cache and picks up the new content.
            _write_md(note, "# Note One Updated\nExpanded content to guarantee size change.\n")
            third = harvest_obsidian_vault(vault, cache=cache)
            self.assertEqual(third["stats"]["cache_misses"], 1)
            self.assertEqual(third["stats"]["cache_hits"], 0)
            self.assertNotEqual(first["graph_revision"], third["graph_revision"])

    def test_pipeline_external_graph_catalog_and_cli_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = self._build_sample_vault(root)

            # 1. Default harvester pipeline stays clean/empty when obsidian_vault option is omitted.
            pipeline = load_harvester_pipeline()
            plugin_ids = [p["plugin_id"] for p in pipeline.list_plugins()]
            self.assertIn("obsidian_vault", plugin_ids)
            empty_res = ObsidianVaultHarvester().harvest(HarvestContext())
            self.assertEqual(empty_res.status, "ok")
            self.assertEqual(empty_res.nodes, [])
            self.assertEqual(empty_res.edges, [])

            # Running pipeline with obsidian_vault option harvests vault nodes and caches via obsidian_cache.
            shared_cache: dict[str, dict[str, object]] = {}
            merged = run_harvester_pipeline(
                HarvestContext(options={"obsidian_vault": str(vault), "obsidian_cache": shared_cache}),
                plugin_ids=["obsidian_vault"],
            )
            self.assertGreaterEqual(len(merged["nodes"]), 5)
            self.assertEqual(len(shared_cache), 4)

            # 2. ExternalGraphRegistry(kind="obsidian") -> OmnibusAPIService.graph_catalog() + MLS clearance + ScopeManager.
            ext_reg = ExternalGraphRegistry()
            ext_reg.register(
                ExternalGraphSourceSpec(
                    source_id="my-vault",
                    title="My Personal Vault",
                    kind="obsidian",
                    location=str(vault),
                    description="Personal engineering notes",
                )
            )
            store = SQLiteStore(root / "omnibus.db")
            try:
                svc = OmnibusAPIService(store, external_graphs=ext_reg)
                svc.upsert_scope({"id": "personal-notes", "name": "Personal Vault", "tiers": ["personal"], "sources": ["my-vault"]})
                self.assertTrue(any(s["id"] == "personal-notes" for s in svc.list_scopes()["scopes"]))

                catalog_full = svc.graph_catalog()
                source_ids = [s["source_id"] for s in catalog_full["sources"]]
                self.assertIn("my-vault", source_ids)
                vault_source = next(s for s in catalog_full["sources"] if s["source_id"] == "my-vault")
                self.assertEqual(vault_source["title"], "My Personal Vault")
                self.assertIn("obsidian-note:my-vault:home", {n["id"] for n in vault_source["nodes"]})

                # Low clearance hides rank-40 and rank-100 notes while keeping rank-0 notes visible.
                catalog_low = svc.graph_catalog(clearance=SecurityLabel(10))
                low_ids = {n["id"] for n in next(s for s in catalog_low["sources"] if s["source_id"] == "my-vault")["nodes"]}
                self.assertIn("obsidian-note:my-vault:guides/deploy-guide", low_ids)
                self.assertNotIn("obsidian-note:my-vault:home", low_ids)
                self.assertNotIn("obsidian-note:my-vault:guides/sub/alpha-note", low_ids)
            finally:
                store.close()

            # 3. CLI `kg harvest-obsidian --vault <tmp> --output <json> --exclude guides`.
            out_json = root / "out" / "obsidian-graph.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["kg", "harvest-obsidian", "--vault", str(vault), "--output", str(out_json), "--exclude", "guides"])
            self.assertEqual(rc, 0)
            receipt = json.loads(buf.getvalue())
            self.assertEqual(receipt["vault"], "My Vault")
            self.assertEqual(receipt["tier"], "personal")
            self.assertEqual(receipt["output_path"], str(out_json))
            self.assertGreaterEqual(receipt["node_count"], 3)
            self.assertTrue(receipt["graph_revision"])
            self.assertTrue(out_json.is_file())
            written = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(written["graph_revision"], receipt["graph_revision"])
            self.assertFalse(any("guides" in n["id"] for n in written["nodes"]))

    def test_cli_init_mode_and_personal_tier_harvest_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus_home"
            vault = root / "StarterVault"
            vault.mkdir()
            (vault / "Home.md").write_text("# Home\nLinks to [[Runbook]].\n", encoding="utf-8", newline="\n")
            (vault / "Runbook.md").write_text("# Runbook\nRotate TLS certs cleanly.\n", encoding="utf-8", newline="\n")

            env_patch = {"OMNIBUS_HOME": str(home), "OMNIBUS_TIERS_DIR": str(home / "tiers")}
            with patch.dict(os.environ, env_patch, clear=False):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(["init", "--mode", "local", "--home", str(home)])
                self.assertEqual(rc, 0)
                init_receipt = json.loads(buf.getvalue())
                self.assertEqual(init_receipt["mode"], "local")
                self.assertEqual(init_receipt["status"], "initialized")

                # Missing vault path returns clean JSON error + exit code 2 without traceback.
                err_buf = io.StringIO()
                with contextlib.redirect_stdout(err_buf):
                    rc_missing = cli_main(["kg", "harvest-obsidian", "--vault", str(root / "does-not-exist")])
                self.assertEqual(rc_missing, 2)
                self.assertFalse(json.loads(err_buf.getvalue())["ok"])

                # Add a manual personal node, then harvest vault; both must coexist and be queryable.
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli_main(["kg", "add-node", "--tier", "personal", "--id", "note:manual", "--label", "Manual Note"]), 0)

                harv_buf = io.StringIO()
                with contextlib.redirect_stdout(harv_buf):
                    rc_h = cli_main(["kg", "harvest-obsidian", "--vault", str(vault)])
                self.assertEqual(rc_h, 0)
                h_receipt = json.loads(harv_buf.getvalue())
                self.assertTrue(h_receipt["ok"])
                self.assertEqual(h_receipt["notes_indexed"], 2)
                self.assertTrue(Path(h_receipt["persisted_to"]).is_file())

                q_buf = io.StringIO()
                with contextlib.redirect_stdout(q_buf):
                    self.assertEqual(cli_main(["kg", "query", "Rotate TLS"]), 0)
                q_res = json.loads(q_buf.getvalue())
                self.assertTrue(any("runbook" in n["id"] for n in q_res["matched_nodes"]))

                # Removing a note and re-harvesting drops the stale note while preserving note:manual.
                (vault / "Runbook.md").unlink()
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli_main(["kg", "harvest-obsidian", "--vault", str(vault)]), 0)
                q2_buf = io.StringIO()
                with contextlib.redirect_stdout(q2_buf):
                    self.assertEqual(cli_main(["kg", "query", ""]), 0)
                node_ids = {n["id"] for n in json.loads(q2_buf.getvalue())["matched_nodes"]}
                self.assertIn("note:manual", node_ids)
                self.assertIn("obsidian-note:startervault:home", node_ids)
                self.assertNotIn("obsidian-note:startervault:runbook", node_ids)


if __name__ == "__main__":
    unittest.main()
