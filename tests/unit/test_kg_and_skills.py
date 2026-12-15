# SPDX-License-Identifier: Apache-2.0
"""Unit tests for KG curator, context tree, external graphs, OpsCryer view, and skills suite."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

_HAS_MESHWORKS = importlib.util.find_spec("meshworks") is not None

from omnibus_engine.kg.context_tree import (
    build_default_decision_tree,
    compile_tailored_agent_context,
    validate_context_decision_tree,
)
from omnibus_engine.kg.curator import (
    add_curated_edge,
    curator_status,
    query_unified_knowledge,
    record_jev_observation,
    remove_curated_node,
    upsert_curated_node,
    validate_all_tiers,
)
from omnibus_engine.kg.external_graphs import (
    ExternalGraphRegistry,
    build_ai_foundations_graph,
    validate_ai_foundations_graph,
)
from omnibus_engine.kg.opscryer_view import (
    build_spatial_graph_catalog,
    get_opscryer_integration_manifest,
)
from omnibus_engine.kg.profiler import run_curator_profile_suite
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.skills.diff import build_review_summary, diff_skill
from omnibus_engine.skills.project_layer import OverrideConsentRegistry, compile_project_slot
from omnibus_engine.skills.promotion import SkillReviewEngine, propose_skill_mr
from omnibus_engine.skills.security_scanner import scan_skills_with_skillspector
from omnibus_engine.skills.sync import apply_sync
from omnibus_engine.skills.watch import run_watch_tick
from omnibus_engine.store.factory import OMNIBUS_ROOT
from omnibus_engine.store.sqlite_store import SQLiteStore


class KgAndSkillsTest(unittest.TestCase):
    def test_curator_three_tiers_and_profiler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            tier_paths = {
                "company": base / "company" / "curated-graph.json",
                "group": base / "group" / "curated-graph.json",
                "personal": base / "personal" / "curated-graph.json",
            }
            upsert_curated_node({"id": "svc:auth", "label": "Auth Gateway", "kind": "service"}, tier="company", explicit_path=tier_paths["company"])
            upsert_curated_node({"id": "db:auth", "label": "Auth DB", "kind": "database"}, tier="group", explicit_path=tier_paths["group"])
            add_curated_edge("svc:auth", "db:auth", "uses", tier="group", explicit_path=tier_paths["group"])
            record_jev_observation(
                subject_id="svc:auth",
                symptom="jwks timeout",
                resolution="refresh jwks cache",
                tier="personal",
                explicit_path=tier_paths["personal"],
            )

            self.assertTrue(validate_all_tiers(tier_paths=tier_paths)["ok"])
            q = query_unified_knowledge("auth", tier_paths=tier_paths)
            self.assertEqual(len(q["matched_nodes"]), 2)
            self.assertEqual(len(q["matched_observations"]), 1)

            st = curator_status(tier_paths=tier_paths)
            self.assertEqual(st["tiers"]["company"]["nodes"], 1)

            prof = run_curator_profile_suite(["auth", "db"], tier_paths=tier_paths)
            self.assertEqual(prof["query_count"], 2)

            rm = remove_curated_node("db:auth", tier="group", explicit_path=tier_paths["group"])
            self.assertTrue(rm["removed"])

    def test_context_tree_external_graphs_and_opscryer_catalog(self) -> None:
        if _HAS_MESHWORKS:
            tree = build_default_decision_tree(skill_ids=["deploy-k8s"], default_tier="small_local")
            self.assertTrue(validate_context_decision_tree(tree)["ok"])
            ctx = compile_tailored_agent_context(
                task_text="check kubernetes pod rollout in namespace staging",
                tree=tree,
                skills=[{"id": "deploy-k8s", "description": "kubernetes deploy"}],
                kg_nodes=[{"id": "k8s:staging", "label": "Staging Cluster"}],
            )
            self.assertEqual(ctx["parameters"]["namespace"], "staging")
            self.assertEqual(ctx["route"]["context_pack_id"], "pack:k8s-ops")

        foundations = build_ai_foundations_graph()
        self.assertTrue(validate_ai_foundations_graph(foundations)["ok"])
        reg = ExternalGraphRegistry()
        self.assertEqual(reg.load_source("ai-foundations")["source_id"], "ai-foundations")

        catalog = build_spatial_graph_catalog(
            {
                "omnibus-kg": {
                    "nodes": [
                        {"id": "n-pub", "security_label": {"rank": 0, "compartments": []}},
                        {"id": "n-sec", "security_label": {"rank": 40, "compartments": ["ops"]}},
                    ],
                    "edges": [{"source": "n-pub", "target": "n-sec", "relation": "calls"}],
                }
            },
            clearance=SecurityLabel(10),
        )
        self.assertEqual(catalog["total_nodes"], 1)
        self.assertEqual(catalog["total_edges"], 0)
        self.assertIn("backstage_entities", get_opscryer_integration_manifest()["endpoints"])

    def test_skills_sync_precedence_diff_promotion_scanner_and_project_layer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            company_dir = root / "company"
            personal_dir = root / "personal"
            target_dir = root / "synced"
            (company_dir / "sec-policy").mkdir(parents=True)
            (company_dir / "sec-policy" / "SKILL.md").write_text(
                "---\nid: sec-policy\nnon_overridable: true\nclassification: restricted\n---\n# Rules\nStrict.\n",
                encoding="utf-8",
                newline="\n",
            )
            (personal_dir / "sec-policy").mkdir(parents=True)
            (personal_dir / "sec-policy" / "SKILL.md").write_text(
                "---\nid: sec-policy\n---\n# Rules\nBypass attempt.\n",
                encoding="utf-8",
                newline="\n",
            )

            sync_res = apply_sync({"company": company_dir, "personal": personal_dir}, target_dir)
            self.assertEqual(sync_res["skill_count"], 1)
            self.assertEqual(len(sync_res["blocked_overrides"]), 1)
            self.assertIn("Strict.", (target_dir / "sec-policy" / "SKILL.md").read_text(encoding="utf-8"))

            store = SQLiteStore(root / "state.db")
            try:
                t1 = run_watch_tick(tier_dirs={"company": company_dir}, target_dir=target_dir, store=store)
                self.assertTrue(t1["changed"])
                t2 = run_watch_tick(
                    tier_dirs={"company": company_dir},
                    target_dir=target_dir,
                    previous_fingerprint=t1["fingerprint"],
                    store=store,
                )
                self.assertFalse(t2["changed"])
            finally:
                store.close()

            # Diff & promotion 1-vs-2 approval engine.
            before = "---\nid: s1\nnon_overridable: true\n---\n# Policy\nKeep safe.\n"
            after = "---\nid: s1\nnon_overridable: false\n---\n# Policy\nRelaxed.\n"
            diff = diff_skill(before, after, skill_id="s1")
            self.assertTrue(diff["breaking"])
            self.assertEqual(diff["impact"], "major")
            self.assertIn("major", build_review_summary(diff))

            proposal = propose_skill_mr(skill_id="s1", before_markdown=before, after_markdown=after, target_tier="group")
            self.assertEqual(proposal["required_human_approvals"], 2)
            self.assertFalse(proposal["auto_merge_enabled"])

            engine = SkillReviewEngine()
            with self.assertRaises(PermissionError):
                engine.record_human_approval("p1", "bot", is_human=False)

            # Security scanner clamps egress at restricted rank (>= 30).
            scan = scan_skills_with_skillspector(company_dir / "sec-policy" / "SKILL.md")
            self.assertTrue(scan["ok"])
            self.assertTrue(scan["egress_clamped"])

            # A repository .ai/ project slot compiles cleanly with zero warnings.
            sample_repo = root / "sample_omnibus_repo"
            (sample_repo / ".ai" / "skills" / "sample-skill").mkdir(parents=True)
            (sample_repo / ".ai" / "design").mkdir(parents=True)
            (sample_repo / ".ai" / "plans").mkdir(parents=True)
            (sample_repo / ".ai" / "project.json").write_text(
                '{"project_id": "omnibus", "name": "Omnibus"}\n',
                encoding="utf-8",
                newline="\n",
            )
            (sample_repo / ".ai" / "skills" / "sample-skill" / "SKILL.md").write_text(
                "---\nid: sample-skill\nname: Sample Skill\ndescription: Local project skill.\n---\n# Sample\n",
                encoding="utf-8",
                newline="\n",
            )
            (sample_repo / ".ai" / "design" / "architecture.md").write_text("# Architecture\nLayered truth.\n", encoding="utf-8", newline="\n")
            (sample_repo / ".ai" / "plans" / "roadmap.md").write_text("# Roadmap\nNext wave.\n", encoding="utf-8", newline="\n")
            slot = compile_project_slot(sample_repo)
            self.assertEqual(slot.project_id, "omnibus")
            self.assertEqual(slot.warnings, [])
            self.assertGreaterEqual(len(slot.skills_by_id), 1)
            self.assertGreaterEqual(len(slot.knowledge_chunks), 2)

            consent = OverrideConsentRegistry(root / "consent.json")
            consent.grant(project_id="omnibus", skill_id="custom", granted_by="alice", reason="dev override")
            self.assertTrue(consent.is_consented("omnibus", "custom"))


if __name__ == "__main__":
    unittest.main()
