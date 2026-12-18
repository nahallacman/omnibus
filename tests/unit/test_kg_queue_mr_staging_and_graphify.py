# SPDX-License-Identifier: Apache-2.0
"""Tests for KG write queue, shared-tier worktree MR staging, passive-diff gate, and .ai/graphify bridge."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from omnibus_engine.integrations.gitlab_client import GitLabClient, GitLabError
from omnibus_engine.kg.curator import (
    curator_status,
    query_unified_knowledge,
    upsert_curated_node,
)
from omnibus_engine.kg.graphify_bridge import (
    load_graphify_observations_and_playbooks,
    record_graphify_observation,
)
from omnibus_engine.kg.mr_stager import (
    clear_staged_preview_proposals,
    is_passive_mr_path,
    list_staged_proposals,
    verify_passive_mr_diff,
)
from omnibus_engine.kg.write_queue import (
    apply_queued_write,
    clear_resolved_queued_writes,
    enqueue_kg_write,
    list_queued_writes,
    reject_queued_write,
)
from omnibus_engine.mcp.server import OmnibusMCPServer


def _init_git_repo(repo_dir: Path, *, remote_url: str = "") -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@localhost"], check=True, capture_output=True)
    (repo_dir / "curated-graph.json").write_text(
        json.dumps({"schema_version": "2.0.0", "tier": "company", "nodes": [], "edges": [], "observations": []}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    subprocess.run(["git", "-C", str(repo_dir), "add", "curated-graph.json"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "chore: initial tier graph"], check=True, capture_output=True)
    if remote_url:
        subprocess.run(["git", "-C", str(repo_dir), "remote", "add", "origin", remote_url], check=True, capture_output=True)


class KgQueueMrStagingAndGraphifyTest(unittest.TestCase):
    def test_passive_mr_diff_rejects_yaml_scripts_and_traversal_fail_closed(self) -> None:
        self.assertTrue(is_passive_mr_path("curated-graph.json"))
        self.assertTrue(is_passive_mr_path("tiers/company-skills/curated-graph.json"))
        self.assertTrue(is_passive_mr_path("docs/RUNBOOK.md"))
        self.assertTrue(is_passive_mr_path(".ai/graphify/harvested_cluster_observations.json"))

        # Fail closed on YAML manifests, CI configs, scripts, Dockerfiles, and path traversal.
        for bad in (
            "docs/values.yaml",
            ".ai/skills/deploy/manifest.yml",
            ".gitlab-ci.yml",
            "scripts/deploy.py",
            "scripts/run.sh",
            "Dockerfile",
            "../curated-graph.json",
            ".git/config",
        ):
            self.assertFalse(is_passive_mr_path(bad), msg=f"Expected non-passive rejection for {bad}")

        verdict = verify_passive_mr_diff(["curated-graph.json", "docs/values.yaml"])
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["non_passive_paths"], ["docs/values.yaml"])

    def test_shared_git_tier_defaults_to_isolated_mr_staging_and_preview_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            company_repo = home / "tiers" / "company-skills"
            _init_git_repo(company_repo, remote_url="https://gitlab.company.example/platform/company-skills.git")

            # Writing to Git-backed company tier automatically stages an isolated MR branch without mutating main.
            res = upsert_curated_node(
                {"id": "svc:billing", "label": "Billing API", "kind": "service", "summary": "PCI billing core."},
                tier="company",
                home=home,
            )
            self.assertEqual(res["status"], "staged")
            self.assertFalse(res["auto_merge"])
            self.assertTrue(res["branch"].startswith("kg/company/"))
            self.assertIn("gitlab.company.example/platform/company-skills/-/compare/main...", res["compare_url"])

            # Main working tree file on disk remains untouched!
            on_disk = json.loads((company_repo / "curated-graph.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["nodes"], [])

            # Local preview overlay makes the staged node immediately visible in queries and curator_status.
            q = query_unified_knowledge("Billing API", home=home)
            self.assertEqual(len(q["matched_nodes"]), 1)
            self.assertTrue(q["matched_nodes"][0]["staged_preview"])
            st = curator_status(home=home)
            self.assertEqual(st["staged_count"], 1)
            self.assertTrue(st["preview_active"])

            listed = list_staged_proposals(home=home)
            self.assertEqual(listed["staged_count"], 1)
            cleared = clear_staged_preview_proposals(home=home)
            self.assertEqual(cleared["remaining_count"], 0)
            self.assertEqual(query_unified_knowledge("Billing API", home=home)["matched_nodes"], [])

    def test_open_mr_anti_churn_caps_and_never_auto_merges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            company_repo = home / "tiers" / "company-skills"
            _init_git_repo(company_repo, remote_url="https://gitlab.company.example/platform/company-skills.git")

            fake_gl = mock.Mock()
            fake_gl.list_active_pipelines.return_value = [{"id": 1}, {"id": 2}, {"id": 3}]

            res = upsert_curated_node(
                {"id": "svc:ledger", "label": "Ledger", "kind": "service", "summary": "Ledger service."},
                tier="company",
                home=home,
                open_mr=True,
                max_active_pipelines=3,
                gitlab_client=fake_gl,
            )
            self.assertEqual(res["mr_status"], "deferred_runner_busy")
            self.assertFalse(res["pushed"])
            self.assertFalse(res["auto_merge"])
            fake_gl.create_merge_request.assert_not_called()

    def test_asymmetric_write_queue_cli_and_mcp_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            data_dir = home / "data"
            upsert_curated_node(
                {"id": "svc:payments", "label": "Payments API", "kind": "service", "summary": "Existing node."},
                tier="personal",
                home=home,
            )

            # Fast/low-tier model enqueues candidate edit -> surfaces existing cross-tier conflict!
            enq = enqueue_kg_write(
                "add-node",
                {"tier": "personal", "id": "svc:payments", "label": "Payments API v2", "summary": "Updated summary."},
                rationale="Observed updated SLO endpoint",
                proposed_by="flash",
                home=home,
            )
            self.assertEqual(enq["status"], "queued")
            self.assertEqual(enq["pending_count"], 1)
            self.assertEqual(len(enq["existing_conflicts"]), 1)

            listed = list_queued_writes(status="pending", home=home)
            self.assertEqual(listed["count"], 1)

            # High-tier model approves -> applies through curator cleanly.
            applied = apply_queued_write(enq["queue_id"], reviewed_by="pro", review_note="verified", home=home)
            self.assertEqual(applied["status"], "applied")
            self.assertEqual(applied["pending_count"], 0)
            q = query_unified_knowledge("Payments API v2", home=home)
            self.assertEqual(q["matched_nodes"][0]["label"], "Payments API v2")

            # Test reject + clear via MCP omnibus_queue tool.
            env_patch = {"OMNIBUS_HOME": str(home), "OMNIBUS_TIERS_DIR": str(home / "tiers"), "OMNIBUS_DATA_DIR": str(data_dir)}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                srv = OmnibusMCPServer(data_dir=data_dir)
                r_enq = srv.handle_request({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {
                        "name": "omnibus_queue",
                        "arguments": {
                            "action": "enqueue", "operation": "add-node",
                            "payload": {"tier": "personal", "id": "svc:bad", "label": "Bad", "summary": "Stale"},
                            "rationale": "guess", "proposed_by": "flash",
                        },
                    },
                })
                assert r_enq is not None and not r_enq["result"]["isError"]
                qid = r_enq["result"]["structuredContent"]["queue_id"]

                # MCP omnibus_queue is enqueue/list-only and must reject approve/reject mutations.
                r_rej = srv.handle_request({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "omnibus_queue", "arguments": {"action": "reject", "queue_id": qid, "note": "stale"}},
                })
                assert r_rej is not None and r_rej["result"]["isError"]
                r_app = srv.handle_request({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "omnibus_queue", "arguments": {"action": "approve", "queue_id": qid}},
                })
                assert r_app is not None and r_app["result"]["isError"]

                # Rejection succeeds via CLI/Python governance API.
                rej = reject_queued_write(qid, reviewed_by="reviewer", reason="stale", home=home)
                self.assertEqual(rej["status"], "rejected")

                cleared = clear_resolved_queued_writes(home=home)
                self.assertEqual(cleared["removed_count"], 2)
                self.assertEqual(cleared["pending_count"], 0)

    def test_graphify_bridge_and_gitlab_client_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            ws = root / "infra-repo"
            (ws / ".ai" / "graphify").mkdir(parents=True)
            (ws / ".ai" / "graphify" / "support_ticket_playbooks.json").write_text(
                json.dumps({
                    "playbooks": [{
                        "playbook_id": "harbor-redis-pool",
                        "title": "Harbor Redis Pool Exhausted",
                        "service_id": "harbor",
                        "solution_summary": "Restart harbor-core and check Redis clients.",
                        "symptom_keywords": ["redis", "504"],
                    }]
                }) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            rec = record_graphify_observation(
                obs_id="obs-harbor-504",
                service="harbor",
                summary="Harbor returned 504 on parallel image push",
                symptom="504 gateway timeout",
                root_cause="Redis session pool exhausted",
                workspace=ws,
                mirror_tier="personal",
                home=home,
            )
            self.assertEqual(rec["status"], "recorded")
            self.assertIsNotNone(rec["omnibus_mirror"])

            loaded = load_graphify_observations_and_playbooks(ws)
            self.assertEqual(len(loaded["observations"]), 1)
            self.assertEqual(len(loaded["playbooks"]), 1)

            # GitLabClient fails closed on placeholder host, cleartext HTTP, and path traversal.
            with self.assertRaises(GitLabError):
                GitLabClient(base_url="https://gitlab.example.com", token="tok").get("api/v4/projects")
            with self.assertRaises(GitLabError):
                GitLabClient(base_url="http://gitlab.company.internal", token="tok").get("api/v4/projects")
            with self.assertRaises(GitLabError):
                GitLabClient(base_url="https://gitlab.company.internal", token="tok").get("api/v4/../../etc/passwd")


if __name__ == "__main__":
    unittest.main()
