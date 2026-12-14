# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the System-1 Decision Tree and calibrated natural-language KG interpreter."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from omnibus_engine.harvesters.ask_engine import answer_graph_question
from omnibus_engine.kg.curator import (
    add_curated_edge,
    ask_unified_knowledge,
    query_unified_knowledge,
    record_jev_observation,
    upsert_curated_node,
)
from omnibus_engine.kg.system1_nl import (
    compile_graph_decision_tree,
    evaluate_intent_predicates,
    extract_nl_parameters,
    interpret_natural_language_query,
    register_predicate_scorer,
    tokenize_natural_language,
)
from omnibus_engine.mcp.app_ui import load_app_html
from omnibus_engine.mcp.server import OmnibusMCPServer

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"


def _sample_graph() -> dict[str, object]:
    return {
        "nodes": [
            {
                "id": "component:platform-gateway",
                "label": "Platform Gateway",
                "kind": "service",
                "tier": "company",
                "domain": "deployments_k8s",
                "summary": "Company ingress gateway handling mTLS certificate rotation and OIDC SSO.",
                "tags": ["gateway", "tls", "oidc", "company"],
                "primary_url": "https://git.company.example/platform/gateway",
                "metadata": {"owner": "platform-team"},
            },
            {
                "id": "component:payments-api",
                "label": "Payments API",
                "kind": "service",
                "tier": "group",
                "domain": "deployments_k8s",
                "summary": "Payments settlement API with PCI compliance boundary and canary rollouts.",
                "tags": ["payments", "pci", "canary"],
                "primary_url": "https://git.company.example/payments/payments-api",
                "control_plane_urls": [{"label": "Grafana", "url": "https://grafana.company.example/d/payments"}],
                "metadata": {"owner": "payments-team"},
            },
            {
                "id": "component:checkout-api",
                "label": "Checkout API",
                "kind": "service",
                "tier": "personal",
                "domain": "deployments_k8s",
                "summary": "Checkout microservice calling payments-api with Stripe webhooks and DLQ retries.",
                "tags": ["checkout", "webhooks", "dlq"],
                "metadata": {"owner": "checkout-team"},
            },
            {
                "id": "runbook:tls-rotation",
                "label": "TLS Certificate Rotation Runbook",
                "kind": "runbook",
                "tier": "company",
                "domain": "security",
                "summary": "Step-by-step procedure to rotate mTLS certificates on platform-gateway and payments-api.",
                "tags": ["tls", "cert", "rotation", "runbook"],
            },
        ],
        "edges": [
            {"source": "component:checkout-api", "target": "component:payments-api", "relation": "depends_on"},
            {"source": "component:payments-api", "target": "component:platform-gateway", "relation": "depends_on"},
            {"source": "runbook:tls-rotation", "target": "component:platform-gateway", "relation": "documents"},
        ],
        "observations": [
            {
                "id": "obs-0001",
                "subject_id": "component:checkout-api",
                "symptom": "checkout-api returning 503 during webhook retry storm after deploy",
                "resolution": "Drain checkout DLQ and increase payments-api connection pool ceiling.",
                "tags": ["503", "webhook", "dlq"],
                "tier": "personal",
            }
        ],
    }


class System1NaturalLanguageInterpreterTest(unittest.TestCase):
    def tearDown(self) -> None:
        register_predicate_scorer(None)

    def test_tokenization_parameters_and_dynamic_tree_compilation(self) -> None:
        tokens = tokenize_natural_language("How do we rotate TLS certs for PaymentsApi in payments-api?")
        self.assertIn("rotate", tokens)
        self.assertIn("tls", tokens)
        self.assertIn("certs", tokens)
        self.assertIn("payments-api", tokens)
        self.assertIn("payments", tokens)
        self.assertNotIn("how", tokens)
        self.assertNotIn("for", tokens)

        params = extract_nl_parameters("checkout-api returning 503 in namespace payments on branch fix/tls-retry")
        self.assertEqual(params.get("namespace"), "payments")
        self.assertEqual(params.get("branch"), "fix/tls-retry")
        self.assertIn("503", params.get("error_signals", []))

        tree = compile_graph_decision_tree(_sample_graph())
        self.assertEqual(tree["schema_version"], "omnibus.system1-tree.v1")
        self.assertEqual(tree["node_count"], 4)
        self.assertEqual(tree["observation_count"], 1)
        self.assertEqual(len(tree["tree_digest"]), 16)
        self.assertEqual(tree["tree_digest"], compile_graph_decision_tree(_sample_graph())["tree_digest"])

    def test_intent_routing_blast_radius_triage_ownership_and_escalation(self) -> None:
        graph = _sample_graph()

        # 1. Runbook / How-To intent bridges "certs" -> "certificate" & "TLS" -> "mTLS"
        r_runbook = interpret_natural_language_query("How do we rotate TLS certs for payments?", graph)
        self.assertFalse(r_runbook["ai_invoked"])
        self.assertEqual(r_runbook["llm_tokens"], 0)
        self.assertEqual(r_runbook["intent"]["id"], "runbook_how_to")
        self.assertFalse(r_runbook["escalate_to_system2"])
        self.assertEqual(r_runbook["matched_nodes"][0]["id"], "runbook:tls-rotation")
        self.assertGreater(r_runbook["confidence"], 0.65)
        self.assertGreaterEqual(r_runbook["entropy_bits"], 0.0)

        # 2. Blast-radius intent automatically performs 2-hop expansion around platform-gateway -> payments-api -> checkout-api
        r_blast = interpret_natural_language_query("What breaks if platform-gateway restarts?", graph)
        self.assertEqual(r_blast["intent"]["id"], "blast_radius")
        self.assertFalse(r_blast["escalate_to_system2"])
        self.assertEqual(r_blast["matched_nodes"][0]["id"], "component:platform-gateway")
        nbr_ids = {n["id"] for n in r_blast["neighbors"]}
        self.assertIn("component:payments-api", nbr_ids)
        self.assertIn("component:checkout-api", nbr_ids)

        # 3. Incident triage grounds directly into recorded operational observations
        r_triage = interpret_natural_language_query("checkout-api returning 503 after deploy", graph)
        self.assertEqual(r_triage["intent"]["id"], "incident_triage")
        self.assertFalse(r_triage["escalate_to_system2"])
        self.assertEqual(len(r_triage["matched_observations"]), 1)
        self.assertIn("Drain checkout DLQ", r_triage["answer"])

        # 4. Ownership lookup extracts owner metadata
        r_own = interpret_natural_language_query("Who owns payments-api?", graph)
        self.assertEqual(r_own["intent"]["id"], "ownership_lookup")
        self.assertIn("payments-team", r_own["answer"])
        self.assertTrue(any("grafana.company.example" in lnk["url"] for lnk in r_own["quick_links"]))

        # 5. Out-of-scope query fails closed with explicit System-2 escalation
        r_miss = interpret_natural_language_query("Why is the office espresso grinder blinking purple?", graph)
        self.assertTrue(r_miss["escalate_to_system2"])
        self.assertEqual(r_miss["escalation_reason"], "no_graph_match")
        self.assertEqual(r_miss["matched_nodes"], [])

        # 6. Backwards-compatible ask_engine wrapper exposes System-1 metadata cleanly
        legacy_ask = answer_graph_question("Who owns payments-api?", graph)
        self.assertFalse(legacy_ask["ai_invoked"])
        self.assertEqual(legacy_ask["intent"]["id"], "ownership_lookup")
        self.assertTrue(legacy_ask["matched_nodes"])

    def test_pluggable_predicate_scorer_only_fires_on_ambiguous_queries(self) -> None:
        calls: list[str] = []

        def _custom_scorer(question: str, _preds: list[dict[str, object]]) -> dict[str, float]:
            calls.append(question)
            return {"incident_triage": 0.91}

        register_predicate_scorer(_custom_scorer)
        # High-certainty deterministic phrase should NOT invoke external scorer.
        clear = evaluate_intent_predicates("What breaks if payments-api goes down?")
        self.assertEqual(clear["primary"]["id"], "blast_radius")
        self.assertFalse(clear["scorer_invoked"])
        self.assertEqual(calls, [])

        # Ambiguous conversational prompt with high entropy SHOULD invoke registered scorer.
        ambig = evaluate_intent_predicates("something feels weird with checkout latency today")
        self.assertTrue(ambig["scorer_invoked"])
        self.assertEqual(ambig["primary"]["id"], "incident_triage")
        self.assertEqual(len(calls), 1)

    def test_mcp_omnibus_ask_and_natural_language_query_across_tiers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            tiers = home / "tiers"
            data_dir = home / "data"
            for tier in ("company", "group", "personal"):
                (tiers / f"{tier}-skills").mkdir(parents=True)

            # Seed one overrideable skill and one locked company floor.
            (tiers / "company-skills" / "deploy-policy").mkdir()
            (tiers / "company-skills" / "deploy-policy" / "SKILL.md").write_text(
                "---\nid: deploy-policy\nname: Deploy Policy\ndescription: Company default rollout.\n---\n",
                encoding="utf-8",
                newline="\n",
            )
            (tiers / "personal-skills" / "deploy-policy").mkdir()
            (tiers / "personal-skills" / "deploy-policy" / "SKILL.md").write_text(
                "---\nid: deploy-policy\nname: Deploy Policy\ndescription: Personal canary rollout.\n---\n",
                encoding="utf-8",
                newline="\n",
            )
            (tiers / "company-skills" / "sec-floor").mkdir()
            (tiers / "company-skills" / "sec-floor" / "SKILL.md").write_text(
                "---\nid: sec-floor\nname: Security Floor\nnon_overridable: true\ndescription: Pinned floor.\n---\n",
                encoding="utf-8",
                newline="\n",
            )

            env_patch = {
                "OMNIBUS_HOME": str(home),
                "OMNIBUS_TIERS_DIR": str(tiers),
                "OMNIBUS_DATA_DIR": str(data_dir),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                upsert_curated_node(
                    {
                        "id": "component:payments-api",
                        "label": "Payments API",
                        "kind": "service",
                        "summary": "Settlement API with mTLS certificate rotation and canary deploys.",
                        "primary_url": "https://git.company.example/payments/api",
                        "metadata": {"owner": "payments-team"},
                    },
                    tier="group",
                    home=home,
                )
                upsert_curated_node(
                    {
                        "id": "component:checkout-api",
                        "label": "Checkout API",
                        "kind": "service",
                        "summary": "Checkout service depending on payments-api.",
                    },
                    tier="personal",
                    home=home,
                )
                add_curated_edge("component:checkout-api", "component:payments-api", "depends_on", tier="personal", home=home)
                record_jev_observation(
                    subject_id="component:payments-api",
                    symptom="payments-api 503 after TLS cert rotation",
                    resolution="Reload ingress TLS secret and verify CA bundle sync.",
                    tier="personal",
                    home=home,
                )

                # Direct curator NL query & ask helpers work across all tiers.
                q_nl = query_unified_knowledge("How do we rotate TLS certs for payments-api?", home=home)
                self.assertGreaterEqual(len(q_nl["matched_nodes"]), 1)
                self.assertEqual(q_nl["interpretation"]["intent"]["id"], "runbook_how_to")
                self.assertEqual(query_unified_knowledge("PRIVATE_CANARY_EXCLUDED", home=home)["matched_nodes"], [])

                ask_direct = ask_unified_knowledge("What breaks if payments-api restarts?", home=home)
                self.assertEqual(ask_direct["intent"]["id"], "blast_radius")
                self.assertTrue(any(n["id"] == "component:checkout-api" for n in ask_direct["neighbors"]))

                # MCP omnibus_ask handles governance override questions and logs metrics.
                srv = OmnibusMCPServer(data_dir=data_dir)
                gov_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "omnibus_ask",
                        "arguments": {"question": "Which skill overrides deploy-policy and what is locked?"},
                    },
                })
                assert gov_resp is not None
                self.assertFalse(gov_resp["result"]["isError"])
                sc = gov_resp["result"]["structuredContent"]
                self.assertEqual(sc["intent"]["id"], "governance_override")
                self.assertEqual(sc["overrides_summary"]["overrides_count"], 1)
                self.assertEqual(sc["overrides_summary"]["locks_count"], 1)
                self.assertIn("System-1 Answer", gov_resp["result"]["content"][0]["text"])

                # Bad empty question fails closed cleanly.
                bad_resp = srv.handle_request({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "omnibus_ask", "arguments": {"question": "   "}},
                })
                assert bad_resp is not None
                self.assertTrue(bad_resp["result"]["isError"])

        html = load_app_html()
        self.assertIn('id="askBtn"', html)
        self.assertIn('id="askDrawer"', html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("innerHTML", html)

    def test_system1_nl_runs_standalone_without_optional_meshworks(self) -> None:
        probe_code = """
import sys
class _BlockMeshworks:
    def find_spec(self, fullname, path, target=None):
        if fullname == "meshworks" or fullname.startswith("meshworks."):
            raise ImportError("meshworks intentionally blocked")
        return None
sys.meta_path.insert(0, _BlockMeshworks())

from omnibus_engine.kg.system1_nl import interpret_natural_language_query

graph = {
    "nodes": [
        {"id": "svc:payments", "label": "Payments API", "kind": "service", "tier": "group", "summary": "Handles mTLS cert rotation and settlement."},
        {"id": "svc:checkout", "label": "Checkout API", "kind": "service", "tier": "personal", "summary": "Calls payments API."},
    ],
    "edges": [{"source": "svc:checkout", "target": "svc:payments", "relation": "depends_on"}],
    "observations": [{"id": "obs-1", "subject_id": "svc:payments", "symptom": "503 timeout", "resolution": "Restart worker pool."}],
}
res = interpret_natural_language_query("What breaks if payments restarts?", graph)
assert res["meshworks_enriched"] is False
assert res["intent"]["id"] == "blast_radius"
assert res["llm_tokens"] == 0
assert res["escalate_to_system2"] is False
assert any(n["id"] == "svc:checkout" for n in res["neighbors"])
print("SYSTEM1_STANDALONE_OK")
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
        self.assertIn("SYSTEM1_STANDALONE_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
