# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Kubernetes TokenReview auth, fail-closed require-auth, and live cluster harvesters."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from omnibus_engine.api.auth import (
    build_k8s_token_reviewer,
    is_allowed_host_header,
    is_live_api_authorized,
)
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.harvesters.live_loader import collect_live_cluster_graph
from omnibus_engine.kg.curator import load_tier_graph
from omnibus_engine.kg.graph import to_spatial_graph_contract
from omnibus_engine.store.sqlite_store import SQLiteStore


class TestK8sTokenReviewAndLiveHarvesters(unittest.TestCase):
    def test_k8s_token_reviewer_verifies_audience_and_allowed_subject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reviewer_token_file = Path(tmp) / "reviewer-token"
            reviewer_token_file.write_text("reviewer-sa-jwt\n", encoding="utf-8")

            captured_payloads: list[dict] = []

            def fake_opener(req, _ssl_ctx, _timeout):  # type: ignore[no-untyped-def]
                body = json.loads(req.data.decode("utf-8"))
                captured_payloads.append(body)
                tok = body["spec"]["token"]
                if tok == "valid-opscryer-jwt":
                    resp = {
                        "status": {
                            "authenticated": True,
                            "user": {
                                "username": "system:serviceaccount:opscryer-dev:opscryer",
                                "groups": ["system:serviceaccounts:opscryer-dev"],
                            },
                        }
                    }
                    return 201, json.dumps(resp).encode("utf-8")
                if tok == "wrong-sa-jwt":
                    resp = {
                        "status": {
                            "authenticated": True,
                            "user": {"username": "system:serviceaccount:other:intruder", "groups": []},
                        }
                    }
                    return 201, json.dumps(resp).encode("utf-8")
                return 201, json.dumps({"status": {"authenticated": False}}).encode("utf-8")

            env = {
                "KUBERNETES_SERVICE_HOST": "10.96.0.1",
                "KUBERNETES_SERVICE_PORT": "443",
                "OMNIBUS_K8S_REVIEWER_TOKEN_FILE": str(reviewer_token_file),
                "OMNIBUS_K8S_TOKENREVIEW_AUDIENCE": "omnibus-live-api",
                "OMNIBUS_K8S_ALLOWED_SUBJECTS": "system:serviceaccount:opscryer-dev:opscryer",
            }
            reviewer = build_k8s_token_reviewer(env, opener=fake_opener, cache_ttl_seconds=30.0)
            self.assertIsNotNone(reviewer)
            assert reviewer is not None

            ok = is_live_api_authorized(
                {"Authorization": "Bearer valid-opscryer-jwt"},
                k8s_reviewer=reviewer,
                allow_anonymous=False,
            )
            self.assertTrue(ok["authenticated"])
            self.assertEqual(ok["mode"], "k8s_tokenreview")
            self.assertEqual(ok["subject"], "system:serviceaccount:opscryer-dev:opscryer")
            self.assertEqual(captured_payloads[0]["spec"]["audiences"], ["omnibus-live-api"])

            # Cached second call should not hit TokenReview again.
            ok_cached = is_live_api_authorized(
                {"Authorization": "Bearer valid-opscryer-jwt"},
                k8s_reviewer=reviewer,
                allow_anonymous=False,
            )
            self.assertTrue(ok_cached["authenticated"])
            self.assertEqual(len(captured_payloads), 1)

            # Wrong ServiceAccount subject must fail closed.
            denied_sa = is_live_api_authorized(
                {"Authorization": "Bearer wrong-sa-jwt"},
                k8s_reviewer=reviewer,
                allow_anonymous=False,
            )
            self.assertFalse(denied_sa["authenticated"])

            # Missing header must fail closed when allow_anonymous=False.
            denied_anon = is_live_api_authorized({}, k8s_reviewer=reviewer, allow_anonymous=False)
            self.assertFalse(denied_anon["authenticated"])

    def test_wildcard_allowed_hosts_and_cluster_dns(self) -> None:
        extra = {"*.example.internal", "*.dev.example.internal"}
        self.assertTrue(is_allowed_host_header("omnibus.example.internal", bound_host="0.0.0.0", extra_allowed=extra))
        self.assertTrue(is_allowed_host_header("brain.dev.example.internal:443", bound_host="0.0.0.0", extra_allowed=extra))
        self.assertTrue(
            is_allowed_host_header("brain.brain-dev.svc.cluster.local:8091", bound_host="0.0.0.0", extra_allowed=extra)
        )
        # Kubelet pod-IP HTTP health probes (e.g. 10.244.x.x:8091) must succeed while IMDS/public hosts fail closed.
        self.assertTrue(is_allowed_host_header("10.244.40.28:8091", bound_host="0.0.0.0", extra_allowed=extra))
        self.assertFalse(is_allowed_host_header("169.254.169.254:8091", bound_host="0.0.0.0", extra_allowed=extra))
        self.assertFalse(is_allowed_host_header("evil.outside.test", bound_host="0.0.0.0", extra_allowed=extra))

    def test_curated_kg_v1_dict_nodes_and_live_loader_dev_rbac_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kg_file = root / "curated-graph.json"
            kg_file.write_text(
                json.dumps(
                    {
                        "schema_version": "brain-curated-kg/v1",
                        "tier": "company",
                        "nodes": {
                            "hw-storage": {
                                "label": "Hardware: Storage Node",
                                "kind": "physical_hardware",
                                "domain": "hardware_topology",
                                "summary": "Primary ZFS storage appliance.",
                                "primary_url": "https://metrics.example.internal/d/storage",
                                "control_plane_urls": [
                                    {
                                        "label": "Storage Dashboard",
                                        "url": "https://metrics.example.internal/d/storage",
                                        "system": "grafana",
                                    }
                                ],
                            }
                        },
                        "edges": [],
                    }
                ),
                encoding="utf-8",
            )
            sa_token = root / "sa-token"
            sa_token.write_text("k8s-readonly-jwt", encoding="utf-8")

            harvester_cfg = root / "harvesters.json"
            harvester_cfg.write_text(
                json.dumps(
                    {
                        "profile": "cluster-test",
                        "plugins": [
                            {
                                "type": "kubernetes_live",
                                "enabled": True,
                                "config": {
                                    "sa_token_path": str(sa_token),
                                    "exclude_namespaces": ["kube-system"],
                                    "service_links": {
                                        "opscryer-dev/opscryer": [
                                            {
                                                "label": "OpsCryer Dev UI",
                                                "url": "https://opscryer.dev.example.internal",
                                                "system": "web",
                                            }
                                        ]
                                    },
                                },
                            },
                            {
                                "type": "http_probes",
                                "enabled": True,
                                "config": {
                                    "targets": [
                                        {
                                            "name": "opscryer-dev",
                                            "url": "http://opscryer.opscryer-dev.svc.cluster.local:8088/healthz",
                                            "node_id": "k8s-deploy-opscryer-dev-opscryer",
                                            "primary_url": "https://opscryer.dev.example.internal",
                                        }
                                    ]
                                },
                            },
                            {
                                "type": "brain_curated_kg",
                                "enabled": True,
                                "config": {"tier_paths": {"company": str(kg_file)}},
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Verify v1 dict-keyed curated KG loader normalization.
            loaded_tier = load_tier_graph("company", explicit_path=kg_file)
            self.assertEqual(len(loaded_tier["nodes"]), 1)
            self.assertEqual(loaded_tier["nodes"][0]["id"], "hw-storage")

            def fake_fetcher(url, _headers, _ssl_ctx, _timeout):  # type: ignore[no-untyped-def]
                if url.endswith("/api/v1/nodes") or url.endswith("/api/v1/namespaces"):
                    # Simulate dev least-privilege Role where cluster-wide listing is 403.
                    return 403, b""
                if url.endswith("/apis/apps/v1/namespaces/opscryer-dev/deployments"):
                    return 200, json.dumps(
                        {
                            "items": [
                                {
                                    "metadata": {"name": "opscryer"},
                                    "spec": {"replicas": 1},
                                    "status": {"readyReplicas": 1},
                                }
                            ]
                        }
                    ).encode("utf-8")
                if url.endswith("/healthz"):
                    return 200, b'{"status":"ok"}'
                return 403, b""

            env = {
                "OMNIBUS_ORG_NAME": "Platform Engineering",
                "OMNIBUS_COMPANY_KG_FILE": str(kg_file),
                "OMNIBUS_HARVESTER_CONFIG": str(harvester_cfg),
                "KUBERNETES_SERVICE_HOST": "10.96.0.1",
                "KUBERNETES_SERVICE_PORT": "443",
                "OMNIBUS_TRUTH_MODE": "1",
            }
            live_graph = collect_live_cluster_graph(env, http_fetcher=fake_fetcher)
            self.assertIsNotNone(live_graph)
            assert live_graph is not None
            ids = {n["id"] for n in live_graph["nodes"]}
            self.assertIn("org-root", ids)
            self.assertIn("hw-storage", ids)
            self.assertIn("k8s-ns-opscryer-dev", ids)
            self.assertIn("k8s-deploy-opscryer-dev-opscryer", ids)

            # Verify spatial graph contract preserves control_plane_urls.
            spatial = to_spatial_graph_contract(live_graph, source_id="live-cluster")
            hw_node = next(n for n in spatial["nodes"] if n["id"] == "hw-storage")
            self.assertEqual(hw_node["control_plane_urls"][0]["system"], "grafana")
            deploy_node = next(n for n in spatial["nodes"] if n["id"] == "k8s-deploy-opscryer-dev-opscryer")
            self.assertEqual(deploy_node["primary_url"], "https://opscryer.dev.example.internal")

            # Verify OmnibusAPIService omits synthetic ai-foundations concepts in truth mode when live graph loads.
            store = SQLiteStore(root / "state")
            try:
                svc = OmnibusAPIService(store)
                with patch.dict("os.environ", env, clear=False), patch(
                    "omnibus_engine.api.service.collect_live_cluster_graph",
                    return_value=live_graph,
                ):
                    catalog = svc.graph_catalog()
            finally:
                store.close()
            cat_ids = {n["id"] for n in catalog["nodes"]}
            self.assertIn("hw-storage", cat_ids)
            self.assertIn("k8s-deploy-opscryer-dev-opscryer", cat_ids)
            self.assertNotIn("concept:aead-envelope", cat_ids)


if __name__ == "__main__":
    unittest.main()
