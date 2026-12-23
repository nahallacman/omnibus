# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Step 6 live cluster harvesters (K8s, Prometheus GPU/alerts, GitLab, Harbor, Backstage) and API parity."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import unquote

from tests._asgi_client import ASGIClient

from omnibus_engine.api.app import create_app
from omnibus_engine.api.auth import extract_delegated_tokens
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.harvesters.live_loader import collect_live_cluster_graph
from omnibus_engine.store.factory import create_store


class TestLiveClusterHarvestersAndApiParity(unittest.TestCase):
    def test_live_cluster_harvesters_k8s_gpu_prom_gitlab_harbor_backstage_and_probes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sa_tok = root / "sa.token"
            sa_tok.write_text("k8s-sa-token", encoding="utf-8", newline="\n")
            cfg_path = root / "harvesters.json"
            cfg_path.write_text(
                json.dumps({
                    "plugins": [
                        {
                            "type": "kubernetes_live",
                            "config": {
                                "sa_token_path": str(sa_tok),
                                "grafana_base_url": "https://grafana.example.org",
                                "grafana_node_dashboard_path": "/d/node?var-node={ip}",
                                "argocd_base_url": "https://argocd.example.org",
                            },
                        },
                        {
                            "type": "prometheus_metrics",
                            "config": {
                                "api_url": "https://prometheus.example.org",
                                "grafana_base_url": "https://grafana.example.org",
                            },
                        },
                        {
                            "type": "gitlab_direct",
                            "config": {
                                "api_url": "https://gitlab.example.org/api/v4",
                                "projects": ["platform/omnibus", "sec/private"],
                            },
                        },
                        {
                            "type": "harbor_registry",
                            "config": {
                                "api_url": "https://harbor.example.org/api/v2.0",
                                "projects": ["platform"],
                            },
                        },
                        {
                            "type": "backstage_catalog",
                            "config": {"base_url": "https://backstage.example.org"},
                        },
                        {
                            "type": "http_probes",
                            "config": {
                                "probes": [{"name": "gateway", "url": "https://gateway.example.org/healthz"}],
                                "targets": [{"name": "docs", "url": "https://docs.example.org/"}],
                            },
                        },
                    ]
                }),
                encoding="utf-8",
                newline="\n",
            )

            def fake_fetcher(url: str, headers: dict, _ssl_ctx, _timeout: float) -> tuple[int, bytes]:
                u = unquote(url)
                if "/api/v1/nodes" in u:
                    return 200, json.dumps({
                        "items": [
                            {
                                "metadata": {"name": "gpu-node-1"},
                                "status": {
                                    "conditions": [{"type": "Ready", "status": "True"}],
                                    "addresses": [{"type": "InternalIP", "address": "10.0.0.10"}],
                                    "capacity": {"cpu": "16", "memory": "64Gi", "nvidia.com/gpu": "2"},
                                },
                            },
                            {
                                "metadata": {"name": "cpu-node-2"},
                                "status": {
                                    "conditions": [{"type": "Ready", "status": "True"}],
                                    "addresses": [{"type": "InternalIP", "address": "10.0.0.11"}],
                                    "capacity": {"cpu": "8", "memory": "32Gi"},
                                },
                            },
                        ]
                    }).encode("utf-8")
                if "/httproutes" in u:
                    return 200, json.dumps({
                        "items": [
                            {
                                "metadata": {"namespace": "omnibus-prod"},
                                "spec": {
                                    "hostnames": ["omnibus.example.org"],
                                    "rules": [{"backendRefs": [{"name": "omnibus-api"}]}],
                                },
                            }
                        ]
                    }).encode("utf-8")
                if "/ingresses" in u:
                    return 200, json.dumps({"items": []}).encode("utf-8")
                if "/api/v1/pods" in u:
                    return 200, json.dumps({
                        "items": [
                            {
                                "metadata": {
                                    "name": "omnibus-api-abc",
                                    "namespace": "omnibus-prod",
                                    "labels": {"app.kubernetes.io/name": "omnibus-api"},
                                },
                                "spec": {"nodeName": "gpu-node-1"},
                                "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                            },
                            {
                                "metadata": {
                                    "name": "worker-crash-1",
                                    "namespace": "omnibus-prod",
                                    "labels": {"app": "worker-svc"},
                                },
                                "spec": {"nodeName": "cpu-node-2"},
                                "status": {
                                    "phase": "Running",
                                    "containerStatuses": [{"ready": False, "restartCount": 7, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}],
                                },
                            },
                        ]
                    }).encode("utf-8")
                if "/api/v1/namespaces" in u:
                    return 200, json.dumps({"items": [{"metadata": {"name": "omnibus-prod"}}]}).encode("utf-8")
                if "/namespaces/omnibus-prod/deployments" in u:
                    return 200, json.dumps({
                        "items": [
                            {
                                "metadata": {
                                    "name": "omnibus-api",
                                    "labels": {"argocd.argoproj.io/instance": "omnibus-prod"},
                                },
                                "spec": {"replicas": 2},
                                "status": {"readyReplicas": 2},
                            },
                            {
                                "metadata": {"name": "worker-svc"},
                                "spec": {"replicas": 1},
                                "status": {"readyReplicas": 0},
                            },
                        ]
                    }).encode("utf-8")
                if "/statefulsets" in u:
                    return 200, json.dumps({"items": []}).encode("utf-8")
                if "prometheus.example.org/api/v1/query" in u:
                    if "node_cpu_seconds_total" in u:
                        return 200, json.dumps({"data": {"result": [
                            {"metric": {"node": "gpu-node-1"}, "value": [1, "42.5"]},
                            {"metric": {"node": "cpu-node-2"}, "value": [1, "20.0"]},
                        ]}}).encode("utf-8")
                    if "node_memory_MemAvailable_bytes" in u:
                        return 200, json.dumps({"data": {"result": [{"metric": {"node": "gpu-node-1"}, "value": [1, "61.0"]}]}}).encode("utf-8")
                    if "DCGM_FI_DEV_GPU_UTIL" in u:
                        return 200, json.dumps({"data": {"result": [{"metric": {"Hostname": "gpu-node-1"}, "value": [1, "73.0"]}]}}).encode("utf-8")
                    if "DCGM_FI_DEV_FB_USED" in u:
                        return 200, json.dumps({"data": {"result": [{"metric": {"Hostname": "gpu-node-1"}, "value": [1, "12000"]}]}}).encode("utf-8")
                    if "DCGM_FI_DEV_FB_FREE" in u:
                        return 200, json.dumps({"data": {"result": [{"metric": {"Hostname": "gpu-node-1"}, "value": [1, "12000"]}]}}).encode("utf-8")
                    if "DCGM_FI_DEV_GPU_TEMP" in u:
                        return 200, json.dumps({"data": {"result": [{"metric": {"Hostname": "gpu-node-1"}, "value": [1, "68"]}]}}).encode("utf-8")
                    return 200, json.dumps({"data": {"result": []}}).encode("utf-8")
                if "prometheus.example.org/api/v1/alerts" in u:
                    return 200, json.dumps({"data": {"alerts": [{
                        "state": "firing",
                        "labels": {"alertname": "PodCrashLoop", "severity": "critical", "namespace": "omnibus-prod", "deployment": "worker-svc"},
                        "annotations": {"summary": "worker-svc crash looping"},
                    }]}}).encode("utf-8")
                if "gitlab.example.org/api/v4/projects/sec/private" in u:
                    return 403, b""
                if "gitlab.example.org/api/v4/projects/platform/omnibus/pipelines" in u:
                    return 200, json.dumps([{"status": "success", "web_url": "https://gitlab.example.org/platform/omnibus/-/pipelines/1"}]).encode("utf-8")
                if "gitlab.example.org/api/v4/projects/platform/omnibus/merge_requests" in u:
                    return 200, json.dumps([{"iid": 12, "title": "feat: omnibus"}]).encode("utf-8")
                if "gitlab.example.org/api/v4/projects/platform/omnibus" in u:
                    return 200, json.dumps({"web_url": "https://gitlab.example.org/platform/omnibus"}).encode("utf-8")
                if "harbor.example.org/api/v2.0/health" in u:
                    return 200, json.dumps({"status": "healthy"}).encode("utf-8")
                if "harbor.example.org/api/v2.0/projects" in u:
                    return 200, json.dumps([{"name": "platform", "repo_count": 7}]).encode("utf-8")
                if "backstage.example.org/api/catalog/entities" in u:
                    return 200, json.dumps([{
                        "kind": "Component",
                        "metadata": {"name": "omnibus", "namespace": "default", "description": "KG Engine"},
                        "relations": [{"type": "ownedBy", "targetRef": "group:default/platform-eng"}],
                    }]).encode("utf-8")
                return 200, b'{"ok":true}'

            env = {
                "KUBERNETES_SERVICE_HOST": "10.96.0.1",
                "KUBERNETES_SERVICE_PORT": "443",
                "OMNIBUS_HARVESTER_CONFIG": str(cfg_path),
            }
            graph = collect_live_cluster_graph(
                env,
                http_fetcher=fake_fetcher,
                delegated_tokens={"gitlab": "tok-gl", "prometheus": "tok-prom"},
            )
            self.assertIsNotNone(graph)
            assert graph is not None
            by_id = {n["id"]: n for n in graph["nodes"]}

            # K8s + Prometheus GPU telemetry merged onto gpu-node-1 with COMPLETE exporter_status
            gpu_node = by_id["k8s-node-gpu-node-1"]
            self.assertEqual(gpu_node["metrics"]["exporter_status"], "COMPLETE")
            self.assertEqual(gpu_node["metrics"]["gpu_util_pct"], 73.0)
            self.assertEqual(gpu_node["metrics"]["gpu_vram_pct"], 50.0)
            # cpu-node-2 has CPU only -> PARTIAL_EXPORTERS and honest UNAVAILABLE_NO_EXPORTER for GPU
            cpu_node = by_id["k8s-node-cpu-node-2"]
            self.assertEqual(cpu_node["metrics"]["exporter_status"], "PARTIAL_EXPORTERS")
            self.assertEqual(cpu_node["metrics"]["gpu_status"], "UNAVAILABLE_NO_EXPORTER")

            # K8s HTTPRoute URL + CrashLoopBackOff fault + firing alert
            self.assertEqual(by_id["k8s-deploy-omnibus-prod-omnibus-api"]["primary_url"], "https://omnibus.example.org")
            self.assertEqual(by_id["k8s-deploy-omnibus-prod-worker-svc"]["status"], "failed")
            self.assertIn("alert-podcrashloop-omnibus-prod", by_id)

            # GitLab CI VERIFIED_PASS + 403 skeleton suppression
            self.assertEqual(by_id["test-ci-platform-omnibus"]["test_results"]["verification_state"], "VERIFIED_PASS")
            self.assertNotIn("proj-sec-private", by_id)

            # Harbor, Backstage, and both probes/targets HTTP probes present
            self.assertEqual(by_id["dep-registry-platform"]["metrics"]["repo_count"], 7)
            self.assertIn("backstage-component-default-omnibus", by_id)
            self.assertIn("probe-gateway", by_id)
            self.assertIn("probe-docs", by_id)
            self.assertEqual(graph["telemetry_summary"]["gpu_hosts_measured"], 1)
            self.assertEqual(graph["telemetry_summary"]["firing_alerts_count"], 1)
            self.assertEqual(graph["telemetry_summary"]["open_mrs_count"], 1)

    def test_delegated_headers_and_fastapi_get_ask_scope_live_rts_currencies(self) -> None:
        toks = extract_delegated_tokens({
            "X-Omnibus-Delegated-Token": "tok-omni",
            "X-Brain-Delegated-Token": "tok-legacy",
            "X-Omnibus-Delegated-Tokens": json.dumps({"gitlab": "gl-1", "prometheus": "pr-1"}),
            "X-Backstage-Token": "bs-1",
        })
        self.assertEqual(toks["default"], "tok-omni")
        self.assertEqual(toks["gitlab"], "gl-1")
        self.assertEqual(toks["prometheus"], "pr-1")
        self.assertEqual(toks["backstage"], "bs-1")

        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("fastapi optional [server] extra not installed")

        with tempfile.TemporaryDirectory() as tmp:
            store = create_store(str(Path(tmp) / "state"))
            try:
                store.upsert_kg_node({"id": "svc:payments", "label": "Payments API", "kind": "service", "status": "healthy"})
                svc = OmnibusAPIService(store)
                svc.upsert_scope({"id": "core", "name": "Core", "sources": ["omnibus-kg"]})
                app = create_app(svc, static_tokens={"secret-token"})
                client = ASGIClient(app)
                hdrs = {"Authorization": "Bearer secret-token"}

                r_ask = client.get("/api/v1/ask?q=payments&live=0", headers=hdrs)
                self.assertEqual(r_ask.status_code, 200)
                self.assertEqual(len(r_ask.json()["matched_nodes"]), 1)

                r_graph = client.get("/api/v1/opscryer/graph?scope=core&live=1", headers=hdrs)
                self.assertEqual(r_graph.status_code, 200)
                body = r_graph.json()
                self.assertEqual(body["active_scope"], "core")
                self.assertIn("rts_currencies", body)
                self.assertGreaterEqual(body["rts_currencies"]["total_nodes"], 1)

                # Poller start/stop lifecycle
                self.assertTrue(svc.start_live_poller(interval_seconds=60.0))
                svc.stop_live_poller()
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
