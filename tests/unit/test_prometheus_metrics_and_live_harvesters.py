# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Prometheus /metrics exposition, Envoy fail-closed auth, and hardened live harvesters."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from urllib.parse import unquote

from omnibus_engine.api.app import _is_cluster_internal_host, create_app
from omnibus_engine.api.prometheus_metrics import render_prometheus_metrics
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.harvesters.live_plugins import (
    harvest_gitlab_live,
    harvest_harbor_live,
    harvest_prometheus_live,
)
from omnibus_engine.mcp.metrics import MetricsLedger
from omnibus_engine.store.sqlite_store import SQLiteStore
from tests._asgi_client import ASGIClient

_AUTH_ENV_KEYS: tuple[str, ...] = (
    "OMNIBUS_API_TOKEN",
    "OMNIBUS_LIVE_API_TOKEN",
    "OMNIBUS_OIDC_ISSUER",
    "OMNIBUS_OIDC_JWKS_URI",
    "OMNIBUS_OIDC_AUDIENCE",
    "OMNIBUS_K8S_TOKENREVIEW_ENABLED",
    "OMNIBUS_LIVE_API_AUTH_MODES",
    "OMNIBUS_API_AUTH_MODES",
    "OMNIBUS_ALLOW_INSECURE_LOCAL_ANON",
    "OMNIBUS_ALLOWED_HOSTS",
    "OMNIBUS_ALLOWED_ORIGINS",
    "OMNIBUS_METRICS_PUBLIC",
)


class TestPrometheusMetricsAndLiveHarvesters(unittest.TestCase):
    def test_render_prometheus_metrics_format_and_label_escaping(self) -> None:
        secret_tok = "Bearer " + "SyntheticSecretToken12345"
        text = render_prometheus_metrics(
            {
                "version": f'2.3.0\\rc1"test\n{secret_tok}',
                "backend": "sqlite",
                "counts": {"kg_edges": 7, "tasks": 3, "mrs": 2, "scopes": 1},
                "sequence": 42,
            },
            {"company": 5, "group": 2, "personal": 9},
            live_summary={"gpu_hosts_measured": 4, "firing_alerts_count": 1, "open_mrs_count": 6},
            metrics_summary={
                "decision_cascade": {"decisions_total": 18},
                "context_efficiency": {"estimated_tokens_saved": 12000, "estimated_usd_saved": 0.036},
            },
        )
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("SyntheticSecretToken12345", text)
        self.assertIn("# HELP omnibus_up", text)
        self.assertIn("# TYPE omnibus_up gauge", text)
        self.assertIn("omnibus_up 1", text)
        self.assertIn('omnibus_info{version="2.3.0\\\\rc1\\"test\\nBearer [REDACTED_TOKEN]",backend="sqlite"} 1', text)
        self.assertIn('omnibus_kg_nodes_total{tier="company"} 5', text)
        self.assertIn('omnibus_kg_nodes_total{tier="group"} 2', text)
        self.assertIn('omnibus_kg_nodes_total{tier="personal"} 9', text)
        self.assertIn("omnibus_kg_edges_total 7", text)
        self.assertIn("omnibus_tasks_total 3", text)
        self.assertIn("omnibus_mrs_total 2", text)
        self.assertIn("omnibus_scopes_total 1", text)
        self.assertIn("omnibus_store_sequence 42", text)
        self.assertIn("omnibus_live_gpu_hosts_measured 4", text)
        self.assertIn("omnibus_live_firing_alerts 1", text)
        self.assertIn("omnibus_live_open_mrs 6", text)
        self.assertIn("# TYPE omnibus_decision_cascade_total counter", text)
        self.assertIn("omnibus_decision_cascade_total 18", text)
        self.assertIn("# TYPE omnibus_tokens_saved_total counter", text)
        self.assertIn("omnibus_tokens_saved_total 12000", text)
        self.assertIn("omnibus_estimated_usd_saved 0.0360", text)

    def test_service_prometheus_metrics_text_uses_cached_live_and_ledger_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = SQLiteStore(root / "metrics.db")
            try:
                store.upsert_kg_node({"id": "n-co", "label": "Co", "kind": "service"}, tier="company")
                store.upsert_kg_node({"id": "n-per", "label": "Per", "kind": "service"}, tier="personal")
                store.add_kg_edge({"source": "n-co", "target": "n-per", "relation": "relates_to"}, tier="personal")
                store.save_task({"id": "t-1", "title": "Task 1", "status": "open"})
                store.save_mr({"id": "mr-1", "title": "MR 1", "state": "open"})
                store.set_cached_snapshot(
                    "live_cluster:graph",
                    {
                        "nodes": [{"id": "live-1"}],
                        "telemetry_summary": {
                            "gpu_hosts_measured": 3,
                            "firing_alerts_count": 2,
                            "open_mrs_count": 4,
                        },
                    },
                    ttl_seconds=60.0,
                )
                data_dir = root / "data"
                ledger = MetricsLedger(data_dir / "omnibus_metrics.jsonl")
                ledger.record(
                    "mcp_call",
                    tool="omnibus_decide",
                    ok=True,
                    bytes_avoided=4000,
                    layer_resolved="0A",
                    target_tier="personal",
                )
                svc = OmnibusAPIService(store, include_local_tiers=False)
                with mock.patch.dict(os.environ, {"OMNIBUS_DATA_DIR": str(data_dir)}), mock.patch(
                    "omnibus_engine.api.service.collect_live_cluster_graph",
                    side_effect=AssertionError("scrape must not trigger live network harvest"),
                ):
                    out = svc.prometheus_metrics_text()

                self.assertIn('omnibus_kg_nodes_total{tier="company"} 1', out)
                self.assertIn('omnibus_kg_nodes_total{tier="group"} 0', out)
                self.assertIn('omnibus_kg_nodes_total{tier="personal"} 1', out)
                self.assertIn("omnibus_kg_edges_total 1", out)
                self.assertIn("omnibus_tasks_total 1", out)
                self.assertIn("omnibus_mrs_total 1", out)
                self.assertIn("omnibus_live_gpu_hosts_measured 3", out)
                self.assertIn("omnibus_live_firing_alerts 2", out)
                self.assertIn("omnibus_live_open_mrs 4", out)
                self.assertIn("omnibus_decision_cascade_total 1", out)
                self.assertIn("omnibus_tokens_saved_total 1000", out)
            finally:
                store.close()

    def test_fastapi_metrics_auth_default_401_and_public_opt_in_envoy_fail_closed(self) -> None:
        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("fastapi optional [server] extra not installed")

        self.assertTrue(_is_cluster_internal_host("omnibus.omnibus-dev.svc.cluster.local:8091"))
        self.assertTrue(_is_cluster_internal_host("prom.monitoring.cluster.local"))
        self.assertTrue(_is_cluster_internal_host("10.42.0.15:8091"))
        self.assertTrue(_is_cluster_internal_host("127.0.0.1:8091"))
        self.assertTrue(_is_cluster_internal_host("localhost"))
        self.assertFalse(_is_cluster_internal_host("omnibus.example.org"))
        self.assertFalse(_is_cluster_internal_host("169.254.169.254"))
        self.assertFalse(_is_cluster_internal_host("[::ffff:169.254.169.254]:8091"))
        self.assertFalse(_is_cluster_internal_host(".svc.cluster.local"))
        self.assertFalse(_is_cluster_internal_host("svc.cluster.local"))
        self.assertFalse(_is_cluster_internal_host("..cluster.local"))
        self.assertFalse(_is_cluster_internal_host("cluster.local"))
        self.assertFalse(_is_cluster_internal_host("evil@omnibus.svc.cluster.local"))
        self.assertFalse(_is_cluster_internal_host("omnibus.svc.cluster.local."))
        self.assertFalse(_is_cluster_internal_host("[fe80::1%eth0]:8091"))
        self.assertTrue(_is_cluster_internal_host("[::1]:8091"))
        self.assertTrue(_is_cluster_internal_host("[::ffff:10.42.0.15]:8091"))

        clean_env = {k: "" for k in _AUTH_ENV_KEYS}
        clean_env["OMNIBUS_LIVE_API_AUTH_MODES"] = "none"
        with mock.patch.dict(os.environ, clean_env), tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "api.db")
            try:
                svc = OmnibusAPIService(store, include_local_tiers=False)
                app = create_app(
                    svc,
                    bound_host="0.0.0.0",
                    static_tokens={"prom-secret"},
                    allowed_hosts={"omnibus.example.org", "omnibus.omnibus-dev.svc.cluster.local", "10.42.0.15"},
                )
                client = ASGIClient(app, base_url="http://127.0.0.1:8091")

                # Default: /metrics requires bearer authentication even for localhost / cluster Host.
                unauth = client.get("/metrics")
                self.assertEqual(unauth.status_code, 401)
                self.assertEqual(unauth.headers.get("www-authenticate"), "Bearer")

                authed = client.get("/metrics", headers={"Authorization": "Bearer prom-secret"})
                self.assertEqual(authed.status_code, 200)
                self.assertTrue(authed.headers.get("content-type", "").startswith("text/plain; version=0.0.4"))
                self.assertIn("omnibus_up 1", authed.text)

                # With OMNIBUS_METRICS_PUBLIC=1, only unproxied cluster-internal requests are permitted unauthenticated.
                with mock.patch.dict(os.environ, {"OMNIBUS_METRICS_PUBLIC": "1"}):
                    for internal_host in (
                        "omnibus.omnibus-dev.svc.cluster.local:8091",
                        "10.42.0.15:8091",
                        "127.0.0.1:8091",
                        "localhost",
                    ):
                        resp_ok = client.get("/metrics", headers={"Host": internal_host})
                        self.assertEqual(resp_ok.status_code, 200, f"Expected 200 for internal Host {internal_host}")
                        self.assertIn("omnibus_up 1", resp_ok.text)

                    # External or spoofed/IPv4-mapped link-local Host without auth MUST fail closed with 401.
                    ext_unauth = client.get("/metrics", headers={"Host": "omnibus.example.org"})
                    self.assertEqual(ext_unauth.status_code, 401)
                    for spoofed_host in (
                        "[::ffff:169.254.169.254]:8091",
                        ".svc.cluster.local",
                        "..cluster.local",
                        "evil@omnibus.svc.cluster.local",
                    ):
                        spoofed_resp = client.get("/metrics", headers={"Host": spoofed_host})
                        self.assertIn(
                            spoofed_resp.status_code,
                            {401, 403},
                            f"Spoofed/IPv4-mapped IMDS Host {spoofed_host} must fail closed",
                        )

                    # Any proxy/Envoy forwarding header on an internal Host MUST fail closed with 401.
                    for proxy_hdr in (
                        "x-forwarded-for",
                        "x-forwarded-host",
                        "x-forwarded-proto",
                        "forwarded",
                        "x-real-ip",
                        "x-envoy-external-address",
                        "x-envoy-internal",
                    ):
                        proxied = client.get(
                            "/metrics",
                            headers={
                                "Host": "omnibus.omnibus-dev.svc.cluster.local:8091",
                                proxy_hdr: "203.0.113.10",
                            },
                        )
                        self.assertEqual(proxied.status_code, 401, f"Proxy header {proxy_hdr} must fail closed")

                    # External/Envoy request WITH valid Bearer token succeeds.
                    ext_authed = client.get(
                        "/metrics",
                        headers={
                            "Host": "omnibus.example.org",
                            "x-forwarded-for": "203.0.113.10",
                            "Authorization": "Bearer prom-secret",
                        },
                    )
                    self.assertEqual(ext_authed.status_code, 200)
            finally:
                store.close()

    def test_harbor_401_and_403_suppresses_skeleton_nodes(self) -> None:
        cfg = {"api_url": "https://harbor.example.org/api/v2.0", "projects": ["platform", "restricted"]}
        for code in (401, 403):
            nodes, warnings = harvest_harbor_live(cfg, {}, lambda *_args: (code, b""), None)
            self.assertEqual(nodes, [])
            self.assertEqual(warnings, [f"harbor_auth_required:{code}"])

        def partial_fetcher(url: str, *_args) -> tuple[int, bytes]:
            u = unquote(url)
            if u.endswith("/health"):
                return 200, json.dumps({"status": "healthy"}).encode("utf-8")
            if "name=restricted" in u:
                return 403, b""
            return 200, json.dumps([{"name": "platform", "repo_count": 4}]).encode("utf-8")

        nodes, warnings = harvest_harbor_live(cfg, {}, partial_fetcher, None)
        self.assertEqual([n["id"] for n in nodes], ["dep-registry-platform"])
        self.assertEqual(warnings, ["harbor_auth_required:restricted:403"])

    def test_prometheus_401_and_403_suppresses_fabricated_host_nodes(self) -> None:
        cfg = {"api_url": "https://prometheus.example.org"}
        k_meta = {"gpu-node-1": {"internal_ip": "10.0.0.10", "ready": True}}

        for code in (401, 403):
            nodes, edges, stats, warnings = harvest_prometheus_live(
                cfg,
                {},
                lambda *_args, _c=code: (_c, b""),
                None,
                k8s_nodes_meta=k_meta,
            )
            self.assertEqual(nodes, [])
            self.assertEqual(edges, [])
            self.assertEqual(stats, {"hosts_measured": 0, "gpu_hosts_measured": 0, "firing_alerts_count": 0})
            self.assertEqual(warnings, [f"prometheus_auth_required:{code}"])

        def alerts_401_fetcher(url: str, *_args) -> tuple[int, bytes]:
            if "/api/v1/alerts" in url:
                return 401, b""
            return 200, json.dumps({"data": {"result": []}}).encode("utf-8")

        nodes, edges, stats, warnings = harvest_prometheus_live(
            cfg,
            {},
            alerts_401_fetcher,
            None,
            k8s_nodes_meta=k_meta,
        )
        self.assertEqual(nodes, [])
        self.assertEqual(edges, [])
        self.assertEqual(stats, {"hosts_measured": 0, "gpu_hosts_measured": 0, "firing_alerts_count": 0})
        self.assertEqual(warnings, ["prometheus_auth_required:401"])

    def test_gitlab_live_enriches_pipeline_and_sanitizes_open_mr_titles(self) -> None:
        cfg = {"api_url": "https://gitlab.example.org/api/v4", "projects": ["platform/omnibus"]}
        fake_pat = "glpat-" + "AbCdEfGhIjKlMnOpQrSt"

        def gl_fetcher(url: str, *_args) -> tuple[int, bytes]:
            u = unquote(url)
            if u.endswith("/projects/platform/omnibus"):
                return 200, json.dumps({"web_url": "https://gitlab.example.org/platform/omnibus"}).encode("utf-8")
            if "/pipelines" in u:
                return 200, json.dumps([
                    {
                        "status": "success",
                        "ref": "main\u200b",
                        "sha": "1234567890abcdef",
                        "web_url": "https://gitlab.example.org/platform/omnibus/-/pipelines/9",
                    }
                ]).encode("utf-8")
            if "/merge_requests" in u:
                mrs = [
                    {
                        "iid": 1,
                        "title": f"feat: sync\u200b token={fake_pat}",
                        "author": {"username": "private_user", "email": "user@example.org"},
                    },
                    {"iid": 2, "title": "fix: second"},
                    {"iid": 3, "title": "chore: third"},
                    {"iid": 4, "title": "docs: fourth"},
                    {"iid": 5, "title": "test: fifth"},
                    {"iid": 6, "title": "refactor: sixth"},
                ]
                return 200, json.dumps(mrs).encode("utf-8")
            return 404, b""

        nodes, _edges, stats, warnings = harvest_gitlab_live(
            cfg,
            {"GITLAB_TOKEN": "tok-gitlab"},
            gl_fetcher,
            None,
        )
        self.assertEqual(warnings, [])
        self.assertEqual(stats["open_mrs_count"], 6)
        proj_node = next(n for n in nodes if n["id"] == "proj-platform-omnibus")
        metrics = proj_node["metrics"]
        self.assertEqual(metrics["pipeline_ref"], "main")
        self.assertEqual(metrics["pipeline_sha"], "12345678")
        self.assertEqual(len(metrics["open_mr_titles"]), 5)
        self.assertNotIn(fake_pat, metrics["open_mr_titles"][0])
        self.assertIn("[REDACTED_TOKEN]", metrics["open_mr_titles"][0])
        self.assertNotIn("\u200b", metrics["open_mr_titles"][0])
        serialized = json.dumps(proj_node)
        self.assertNotIn("private_user", serialized)
        self.assertNotIn("user@example.org", serialized)


if __name__ == "__main__":
    unittest.main()
