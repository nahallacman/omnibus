# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Omnibus Wave 3 Part A confirmed High security findings (OMN-A-01..06)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import Request

from omnibus_engine.api.central_sync import (
    CentralOmnibusClient,
    CentralOmnibusService,
    CentralPolicy,
    split_slice_by_storage,
    sync_local_cache,
)
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.harvesters.gitlab import GitLabDirectHarvester
from omnibus_engine.harvesters.kubernetes import KubernetesLiveHarvester
from omnibus_engine.harvesters.live_loader import collect_live_cluster_graph
from omnibus_engine.harvesters.oci_registry import HarborRegistryHarvester
from omnibus_engine.harvesters.prometheus import PrometheusMetricsHarvester
from omnibus_engine.harvesters.registry import HarvestContext
from omnibus_engine.kg.external_graphs import ExternalGraphRegistry, ExternalGraphSourceSpec
from omnibus_engine.security.harness_guard import GitAndEgressGuard, HarnessBoundaryError
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.postgres_store import PostgresStore
from omnibus_engine.store.sqlite_store import SQLiteStore


class _FakePostgresCursor:
    def __init__(self, log: list[tuple[str, tuple[object, ...]]]) -> None:
        self.log = log
        self.rowcount = 1

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> None:
        self.log.append((sql.strip(), tuple(params)))

    def fetchone(self) -> tuple[object, ...] | None:
        return None

    def fetchall(self) -> list[tuple[object, ...]]:
        return []

    def close(self) -> None:
        return None


class _FakePostgresConn:
    def __init__(self) -> None:
        self.log: list[tuple[str, tuple[object, ...]]] = []

    def cursor(self) -> _FakePostgresCursor:
        return _FakePostgresCursor(self.log)

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None

    def close(self) -> None:
        return None


class _CaptureState:
    def __init__(self, target_port: int = 0) -> None:
        self.target_port = target_port
        self.captured_headers: list[dict[str, str]] = []


def _make_redirect_handler(state: _CaptureState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return None

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/redirect-imds"):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return
            if self.path.startswith("/redirect-cross-origin"):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{state.target_port}/capture")
                self.end_headers()
                return
            if self.path.startswith("/large"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"x" * 2048)
                return
            if self.path.startswith("/capture"):
                state.captured_headers.append({k.lower(): v for k, v in self.headers.items()})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"[]")
                return
            self.send_response(404)
            self.end_headers()

    return _Handler


class SecurityAuditWave3ATest(unittest.TestCase):
    def test_omn_a_01_opscryer_graph_and_catalog_enforce_clearance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            company_kg = root / "company-kg.json"
            company_kg.write_text(
                json.dumps({
                    "nodes": [
                        {"id": "live:pub", "label": "Live Public", "kind": "service"},
                        {"id": "live:cls", "label": "Live Secret", "kind": "service", "classification": "secret"},
                        {"id": "live:mls", "label": "Live Restricted", "kind": "service", "mls_label": "restricted"},
                        {"id": "shared:collision", "label": "Shared Secret", "kind": "service", "classification": "secret"},
                    ],
                    "edges": [
                        {"source": "live:pub", "target": "live:cls", "relation": "calls"},
                        {"source": "live:pub", "target": "live:mls", "relation": "calls"},
                        {"source": "live:pub", "target": "shared:collision", "relation": "calls"},
                    ],
                }),
                encoding="utf-8",
            )
            ext_kg = root / "external.json"
            ext_kg.write_text(
                json.dumps({
                    "nodes": [
                        {"id": "ext:pub", "label": "Ext Public", "kind": "service"},
                        {"id": "ext:sec", "label": "Ext Secret", "kind": "service", "classification": "top_secret"},
                    ],
                    "edges": [{"source": "ext:pub", "target": "ext:sec", "relation": "calls"}],
                }),
                encoding="utf-8",
            )

            ext_reg = ExternalGraphRegistry()
            ext_reg.register(
                ExternalGraphSourceSpec(
                    source_id="ext-sec",
                    title="External",
                    kind="file",
                    location=str(ext_kg),
                )
            )
            store = SQLiteStore(root / "omnibus.db")
            try:
                svc = OmnibusAPIService(store, external_graphs=ext_reg, include_local_tiers=False)
                svc.central_upsert_node({"id": "store:pub", "label": "Store Pub", "kind": "service"}, tier="company")
                svc.central_upsert_node({"id": "shared:collision", "label": "Shared Low", "kind": "service"}, tier="company")
                svc.central_upsert_node(
                    {"id": "store:cls", "label": "Store Sec", "kind": "service", "classification": "secret"},
                    tier="company",
                )
                svc.central_add_edge({"source": "store:pub", "target": "store:cls", "relation": "calls"}, tier="company")
                svc.central_add_edge({"source": "store:pub", "target": "shared:collision", "relation": "calls"}, tier="company")

                # 1. Store-only opscryer_graph filters by clearance before spatial export.
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("OMNIBUS_HARVESTER_CONFIG", None)
                    os.environ.pop("OMNIBUS_COMPANY_KG_FILE", None)
                    low_store = svc.opscryer_graph(clearance=SecurityLabel(10))
                    low_ids = {n["id"] for n in low_store["nodes"]}
                    self.assertEqual(low_ids, {"store:pub", "shared:collision"})
                    self.assertEqual(len(low_store["edges"]), 1)

                # 2. graph_catalog enforces cross-source high-water MLS labels so shared:collision (rank=0 in store,
                #    classification="secret" in live-cluster) is hidden from all sources and merged nodes/edges.
                with patch.dict(os.environ, {"OMNIBUS_COMPANY_KG_FILE": str(company_kg)}, clear=False):
                    low_cat = svc.graph_catalog(clearance=SecurityLabel(10))
                    cat_ids = {n["id"] for n in low_cat["nodes"]}
                    self.assertIn("store:pub", cat_ids)
                    self.assertIn("live:pub", cat_ids)
                    self.assertIn("ext:pub", cat_ids)
                    self.assertNotIn("store:cls", cat_ids)
                    self.assertNotIn("live:cls", cat_ids)
                    self.assertNotIn("live:mls", cat_ids)
                    self.assertNotIn("ext:sec", cat_ids)
                    self.assertNotIn("shared:collision", cat_ids)
                    for src_entry in low_cat["sources"]:
                        src_node_ids = {n["id"] for n in src_entry["nodes"]}
                        self.assertNotIn("shared:collision", src_node_ids)
                    for edge in low_cat["edges"]:
                        self.assertIn(edge["source"], cat_ids)
                        self.assertIn(edge["target"], cat_ids)

                    high_cat = svc.graph_catalog(clearance=SecurityLabel(60))
                    high_ids = {n["id"] for n in high_cat["nodes"]}
                    self.assertTrue({"store:cls", "live:cls", "live:mls", "ext:sec", "shared:collision"}.issubset(high_ids))
            finally:
                store.close()

    def test_omn_a_02_opscryer_graph_filters_telemetry_node_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "telemetry.db")
            try:
                svc = OmnibusAPIService(store, include_local_tiers=False)
                svc.central_upsert_node(
                    {"id": "svc:pub", "label": "Public", "kind": "service", "status": "healthy"},
                    tier="company",
                )
                svc.central_upsert_node(
                    {
                        "id": "svc:top-secret",
                        "label": "Enclave",
                        "kind": "service",
                        "status": "down",
                        "security_label": {"rank": 50, "compartments": ["enclave"]},
                    },
                    tier="company",
                )
                svc.refresh_telemetry(force=True)

                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("OMNIBUS_HARVESTER_CONFIG", None)
                    os.environ.pop("OMNIBUS_COMPANY_KG_FILE", None)
                    low_view = svc.opscryer_graph(clearance=SecurityLabel(10))
                    low_metrics = low_view["telemetry"]["node_metrics"]
                    self.assertIn("svc:pub", low_metrics)
                    self.assertNotIn("svc:top-secret", low_metrics)

                    # Cached telemetry snapshot must not be mutated for higher-clearance callers.
                    high_view = svc.opscryer_graph(clearance=SecurityLabel(60, frozenset({"enclave"})))
                    high_metrics = high_view["telemetry"]["node_metrics"]
                    self.assertIn("svc:pub", high_metrics)
                    self.assertIn("svc:top-secret", high_metrics)
            finally:
                store.close()

    def test_omn_a_03_central_sync_policy_boundary_mls_and_tier_authority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "central.db")
            try:
                svc = OmnibusAPIService(store, signing_key=b"k" * 32)
                # Invalid tier rejected.
                with self.assertRaises(ValueError):
                    svc.central_upsert_node({"id": "n:bad-tier"}, tier="evil")

                # Raw secret literal and Git credential URL rejected by boundary gate.
                with self.assertRaises(ValueError):
                    svc.central_upsert_node({"id": "n:secret", "password": "raw-password-value"}, tier="personal")
                with self.assertRaises(ValueError):
                    svc.central_add_edge(
                        {
                            "source": "a",
                            "target": "b",
                            "metadata": {"repo": "https://" + "user" + ":" + "pass" + "@" + "git.example.com/org/repo.git"},
                        },
                        tier="personal",
                    )

                # Bell-LaPadula No-Write-Down provenance rejected.
                with self.assertRaises(ValueError):
                    svc.central_upsert_node(
                        {"id": "n:downflow", "provenance_tier": "personal"},
                        tier="company",
                    )

                # MLS clearance enforcement on upsert, overwrite, edge attachment, and delete.
                high = SecurityLabel(50, frozenset({"sec"}))
                low = SecurityLabel(10)
                with self.assertRaises(PermissionError):
                    svc.central_upsert_node(
                        {"id": "n:classified", "security_label": {"rank": 40, "compartments": ["sec"]}},
                        tier="personal",
                        clearance=low,
                    )
                svc.central_upsert_node(
                    {"id": "n:classified", "security_label": {"rank": 40, "compartments": ["sec"]}},
                    tier="personal",
                    clearance=high,
                )
                with self.assertRaises(PermissionError):
                    svc.central_upsert_node(
                        {"id": "n:classified", "label": "Downgrade attempt"},
                        tier="personal",
                        clearance=low,
                    )
                with self.assertRaises(PermissionError):
                    svc.central_add_edge(
                        {"source": "n:public", "target": "n:classified", "relation": "calls"},
                        tier="personal",
                        clearance=low,
                    )
                with self.assertRaises(PermissionError):
                    svc.central_delete_node("n:classified", clearance=low)
                self.assertTrue(svc.central_delete_node("n:classified", clearance=high)["deleted"])

                # Opt-in MR policy and allow_personal_writes=False enforcement.
                strict_central = CentralOmnibusService(
                    store,
                    signing_key=b"k" * 32,
                    policy=CentralPolicy(allow_personal_writes=False, enforce_mr_policy=True),
                )
                with self.assertRaises(PermissionError):
                    strict_central.upsert_node({"id": "n:p"}, tier="personal")
                with self.assertRaises(PermissionError):
                    strict_central.upsert_node({"id": "n:c"}, tier="company")

                # SQLiteStore explicit tier parameter overrides payload tier spoofing.
                saved_node = store.upsert_kg_node({"id": "n:spoof", "tier": "company"}, tier="personal")
                self.assertEqual(saved_node["tier"], "personal")
                self.assertEqual(store.get_kg_node("n:spoof")["tier"], "personal")
                saved_edge = store.add_kg_edge({"source": "a", "target": "b", "tier": "company"}, tier="personal")
                self.assertEqual(saved_edge["tier"], "personal")
            finally:
                store.close()

        # PostgresStore explicit tier parameter overrides payload tier spoofing.
        fake_conn = _FakePostgresConn()
        pg = PostgresStore("postgresql://localhost:5432/omnibus", connection_factory=lambda _dsn: fake_conn)
        try:
            pg_node = pg.upsert_kg_node({"id": "n:pg-spoof", "tier": "company"}, tier="personal")
            self.assertEqual(pg_node["tier"], "personal")
            pg_edge = pg.add_kg_edge({"source": "a", "target": "b", "tier": "company"}, tier="personal")
            self.assertEqual(pg_edge["tier"], "personal")
            insert_params = [params for sql, params in fake_conn.log if "INSERT INTO KG_" in sql.upper()]
            self.assertEqual(len(insert_params), 2)
            self.assertTrue(all(p[1] == "personal" for p in insert_params))
        finally:
            pg.close()

    def test_omn_a_04_guarded_urlopen_ssrf_redirects_header_stripping_and_bounds(self) -> None:
        capture_state = _CaptureState()
        target_srv = HTTPServer(("127.0.0.1", 0), _make_redirect_handler(capture_state))
        capture_state.target_port = target_srv.server_address[1]
        redir_srv = HTTPServer(("127.0.0.1", 0), _make_redirect_handler(capture_state))
        redir_port = redir_srv.server_address[1]

        t1 = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            base = f"http://127.0.0.1:{redir_port}"
            guard = GitAndEgressGuard(allowed_egress_hosts=frozenset({"127.0.0.1"}))

            # 1. Direct guarded_urlopen blocks 302 redirect to AWS IMDS.
            req_imds = Request(f"{base}/redirect-imds")
            with self.assertRaises(HarnessBoundaryError):
                guarded_urlopen(req_imds, guard=guard, timeout=3.0)

            # 2. Cross-origin 302 redirect strips Authorization and PRIVATE-TOKEN.
            req_xorigin = Request(
                f"{base}/redirect-cross-origin",
                headers={"Authorization": "Bearer secret-jwt", "PRIVATE-TOKEN": "glpat-" + "secret"},
            )
            status, body = guarded_urlopen(req_xorigin, guard=guard, timeout=3.0)
            self.assertEqual(status, 200)
            self.assertEqual(body, b"[]")
            self.assertEqual(len(capture_state.captured_headers), 1)
            seen_hdrs = capture_state.captured_headers[0]
            self.assertNotIn("authorization", seen_hdrs)
            self.assertNotIn("private-token", seen_hdrs)

            # 3. Bounded response read enforces max_bytes.
            with self.assertRaises(ValueError):
                guarded_urlopen(Request(f"{base}/large"), guard=guard, timeout=3.0, max_bytes=512)

            # 4. Harvesters and CentralOmnibusClient all block SSRF redirects via guarded_urlopen.
            with patch.dict(os.environ, {"SSL_CERT_FILE": "", "REQUESTS_CA_BUNDLE": ""}, clear=False):
                with self.assertRaises(HarnessBoundaryError):
                    CentralOmnibusClient(f"{base}/redirect-imds", bearer_token="tok").get_slice()
                with self.assertRaises(HarnessBoundaryError):
                    GitLabDirectHarvester(f"{base}/redirect-imds").harvest(
                        HarvestContext(delegated_tokens={"gitlab": "tok"})
                    )
                with self.assertRaises(HarnessBoundaryError):
                    KubernetesLiveHarvester(f"{base}/redirect-imds").harvest(
                        HarvestContext(delegated_tokens={"kubernetes": "tok"})
                    )
                with self.assertRaises(HarnessBoundaryError):
                    PrometheusMetricsHarvester(f"{base}/redirect-imds").harvest(HarvestContext())
                with self.assertRaises(HarnessBoundaryError):
                    HarborRegistryHarvester(f"{base}/redirect-imds").harvest(
                        HarvestContext(delegated_tokens={"harbor": "tok"})
                    )

            # 5. live_loader http_probes catches SSRF redirect and marks target unreachable.
            with tempfile.TemporaryDirectory() as tmp:
                cfg = Path(tmp) / "harvesters.json"
                cfg.write_text(
                    json.dumps({
                        "plugins": [{
                            "type": "http_probes",
                            "enabled": True,
                            "config": {"targets": [{"name": "ssrf-redir", "url": f"{base}/redirect-imds"}]},
                        }]
                    }),
                    encoding="utf-8",
                )
                graph = collect_live_cluster_graph({"OMNIBUS_HARVESTER_CONFIG": str(cfg)})
                self.assertIsNotNone(graph)
                probe_node = next(n for n in graph["nodes"] if n["id"] == "probe-ssrf-redir")
                self.assertEqual(probe_node["status"], "unreachable")
                self.assertTrue(any("EGRESS_SSRF_BLOCKED" in w for w in graph["warnings"]))
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            target_srv.shutdown()
            target_srv.server_close()

    def test_omn_a_05_k8s_namespace_and_api_server_validation(self) -> None:
        called: list[str] = []

        def _never_fetch(url: str, _headers: dict[str, str]) -> tuple[int, bytes]:
            called.append(url)
            return 200, b"{}"

        k8s = KubernetesLiveHarvester("https://k8s.example.com")
        for bad_ns in ("default/../../secrets", "default?watch=true", "default#frag", "BadUpper", "default\n", "-bad", "a" * 64):
            res = k8s.harvest(
                HarvestContext(
                    delegated_tokens={"kubernetes": "tok"},
                    options={"k8s_namespace": bad_ns},
                    http_fetcher=_never_fetch,
                )
            )
            self.assertEqual(res.status, "error")
        for bad_api in ("https://k8s.example.com?foo=bar", "https://k8s.example.com#frag"):
            res = k8s.harvest(
                HarvestContext(
                    delegated_tokens={"kubernetes": "tok"},
                    options={"k8s_api_server": bad_api},
                    http_fetcher=_never_fetch,
                )
            )
            self.assertEqual(res.status, "error")
        self.assertEqual(called, [])

        # live_loader validates namespace & KUBERNETES_SERVICE_HOST/PORT before fetching.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token_file = root / "token"
            token_file.write_text("sa-token", encoding="utf-8")
            cfg_file = root / "harvesters.json"
            cfg_file.write_text(
                json.dumps({
                    "plugins": [{
                        "type": "kubernetes_live",
                        "enabled": True,
                        "config": {"sa_token_path": str(token_file), "sa_ca_path": str(root / "missing-ca")},
                    }]
                }),
                encoding="utf-8",
            )
            seen_urls: list[str] = []

            def _fake_k8s(url: str, _h: dict[str, str], _ssl: object, _t: float) -> tuple[int, bytes]:
                seen_urls.append(url)
                if url.endswith("/api/v1/namespaces"):
                    return 200, json.dumps({
                        "items": [
                            {"metadata": {"name": "default"}},
                            {"metadata": {"name": "evil/../../secrets"}},
                            {"metadata": {"name": "bad?q=1"}},
                        ]
                    }).encode("utf-8")
                return 200, json.dumps({"items": []}).encode("utf-8")

            collect_live_cluster_graph(
                {
                    "OMNIBUS_HARVESTER_CONFIG": str(cfg_file),
                    "KUBERNETES_SERVICE_HOST": "127.0.0.1",
                    "KUBERNETES_SERVICE_PORT": "6443",
                },
                http_fetcher=_fake_k8s,
            )
            self.assertTrue(any("/namespaces/default/deployments" in u for u in seen_urls))
            self.assertFalse(any("evil" in u or "bad?q=1" in u for u in seen_urls))

            seen_urls.clear()
            collect_live_cluster_graph(
                {
                    "OMNIBUS_HARVESTER_CONFIG": str(cfg_file),
                    "KUBERNETES_SERVICE_HOST": "127.0.0.1/evil?x=1",
                    "KUBERNETES_SERVICE_PORT": "6443",
                },
                http_fetcher=_fake_k8s,
            )
            self.assertEqual(seen_urls, [])

    def test_omn_a_06_split_slice_and_sync_local_cache_fail_closed(self) -> None:
        payload = {
            "nodes": [
                {"id": "n:plain", "security_label": {"rank": 10}},
                {"id": "n:mls-dict", "mls": {"classification_rank": 25}},
                {"id": "n:mls-label", "mls_label": "secret"},
                {"id": "n:joined", "security_label": {"rank": 10}, "classification": "top_secret"},
                {"id": "n:malformed", "classification": "unknown-bogus-label"},
            ],
            "edges": [
                {"source": "n:plain", "target": "n:plain", "relation": "self"},
                {"source": "n:plain", "target": "n:mls-label", "relation": "calls"},
                {"from": "n:malformed", "to": "n:plain", "relation": "leaks"},
            ],
        }
        buckets = split_slice_by_storage(payload)
        self.assertEqual([n["id"] for n in buckets["plain"]], ["n:plain"])
        self.assertEqual([n["id"] for n in buckets["aead_envelope"]], ["n:mls-dict"])
        self.assertEqual(
            [n["id"] for n in buckets["remote_only_enclave"]],
            ["n:mls-label", "n:joined", "n:malformed"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            cache = sync_local_cache(Path(tmp) / "cache.json", payload)
            self.assertEqual([n["id"] for n in cache["nodes"]], ["n:plain"])
            self.assertEqual(len(cache["edges"]), 1)
            self.assertEqual(cache["edges"][0]["relation"], "self")
            self.assertEqual(cache["excluded_aead_count"], 1)
            self.assertEqual(cache["excluded_enclave_count"], 3)


if __name__ == "__main__":
    unittest.main()
