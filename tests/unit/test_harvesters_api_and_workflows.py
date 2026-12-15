# SPDX-License-Identifier: Apache-2.0
"""Unit tests for harvesters, auth, central sync, FastAPI app, integrations, and workflows."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest

from omnibus_engine.api.auth import (
    JWKSKeySet,
    OIDCTokenVerifier,
    extract_delegated_tokens,
    is_allowed_host_header,
    is_allowed_origin,
    verify_live_api_bearer,
)
from omnibus_engine.api.central_sync import split_slice_by_storage, sync_local_cache
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.harvesters.ask_engine import answer_graph_question
from omnibus_engine.harvesters.gitlab import GitLabDirectHarvester
from omnibus_engine.harvesters.kubernetes import KubernetesLiveHarvester
from omnibus_engine.harvesters.oci_registry import HarborRegistryHarvester
from omnibus_engine.harvesters.prometheus import PrometheusMetricsHarvester
from omnibus_engine.harvesters.registry import HarvestContext, HarvestResult, merge_harvest_results
from omnibus_engine.integrations.eval_attestation import run_attested_golf_eval, verify_eval_attestation
from omnibus_engine.integrations.npu_probe import probe_local_accelerators
from omnibus_engine.integrations.slack_watcher import ingest_slack_events
from omnibus_engine.integrations.task_cast import select_safe_cast_tier
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.sqlite_store import SQLiteStore
from omnibus_engine.workflows.bootstrap import bootstrap_workstation
from omnibus_engine.workflows.oidc_login import build_oidc_authorize_url
from omnibus_engine.workflows.onboarding import onboard_project
from omnibus_engine.workflows.reconciler import reconcile_store_state
from omnibus_engine.workflows.standup import generate_standup_report
from omnibus_engine.workflows.swarm import plan_swarm_wave, record_swarm_wave_run
from omnibus_engine.workflows.wave_watcher import evaluate_wave_capacity

_HAS_MESHWORKS = importlib.util.find_spec("meshworks") is not None


def _make_hs256_jwt(claims: dict[str, object], secret: bytes, kid: str = "k1") -> str:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    hdr = b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    pay = b64(json.dumps(claims).encode("utf-8"))
    sig = b64(hmac.new(secret, f"{hdr}.{pay}".encode("ascii"), hashlib.sha256).digest())
    return f"{hdr}.{pay}.{sig}"


class HarvestersApiAndWorkflowsTest(unittest.TestCase):
    def test_harvesters_and_zero_ai_ask(self) -> None:
        # 401 skeleton suppression on GitLabDirectHarvester.
        gl = GitLabDirectHarvester("https://git.example.com")
        res_401 = gl.harvest(
            HarvestContext(
                delegated_tokens={"gitlab": "bad"},
                http_fetcher=lambda _u, _h: (401, b"{}"),
            )
        )
        self.assertEqual(res_401.status, "auth_required")
        self.assertEqual(res_401.nodes, [])

        res_200 = gl.harvest(
            HarvestContext(
                delegated_tokens={"gitlab": "good"},
                http_fetcher=lambda _u, _h: (200, json.dumps([{"id": 1, "name": "brain", "path_with_namespace": "prod/brain"}]).encode()),
            )
        )
        self.assertEqual(res_200.status, "ok")
        self.assertEqual(len(res_200.nodes), 1)

        k8s = KubernetesLiveHarvester("https://k8s.example.com").harvest(
            HarvestContext(
                delegated_tokens={"kubernetes": "tok"},
                http_fetcher=lambda _u, _h: (
                    200,
                    json.dumps({"items": [{"metadata": {"name": "omnibus-api"}, "spec": {"replicas": 2}, "status": {"readyReplicas": 2}}]}).encode(),
                ),
            )
        )
        self.assertEqual(k8s.status, "ok")
        self.assertEqual(len(k8s.nodes), 2)

        prom = PrometheusMetricsHarvester("https://prom.example.com").harvest(
            HarvestContext(
                http_fetcher=lambda _u, _h: (
                    200,
                    json.dumps({"data": {"result": [{"metric": {"job": "omnibus-api"}, "value": [1, "1"]}]}}).encode(),
                ),
            )
        )
        self.assertEqual(prom.nodes[0]["status"], "healthy")

        harbor = HarborRegistryHarvester("https://oci.example.com").harvest(
            HarvestContext(
                delegated_tokens={"harbor": "tok"},
                http_fetcher=lambda _u, _h: (200, json.dumps([{"name": "platform", "repo_count": 4}]).encode()),
            )
        )
        self.assertEqual(len(harbor.nodes), 1)

        # MLS fail-closed join on node collision.
        merged = merge_harvest_results([
            HarvestResult("p1", nodes=[{"id": "svc:x", "security_label": {"rank": 10, "compartments": []}}]),
            HarvestResult("p2", nodes=[{"id": "svc:x", "security_label": {"rank": 30, "compartments": ["sec"]}}]),
        ])
        self.assertEqual(merged["nodes"][0]["security_label"]["rank"], 30)
        self.assertEqual(merged["nodes"][0]["security_label"]["compartments"], ["sec"])

        ans = answer_graph_question(
            "Where is brain api?",
            {"nodes": [{"id": "svc:omnibus-api", "label": "Omnibus API", "metadata": {"url": "https://omnibus.example.com"}}], "edges": []},
        )
        self.assertFalse(ans["ai_invoked"])
        self.assertEqual(len(ans["matched_nodes"]), 1)
        self.assertEqual(len(ans["quick_links"]), 1)

    def test_auth_oidc_and_central_cache_splitting(self) -> None:
        import jwt
        from omnibus_engine.platform.crypto import rsa

        priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = JWKSKeySet()
        jwks.register_public_key("k1", priv_key.public_key())
        verifier = OIDCTokenVerifier(issuer="https://idp.example.com", audience="omnibus-api", jwks=jwks)
        tok = jwt.encode(
            {"iss": "https://idp.example.com", "aud": "omnibus-api", "sub": "alice", "exp": int(time.time()) + 300},
            priv_key,
            algorithm="RS256",
            headers={"kid": "k1"},
        )
        auth = verify_live_api_bearer(tok, oidc_verifier=verifier)
        self.assertTrue(auth["authenticated"])
        self.assertEqual(auth["mode"], "oidc_jwks")
        self.assertTrue(is_allowed_host_header("127.0.0.1:8091"))
        self.assertFalse(is_allowed_host_header("evil.attacker.invalid"))
        self.assertTrue(is_allowed_origin("http://localhost:3000"))
        self.assertFalse(is_allowed_origin("https://evil.example.org"))
        self.assertEqual(extract_delegated_tokens({"X-GitLab-Token": "abc"}), {"gitlab": "abc"})

        buckets = split_slice_by_storage({
            "nodes": [
                {"id": "n-plain", "security_label": {"rank": 10}},
                {"id": "n-aead", "security_label": {"rank": 25}},
                {"id": "n-enclave", "security_label": {"rank": 45}},
            ]
        })
        self.assertEqual(len(buckets["plain"]), 1)
        self.assertEqual(len(buckets["aead_envelope"]), 1)
        self.assertEqual(len(buckets["remote_only_enclave"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            cache = sync_local_cache(Path(tmp) / "cache.json", {"nodes": buckets["plain"] + buckets["remote_only_enclave"], "edges": []})
            self.assertEqual(len(cache["nodes"]), 1)
            self.assertEqual(cache["excluded_enclave_count"], 1)

    def test_integrations_and_workflows(self) -> None:
        if _HAS_MESHWORKS:
            clamped = select_safe_cast_tier(requested_tier="hydrogen", security_label=SecurityLabel(35))
            self.assertTrue(clamped["clamped_by_mls"])
            self.assertNotEqual(clamped["tier"], "hydrogen")

        npu = probe_local_accelerators()
        self.assertIn(npu["recommended_local_tier"], {"local_npu", "small_local", "micro_local"})

        if _HAS_MESHWORKS:
            att = run_attested_golf_eval(signing_key=b"e" * 32)
            self.assertTrue(verify_eval_attestation(att, b"e" * 32))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = SQLiteStore(root / "wf.db")
            try:
                saved = ingest_slack_events(store, [{"text": "P0 outage on #payments", "channel": "ops", "ts": "1.2"}])
                self.assertEqual(saved[0]["priority"], "high")

                if _HAS_MESHWORKS:
                    wave = plan_swarm_wave(
                        wave_id="w1",
                        worker_assignments={
                            "worker-a": {"task": "refactor api", "scopes": ["src/api"], "tier": "small_local"},
                            "worker-b": {"task": "refactor kg", "scopes": ["src/kg"], "tier": "micro_local"},
                        },
                    )
                    self.assertTrue(wave["disjoint_verified"])
                    record_swarm_wave_run(store, wave)

                standup = generate_standup_report(store)
                self.assertIn("markdown", standup)
                self.assertIn("billing", standup)
                if _HAS_MESHWORKS:
                    self.assertEqual(standup["billing"]["local_offload_percent"], 100.0)
                self.assertTrue(evaluate_wave_capacity(store, active_pipelines=1, max_active_pipelines=3)["can_dispatch"])

                repo = root / "sample-repo"
                repo.mkdir()
                onboard_project(store, repo, project_id="sample")
                rec = reconcile_store_state(store)
                self.assertEqual(rec["project_count"], 1)

                boot = bootstrap_workstation(home=root / "bhome")
                self.assertEqual(boot["status"], "initialized")
                oidc = build_oidc_authorize_url(
                    authorization_endpoint="https://idp.example.com/authorize",
                    client_id="brain-cli",
                    redirect_uri="http://127.0.0.1:8765/callback",
                )
                self.assertIn("code_challenge_method=S256", oidc["authorize_url"])
            finally:
                store.close()

    def test_fastapi_app_routes_and_guards(self) -> None:
        if importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("httpx") is None:
            self.skipTest("fastapi/httpx optional [server]+[dev] extras not installed")

        from fastapi.testclient import TestClient  # type: ignore[import-not-found]
        from omnibus_engine.api.app import create_app

        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "api.db")
            try:
                svc = OmnibusAPIService(store, replica_id="test-pod")
                app = create_app(svc, bound_host="127.0.0.1", static_tokens={"tok-valid"})
                client = TestClient(app, base_url="http://127.0.0.1:8091")

                self.assertEqual(client.get("/healthz").status_code, 200)
                self.assertEqual(client.get("/readyz").status_code, 200)
                self.assertEqual(client.get("/openapi.json").status_code, 401)
                self.assertEqual(client.get("/api/status").status_code, 401)

                hdrs = {"Authorization": "Bearer tok-valid"}
                self.assertEqual(client.get("/openapi.json", headers=hdrs).status_code, 200)
                self.assertEqual(client.get("/api/status", headers=hdrs).status_code, 200)
                up = client.post(
                    "/api/v1/nodes",
                    headers=hdrs,
                    json={"tier": "company", "node": {"id": "svc:billing", "label": "Billing", "kind": "service"}},
                )
                self.assertEqual(up.status_code, 200)

                bs_yaml = client.get("/api/v1/backstage/entities?format=yaml", headers=hdrs)
                self.assertEqual(bs_yaml.status_code, 200)
                self.assertIn("backstage.io/v1alpha1", bs_yaml.text)

                ask_resp = client.post("/api/v1/ask", headers=hdrs, json={"question": "billing"})
                self.assertEqual(ask_resp.status_code, 200)
                self.assertFalse(ask_resp.json()["ai_invoked"])

                # Host and Origin security middleware checks.
                self.assertEqual(client.get("/healthz", headers={"Host": "evil.invalid"}).status_code, 403)
                self.assertEqual(
                    client.post("/api/v1/ask", headers={**hdrs, "Origin": "https://evil.example.org"}, json={"question": "x"}).status_code,
                    403,
                )
            finally:
                store.close()


    def test_container_healthz_git_sha_and_dockerfile_hardening(self) -> None:
        import os
        from unittest.mock import patch
        from omnibus_engine.store.factory import create_store

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(
                os.environ,
                {"OMNIBUS_HOME": tmp, "OMNIBUS_GIT_SHA": "abc1234567890", "OMNIBUS_BIND_HOST": "0.0.0.0"},
                clear=False,
            ):
                os.environ.pop("OMNIBUS_STORE_DSN", None)
                os.environ.pop("OMNIBUS_DATABASE_URL", None)
                os.environ.pop("OMNIBUS_DATA_DIR", None)
                store = create_store()
                try:
                    svc = OmnibusAPIService(store, replica_id="k8s-pod")
                    hz = svc.healthz()
                    self.assertEqual(hz["status"], "ok")
                    self.assertEqual(hz["git_sha"], "abc1234567890")
                finally:
                    store.close()

        df_path = Path(__file__).resolve().parents[2] / "containers" / "Dockerfile.api"
        df_txt = df_path.read_text(encoding="utf-8")
        self.assertIn("ARG GIT_SHA", df_txt)
        self.assertIn("OMNIBUS_GIT_SHA", df_txt)
        self.assertIn("umask 022", df_txt)
        self.assertIn("chmod -R a+rX", df_txt)
        user_pos = df_txt.index("USER 1000:1000")
        self.assertIn("import omnibus_engine, omnibus_engine.api.app", df_txt[user_pos:])

if __name__ == "__main__":
    unittest.main()
