# SPDX-License-Identifier: Apache-2.0
"""Unit tests for opt-in private LLM host allowlist, trailing-slash OIDC, and FastAPI Central Mode."""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from omnibus_engine.api.app import create_app
from omnibus_engine.api.auth import JWKSKeySet, OIDCTokenVerifier
from omnibus_engine.api.authz import load_authz_policy_from_env
from omnibus_engine.api.central_client import (
    CentralOmnibusService,
    split_central_slice,
    sync_aead_local_cache,
)
from omnibus_engine.api.central_sync import CentralSyncError
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.kg.central_mode import CentralModeSettings, load_central_graph_view, load_central_mode_settings
from omnibus_engine.store.sqlite_store import SQLiteStore
from omnibus_engine.workflows import bootstrap as bootstrap_mod
from omnibus_engine.workflows.local_action_router import (
    ALLOWED_PRIVATE_LLM_HOSTS_ENV,
    DEFAULT_LOCAL_LLM_MODEL_ENV,
    DEFAULT_LOCAL_LLM_URL_ENV,
    LOCAL_LLM_TOKEN_ENV_VAR,
    _default_local_llm_call,
    resolve_default_local_llm,
    validate_loopback_llm_url,
)
from omnibus_engine.workflows.local_kg_ingest import DEFAULT_LOCAL_INGEST_MODEL, ingest_from_text


class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._data = json.dumps(payload).encode("utf-8")

    def read(self, _limit: int = -1) -> bytes:
        return self._data

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class PrivateLlmAllowlistTests(unittest.TestCase):
    def test_default_rejects_non_loopback_and_allows_loopback(self) -> None:
        self.assertEqual(
            validate_loopback_llm_url("http://127.0.0.1:11434/v1", env={}),
            "http://127.0.0.1:11434/v1",
        )
        with self.assertRaises(PermissionError):
            validate_loopback_llm_url("https://llm.example.internal/v1", env={})

    def test_allowlist_permits_https_and_cluster_local_http_only(self) -> None:
        env = {ALLOWED_PRIVATE_LLM_HOSTS_ENV: "llm.example.internal,*.ai.svc.cluster.local"}
        self.assertEqual(
            validate_loopback_llm_url("https://llm.example.internal/v1", env=env),
            "https://llm.example.internal/v1",
        )
        # Non-cluster HTTP stays blocked even when allowlisted.
        with self.assertRaises(PermissionError):
            validate_loopback_llm_url("http://llm.example.internal/v1", env=env)
        # Cluster-local DNS HTTP is allowed only when explicitly listed.
        self.assertEqual(
            validate_loopback_llm_url("http://gateway.ai.svc.cluster.local:8000/v1", env=env),
            "http://gateway.ai.svc.cluster.local:8000/v1",
        )
        # Bare suffix never matches wildcard pattern.
        with self.assertRaises(PermissionError):
            validate_loopback_llm_url("https://ai.svc.cluster.local/v1", env=env)

    def test_allowlist_still_blocks_ssrf_creds_query_and_bad_paths(self) -> None:
        env = {ALLOWED_PRIVATE_LLM_HOSTS_ENV: "*,169.254.169.254,llm.example.internal"}
        for bad_url in (
            "https://169.254.169.254/v1",
            "https://" + "user" + ":" + "pass" + "@llm.example.internal/v1",
            "https://llm.example.internal/v1?foo=bar",
            "https://llm.example.internal/admin",
            "https://evil.example.org/v1",
        ):
            with self.assertRaises(PermissionError, msg=bad_url):
                validate_loopback_llm_url(bad_url, env=env)

    def test_default_local_llm_call_attaches_bearer_token_from_env(self) -> None:
        captured: dict[str, object] = {}

        def _fake_open(req, timeout=8.0):
            captured["url"] = req.full_url
            captured["auth"] = req.get_header("Authorization")
            return _FakeHTTPResponse({
                "choices": [{"message": {"content": '{"action_id": "git_status", "confidence": 0.95}'}}],
                "usage": {"total_tokens": 42},
            })

        fake_opener = MagicMock()
        fake_opener.open.side_effect = _fake_open
        env_patch = {
            ALLOWED_PRIVATE_LLM_HOSTS_ENV: "llm.example.internal",
            LOCAL_LLM_TOKEN_ENV_VAR: "TEST_PRIVATE_LLM_BEARER",
            "TEST_PRIVATE_LLM_BEARER": "tok-private-123",
        }
        with patch.dict(os.environ, env_patch, clear=False):
            with patch("omnibus_engine.workflows.local_action_router.build_opener", return_value=fake_opener):
                obj, toks = _default_local_llm_call("https://llm.example.internal/v1", "phi4-mini:3.8b", "hi")
        self.assertEqual(obj["action_id"], "git_status")
        self.assertEqual(toks, 42)
        self.assertEqual(captured["url"], "https://llm.example.internal/v1/chat/completions")
        self.assertEqual(captured["auth"], "Bearer tok-private-123")

    def test_resolve_default_and_ingest_auto_mode(self) -> None:
        self.assertEqual(DEFAULT_LOCAL_INGEST_MODEL, "phi4-mini:3.8b")
        env = {
            DEFAULT_LOCAL_LLM_URL_ENV: "https://llm.example.internal/v1",
            DEFAULT_LOCAL_LLM_MODEL_ENV: "nemotron-mini:4b",
            ALLOWED_PRIVATE_LLM_HOSTS_ENV: "llm.example.internal",
        }
        self.assertEqual(
            resolve_default_local_llm("auto", None, env=env),
            ("https://llm.example.internal/v1", "nemotron-mini:4b"),
        )
        seen: dict[str, str] = {}

        def _fake_caller(url: str, model: str, _prompt: str, _timeout: float) -> tuple[dict, int]:
            seen["url"] = url
            seen["model"] = model
            return {"title": "Cache Fix", "kind": "service", "tags": ["cache"]}, 18

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, env, clear=False):
                res = ingest_from_text(
                    "fix for api: timeout -> bump pool",
                    local_llm_url="auto",
                    llm_caller=_fake_caller,
                    dry_run=True,
                    home=Path(tmp),
                )
        self.assertEqual(seen, {"url": "https://llm.example.internal/v1", "model": "nemotron-mini:4b"})
        self.assertTrue(res["dry_run"])


class TrailingSlashOidcAndCentralModeTests(unittest.TestCase):
    def test_oidc_verifier_accepts_trailing_slash_issuer_and_rejects_rogue(self) -> None:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
        rsa_jwk["kid"] = "rsa-1"
        jwks = JWKSKeySet.from_jwks_dict({"keys": [rsa_jwk]})
        issuer = "https://idp.example.org/application/o/omnibus/"
        verifier = OIDCTokenVerifier(issuer=issuer, audience="omnibus", jwks=jwks)
        now = int(time.time())
        good = jwt.encode(
            {"iss": issuer, "aud": "omnibus", "sub": "alice", "exp": now + 300},
            priv,
            algorithm="RS256",
            headers={"kid": "rsa-1"},
        )
        self.assertEqual(verifier.verify(good)["subject"], "alice")
        no_slash = jwt.encode(
            {"iss": issuer.rstrip("/"), "aud": "omnibus", "sub": "alice", "exp": now + 300},
            priv,
            algorithm="RS256",
            headers={"kid": "rsa-1"},
        )
        self.assertEqual(verifier.verify(no_slash)["subject"], "alice")
        rogue = jwt.encode(
            {"iss": "https://rogue.example.org/application/o/omnibus/", "aud": "omnibus", "sub": "alice", "exp": now + 300},
            priv,
            algorithm="RS256",
            headers={"kid": "rsa-1"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(rogue)

    def test_split_central_slice_supports_list_and_dict_nodes(self) -> None:
        list_doc = {
            "schema_version": "2.0.0",
            "nodes": [
                {"id": "svc-a", "label": "Service A", "classification": {"rank": 10}},
                {"id": "svc-sec", "label": "Secret Enclave", "classification": {"rank": 45}},
            ],
            "edges": [{"source": "svc-a", "target": "svc-sec", "relation": "uses"}],
        }
        cacheable, stream_only = split_central_slice(list_doc)
        self.assertIn("svc-a", cacheable["nodes"])
        self.assertEqual(cacheable["nodes"]["svc-a"]["storage"], "cacheable")
        self.assertIn("svc-sec", stream_only["nodes"])
        self.assertEqual(stream_only["nodes"]["svc-sec"]["storage"], "stream_only")
        self.assertEqual(len(stream_only["edges"]), 1)

    def test_fastapi_central_config_lease_slice_and_aead_roundtrip(self) -> None:
        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("fastapi optional [server] extra not installed")

        from tests._asgi_client import ASGIClient

        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "omnibus.db")
            try:
                store.upsert_kg_node({"id": "svc:demo", "label": "Demo Service", "tier": "company"}, tier="company")
                svc = OmnibusAPIService(store)
                oidc_env = {
                    "OMNIBUS_OIDC_ISSUER": "https://idp.example.org/application/o/omnibus/",
                    "OMNIBUS_OIDC_JWKS_URI": "https://idp.example.org/application/o/omnibus/jwks/",
                    "OMNIBUS_OIDC_AUDIENCE": "omnibus",
                    "OMNIBUS_OIDC_CLIENT_ID": "omnibus",
                    "OMNIBUS_OIDC_SCOPE": "openid profile offline_access groups",
                }
                with patch.dict(os.environ, oidc_env, clear=False):
                    app = create_app(
                        svc,
                        bound_host="127.0.0.1",
                        static_tokens={"tok-user"},
                        allowed_hosts={"127.0.0.1", "localhost"},
                    )
                    client = ASGIClient(app, base_url="http://127.0.0.1:8091")
                    # GET /api/v1/config is public OIDC discovery; mutations remain authenticated.
                    cfg_resp = client.get("/api/v1/config")
                    self.assertEqual(cfg_resp.status_code, 200)
                    cfg = cfg_resp.json()
                    self.assertEqual(cfg["issuer"], oidc_env["OMNIBUS_OIDC_ISSUER"])
                    self.assertEqual(cfg["client_id"], "omnibus")
                    self.assertEqual(client.get("/api/v1/slice").status_code, 401)
                    self.assertEqual(client.post("/api/v1/config").status_code, 401)

                    headers = {"Authorization": "Bearer tok-user"}
                    lease_resp = client.post("/api/v1/lease", headers=headers, json={"machine_id": "dev-box"})
                    self.assertEqual(lease_resp.status_code, 200)
                    slice_resp = client.get("/api/v1/slice", headers=headers)
                    self.assertEqual(slice_resp.status_code, 200)
                    slice_doc = slice_resp.json()
                    self.assertTrue(slice_doc.get("subject"))
                    self.assertEqual(slice_doc["schema_version"], "2.0.0")

                # Verify sync_aead_local_cache accepts 2.0.0 list-node slices end-to-end.
                class _FakeSyncClient:
                    base_url = "https://omnibus.example.internal"

                    def request_lease(self, machine_id: str, agent_id: str = "omnibus-client") -> dict:
                        return lease_resp.json()

                    def fetch_slice(self, _lease: dict) -> dict:
                        return slice_doc

                cache_key = os.urandom(32)
                cache_dir = Path(tmp) / "central-cache"
                res = sync_aead_local_cache(_FakeSyncClient(), cache_dir, cache_key, machine_id="dev-box")
                self.assertEqual(res["manifest"]["cached_node_count"], 1)
                self.assertEqual(res["manifest"]["subject"], slice_doc["subject"])
                c_settings = CentralModeSettings(
                    url="https://omnibus.example.internal",
                    cache_dir=cache_dir,
                    machine_id="dev-box",
                    home=Path(tmp),
                )
                with patch("omnibus_engine.kg.central_mode.resolve_local_cache_key", return_value=cache_key), patch(
                    "omnibus_engine.kg.central_mode.resolve_id_token", return_value=""
                ):
                    view = load_central_graph_view(c_settings, include_live=False)
                self.assertIn("svc:demo", view["nodes"])
            finally:
                close_fn = getattr(store, "close", None)
                if callable(close_fn):
                    close_fn()

    def test_login_to_central_persists_config_and_preserves_obsidian_vaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            cfg_path = home / "config.json"
            cfg_path.write_text(
                json.dumps({
                    "schema_version": "2.0.0",
                    "mode": "local",
                    "obsidian_vaults": [str(home / "vault")],
                    "last_obsidian_vault": str(home / "vault"),
                    "tiers_dir": str(home / "tiers"),
                }),
                encoding="utf-8",
            )
            fake_pub = {
                "issuer": "https://idp.example.org/application/o/omnibus/",
                "client_id": "omnibus",
                "scope": "openid profile offline_access groups",
            }
            fake_tok = jwt.encode(
                {"sub": "alice", "exp": int(time.time()) + 3600},
                "secret-for-test-only-0123456789abcdef",
                algorithm="HS256",
            )
            with patch.object(bootstrap_mod, "fetch_central_public_config", return_value=fake_pub), patch.object(
                bootstrap_mod, "interactive_login", return_value={"id_token": fake_tok}
            ), patch.object(
                bootstrap_mod,
                "sync_aead_local_cache",
                return_value={"manifest": {"cached_node_count": 2}, "stream_only": {"nodes": {}, "edges": []}},
            ):
                receipt = bootstrap_mod.login_to_central(
                    central_url="https://omnibus.example.internal",
                    open_browser=False,
                    home=home,
                )
            self.assertTrue(receipt["authenticated"])
            saved = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["mode"], "central")
            self.assertEqual(saved["obsidian_vaults"], [str(home / "vault")])
            self.assertEqual(saved["last_obsidian_vault"], str(home / "vault"))
            self.assertEqual(saved["central"]["url"], "https://omnibus.example.internal")
            self.assertEqual(saved["central"]["oidc_client_id"], "omnibus")
            loaded = load_central_mode_settings(home=home, env={})
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.url, "https://omnibus.example.internal")

    def test_load_authz_policy_from_inline_json_and_guards(self) -> None:
        raw = json.dumps({
            "default_clearance": {"rank": 10, "compartments": []},
            "group_clearances": {
                "platform-admins": {"rank": 30, "compartments": ["infra", "security"]},
                "editors": {"rank": 20, "compartments": ["platform"]},
            },
            "writer_groups": ["platform-admins", "admin"],
        })
        policy = load_authz_policy_from_env({"OMNIBUS_AUTHZ_POLICY_JSON": raw})
        ident = policy.resolve_identity({
            "authenticated": True,
            "mode": "oidc_jwks",
            "subject": "alice",
            "groups": ["platform-admins"],
        })
        self.assertEqual(ident["clearance"].rank, 30)
        self.assertEqual(sorted(ident["clearance"].compartments), ["infra", "security"])
        self.assertTrue(ident["is_writer"])

        viewer = policy.resolve_identity({
            "authenticated": True,
            "mode": "oidc_jwks",
            "subject": "bob",
            "groups": ["editors"],
        })
        self.assertEqual(viewer["clearance"].rank, 20)
        self.assertFalse(viewer["is_writer"])

        with self.assertRaises(ValueError):
            load_authz_policy_from_env({"OMNIBUS_AUTHZ_POLICY_JSON": "[]"})
        with self.assertRaises(ValueError):
            load_authz_policy_from_env({"OMNIBUS_AUTHZ_POLICY_JSON": "{" + " " * 66000 + "}"})

    def test_central_get_slice_merges_live_graph_with_mls_filtering_and_oidc_policy(self) -> None:
        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("fastapi optional [server] extra not installed")

        from tests._asgi_client import ASGIClient

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
        rsa_jwk["kid"] = "rsa-slice"
        jwks = JWKSKeySet.from_jwks_dict({"keys": [rsa_jwk]})
        issuer = "https://idp.example.org/application/o/omnibus/"
        verifier = OIDCTokenVerifier(issuer=issuer, audience="omnibus", jwks=jwks)
        policy = load_authz_policy_from_env({
            "OMNIBUS_AUTHZ_POLICY_JSON": json.dumps({
                "default_clearance": {"rank": 10, "compartments": []},
                "group_clearances": {"platform-admins": {"rank": 30, "compartments": ["infra"]}},
                "writer_groups": ["platform-admins"],
            })
        })
        fake_live = {
            "nodes": [
                {"id": "svc:store-win", "label": "Live copy", "classification": {"rank": 10}},
                {"id": "k8s:dev-api", "label": "Dev API", "classification": {"rank": 20, "compartments": ["infra"]}},
                {"id": "sec:enclave", "label": "Top Secret", "classification": {"rank": 45}},
            ],
            "edges": [
                {"source": "svc:store-win", "target": "k8s:dev-api", "relation": "calls"},
                {"source": "k8s:dev-api", "target": "sec:enclave", "relation": "dangling"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "omnibus.db")
            try:
                store.upsert_kg_node({"id": "svc:store-win", "label": "Store copy", "tier": "company"}, tier="company")
                svc = OmnibusAPIService(store)
                with patch("omnibus_engine.api.service.has_live_harvester_config", return_value=True), patch.object(
                    svc, "_load_live_cluster_graph", return_value=fake_live
                ):
                    app = create_app(
                        svc,
                        bound_host="127.0.0.1",
                        oidc_verifier=verifier,
                        authz_policy=policy,
                        allowed_hosts={"127.0.0.1", "localhost"},
                    )
                    client = ASGIClient(app, base_url="http://127.0.0.1:8091")
                    tok = jwt.encode(
                        {"iss": issuer, "aud": "omnibus", "sub": "alice", "groups": ["platform-admins"], "exp": int(time.time()) + 300},
                        priv,
                        algorithm="RS256",
                        headers={"kid": "rsa-slice"},
                    )
                    resp = client.get("/api/v1/slice", headers={"Authorization": f"Bearer {tok}"})
                    self.assertEqual(resp.status_code, 200)
                    doc = resp.json()
                    nodes_by_id = {n["id"]: n for n in doc["nodes"]}
                    self.assertEqual(doc["clearance"]["rank"], 30)
                    self.assertEqual(nodes_by_id["svc:store-win"]["label"], "Store copy")
                    self.assertIn("k8s:dev-api", nodes_by_id)
                    self.assertNotIn("sec:enclave", nodes_by_id)
                    self.assertEqual(len(doc["edges"]), 1)
                    self.assertEqual(doc["edges"][0]["target"], "k8s:dev-api")

                    class _FakeClient:
                        base_url = "https://omnibus.example.internal"

                        def request_lease(self, machine_id: str, agent_id: str = "omnibus-client") -> dict:
                            return client.post("/api/v1/lease", headers={"Authorization": f"Bearer {tok}"}, json={"machine_id": machine_id}).json()

                        def fetch_slice(self, _lease: dict) -> dict:
                            return doc

                    sync_res = sync_aead_local_cache(_FakeClient(), Path(tmp) / "cc", os.urandom(32), machine_id="dev-box")
                    self.assertEqual(sync_res["manifest"]["cached_node_count"], 2)
                    self.assertEqual(sync_res["manifest"]["clearance"]["rank"], 30)
            finally:
                store.close()

    def test_ci_verify_isolated_unit_test_env_strips_and_restores_ambient_llm_vars(self) -> None:
        import importlib.util

        ci_verify_path = Path(__file__).resolve().parents[2] / "scripts" / "ci_verify.py"
        spec = importlib.util.spec_from_file_location("omnibus_ci_verify_env_test", ci_verify_path)
        assert spec is not None and spec.loader is not None
        ci_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ci_mod)

        ambient = {
            "OMNIBUS_ALLOWED_PRIVATE_LLM_HOSTS": "llm.example.internal",
            "OMNIBUS_LOCAL_LLM_URL": "https://llm.example.internal/v1",
            "OMNIBUS_LOCAL_LLM_MODEL": "phi4-mini:3.8b",
            "OMNIBUS_LOCAL_LLM_TOKEN_ENV": "DUMMY_LLM_TOKEN",
            "OMNIBUS_LOCAL_LLM_CA_FILE": "/tmp/example-ca.crt",
        }
        with patch.dict(os.environ, ambient, clear=False):
            with ci_mod._isolated_unit_test_env():
                for key in ambient:
                    self.assertNotIn(key, os.environ)
                os.environ["OMNIBUS_LOCAL_LLM_URL"] = "http://127.0.0.1:11434"
            for key, expected in ambient.items():
                self.assertEqual(os.environ.get(key), expected)


if __name__ == "__main__":
    unittest.main()
