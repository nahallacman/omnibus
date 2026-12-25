# SPDX-License-Identifier: Apache-2.0
"""Red-team industrial authentication, PyJWT OIDC, RBAC, clearance clamping, and AEAD session tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import jwt

from tests._asgi_client import ASGIClient

from omnibus_engine.api.app import create_app
from omnibus_engine.api.auth import JWKSKeySet, OIDCTokenVerifier
from omnibus_engine.api.authz import AuthzPolicy
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.platform.crypto import CRYPTO_BACKEND, ec, ed25519, rsa, serialization
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.sqlite_store import SQLiteStore
from omnibus_engine.workflows.oidc_login import (
    clear_oidc_session,
    load_oidc_session,
    save_oidc_session,
)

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
    "OMNIBUS_INCLUDE_LOCAL_TIERS",
)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class IndustrialAuthAndSecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.rsa_pub = cls.rsa_priv.public_key()
        cls.weak_rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        cls.weak_rsa_pub = cls.weak_rsa_priv.public_key()
        cls.ec_priv = ec.generate_private_key(ec.SECP256R1())
        cls.ec_pub = cls.ec_priv.public_key()
        cls.ed_priv = ed25519.Ed25519PrivateKey.generate()
        cls.ed_pub = cls.ed_priv.public_key()

    def _build_jwks_and_verifier(
        self,
        *,
        issuer: str = "https://idp.example.org/realms/main",
        audience: str = "omnibus-api",
    ) -> tuple[JWKSKeySet, OIDCTokenVerifier]:
        rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.rsa_pub))
        rsa_jwk["kid"] = "rsa-2048"
        ec_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.ec_pub))
        ec_jwk["kid"] = "ec-p256"
        ed_jwk = json.loads(jwt.algorithms.OKPAlgorithm.to_jwk(self.ed_pub))
        ed_jwk["kid"] = "ed-25519"
        ed_jwk["alg"] = "EdDSA"
        jwks = JWKSKeySet.from_jwks_dict({"keys": [rsa_jwk, ec_jwk, ed_jwk]})
        verifier = OIDCTokenVerifier(issuer=issuer, audience=audience, jwks=jwks)
        return jwks, verifier

    def test_valid_rs256_es256_eddsa_oidc_tokens_and_group_extraction(self) -> None:
        self.assertEqual(CRYPTO_BACKEND, "cryptography")
        jwks, verifier = self._build_jwks_and_verifier()
        now = int(time.time())

        # 1. RS256 token with standard groups + Keycloak realm_access roles (ignoring non-string junk).
        rs_tok = jwt.encode(
            {
                "iss": "https://idp.example.org/realms/main",
                "aud": "omnibus-api",
                "sub": "alice",
                "exp": now + 300,
                "nbf": now - 5,
                "groups": ["developers", None, "  "],
                "realm_access": {"roles": ["platform-reader"]},
            },
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        verified_rs = verifier.verify(rs_tok)
        self.assertTrue(verified_rs["authenticated"])
        self.assertEqual(verified_rs["mode"], "oidc_jwks")
        self.assertEqual(verified_rs["subject"], "alice")
        self.assertEqual(verified_rs["groups"], ["developers", "platform-reader"])

        # 2. ES256 token with Entra/Okta roles + groups.
        es_tok = jwt.encode(
            {
                "iss": "https://idp.example.org/realms/main",
                "aud": "omnibus-api",
                "sub": "bob",
                "exp": now + 300,
                "groups": ["security-enclave"],
                "roles": ["sre-oncall"],
            },
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-p256"},
        )
        verified_es = verifier.verify(es_tok)
        self.assertEqual(verified_es["subject"], "bob")
        self.assertEqual(verified_es["groups"], ["security-enclave", "sre-oncall"])

        # 3. EdDSA (Ed25519) token via JWKS OKP JWK and direct public-key registration.
        ed_tok = jwt.encode(
            {
                "iss": "https://idp.example.org/realms/main",
                "aud": "omnibus-api",
                "sub": "carol",
                "exp": now + 300,
                "groups": ["platform-writers", "auditors"],
            },
            self.ed_priv,
            algorithm="EdDSA",
            headers={"kid": "ed-25519"},
        )
        verified_ed = verifier.verify(ed_tok)
        self.assertEqual(verified_ed["subject"], "carol")
        self.assertEqual(verified_ed["groups"], ["auditors", "platform-writers"])

        jwks.register_public_key("ed-raw", self.ed_pub)
        ed_raw_tok = jwt.encode(
            {
                "iss": "https://idp.example.org/realms/main",
                "aud": "omnibus-api",
                "sub": "dave",
                "exp": now + 300,
                "groups": ["developers"],
            },
            self.ed_priv,
            algorithm="EdDSA",
            headers={"kid": "ed-raw"},
        )
        self.assertEqual(verifier.verify(ed_raw_tok)["subject"], "dave")

    def test_oidc_adversarial_negative_matrix_fails_closed(self) -> None:
        jwks, verifier = self._build_jwks_and_verifier()
        now = int(time.time())
        iss = "https://idp.example.org/realms/main"

        # 1. Expired exp (beyond clock skew).
        exp_tok = jwt.encode(
            {"iss": iss, "aud": "omnibus-api", "sub": "alice", "exp": now - 120},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(exp_tok)

        # 2. Future nbf (not yet valid, beyond clock skew).
        nbf_tok = jwt.encode(
            {"iss": iss, "aud": "omnibus-api", "sub": "alice", "nbf": now + 180, "exp": now + 600},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(nbf_tok)

        # 3. Wrong issuer (iss).
        bad_iss = jwt.encode(
            {"iss": "https://rogue-idp.example.org/realms/main", "aud": "omnibus-api", "sub": "alice", "exp": now + 300},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(bad_iss)

        # 4. Wrong audience (aud).
        bad_aud = jwt.encode(
            {"iss": iss, "aud": "other-app", "sub": "alice", "exp": now + 300},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(bad_aud)

        # 5. alg: none unsigned token attack.
        none_hdr = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": "rsa-2048"}).encode("utf-8"))
        none_pay = _b64url(json.dumps({"iss": iss, "aud": "omnibus-api", "sub": "evil", "exp": now + 300}).encode("utf-8"))
        with self.assertRaises(PermissionError):
            verifier.verify(f"{none_hdr}.{none_pay}.")

        # 6. HS256-signed-with-RSA-public-key algorithm-confusion attack.
        pub_pem = self.rsa_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        conf_hdr = _b64url(json.dumps({"alg": "HS256", "kid": "rsa-2048"}).encode("utf-8"))
        conf_pay = _b64url(json.dumps({"iss": iss, "aud": "omnibus-api", "sub": "evil", "exp": now + 300}).encode("utf-8"))
        conf_sig = _b64url(hmac.new(pub_pem, f"{conf_hdr}.{conf_pay}".encode("ascii"), hashlib.sha256).digest())
        with self.assertRaises(PermissionError):
            verifier.verify(f"{conf_hdr}.{conf_pay}.{conf_sig}")

        # 7. Unknown kid.
        unknown_kid_tok = jwt.encode(
            {"iss": iss, "aud": "omnibus-api", "sub": "alice", "exp": now + 300},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "unknown-kid-999"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(unknown_kid_tok)

        # 8. Cross-key algorithm mismatch (RS256 token pointing at EC kid).
        mismatch_tok = jwt.encode(
            {"iss": iss, "aud": "omnibus-api", "sub": "alice", "exp": now + 300},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "ec-p256"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(mismatch_tok)

        # 9. Missing exp and blank sub claims fail closed.
        no_exp_tok = jwt.encode(
            {"iss": iss, "aud": "omnibus-api", "sub": "alice"},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(no_exp_tok)

        blank_sub_tok = jwt.encode(
            {"iss": iss, "aud": "omnibus-api", "sub": "   ", "exp": now + 300},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(blank_sub_tok)

        # 10. Weak 1024-bit RSA key rejection (both direct public key and JWK dict).
        with self.assertRaises(PermissionError):
            JWKSKeySet().register_public_key("weak", self.weak_rsa_pub)
        weak_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.weak_rsa_pub))
        weak_jwk["kid"] = "weak-jwk"
        with self.assertRaises(PermissionError):
            JWKSKeySet.from_jwks_dict({"keys": [weak_jwk]})

        # 11. Verifier construction rejects alg:none, mixed HS*+RS*, non-HTTPS remote JWKS, and IMDS SSRF.
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks=jwks, algorithms=("RS256", "HS256"))
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks=jwks, algorithms=("none",))
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks=jwks, algorithms=("HS256",))
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks_uri="http://jwks.example.org/jwks.json")
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks_uri="file:///etc/passwd")
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks_uri="https://169.254.169.254/jwks.json")
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks_uri="https://metadata.google.internal/jwks.json")

        # 12. AuthzPolicy fails closed if called directly with authenticated=False.
        policy = AuthzPolicy(
            group_clearances={"admin": SecurityLabel(50, frozenset({"crown-jewel"}))},
            writer_groups=frozenset({"admin"}),
        )
        unauth_id = policy.resolve_identity(
            {"authenticated": False, "mode": "oidc_jwks", "subject": "admin", "groups": ["admin"]}
        )
        self.assertFalse(unauth_id["authenticated"])
        self.assertFalse(unauth_id["is_writer"])
        self.assertEqual(unauth_id["clearance"], SecurityLabel(0, frozenset()))

    def test_fastapi_rbac_clearance_clamping_openapi_auth_and_non_loopback_guard(self) -> None:
        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("fastapi optional [server] extra not installed")

        _, verifier = self._build_jwks_and_verifier(issuer="https://idp.example.org", audience="omnibus-api")
        policy = AuthzPolicy(
            group_clearances={
                "developers": SecurityLabel(10, frozenset({"platform"})),
                "security-enclave": SecurityLabel(40, frozenset({"platform", "crown-jewel"})),
            },
            writer_groups=frozenset({"platform-writers"}),
        )

        clean_env = {k: "" for k in _AUTH_ENV_KEYS}
        # Disable auto-detected in-cluster K8s ServiceAccount TokenReview when running inside a K8s CI runner pod.
        clean_env["OMNIBUS_LIVE_API_AUTH_MODES"] = "none"
        with mock.patch.dict(os.environ, clean_env), tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "sec.db")
            try:
                svc = OmnibusAPIService(store, replica_id="sec-pod", include_local_tiers=False)

                # Non-loopback bind without auth (or with allow_anonymous=True) MUST fail closed.
                with self.assertRaises(RuntimeError):
                    create_app(svc, bound_host="0.0.0.0")
                with self.assertRaises(RuntimeError):
                    create_app(svc, bound_host="0.0.0.0", allow_anonymous=True)
                # Non-loopback bind WITH OIDC verifier is permitted.
                self.assertIsNotNone(create_app(svc, bound_host="0.0.0.0", oidc_verifier=verifier, authz_policy=policy))

                # Seed multi-tier / multi-compartment nodes to test both rank and compartment clamping.
                store.upsert_kg_node(
                    {"id": "svc:public-api", "label": "Public API", "kind": "service", "security_label": {"rank": 0, "compartments": []}},
                    tier="company",
                )
                store.upsert_kg_node(
                    {"id": "svc:platform-core", "label": "Platform Core", "kind": "service", "security_label": {"rank": 10, "compartments": ["platform"]}},
                    tier="company",
                )
                store.upsert_kg_node(
                    {"id": "svc:enclave-keyring", "label": "Enclave Keyring", "kind": "service", "security_label": {"rank": 10, "compartments": ["crown-jewel"]}},
                    tier="company",
                )
                store.upsert_kg_node(
                    {"id": "svc:vault-root", "label": "Vault Root Enclave", "kind": "service", "security_label": {"rank": 40, "compartments": ["crown-jewel"]}},
                    tier="company",
                )

                app = create_app(svc, bound_host="127.0.0.1", oidc_verifier=verifier, authz_policy=policy)
                client = ASGIClient(app, base_url="http://127.0.0.1:8091")

                # Health probes remain reachable without auth; OpenAPI & API routes MUST return 401.
                self.assertEqual(client.get("/healthz").status_code, 200)
                self.assertEqual(client.get("/readyz").status_code, 200)
                r_openapi_unauth = client.get("/openapi.json")
                self.assertEqual(r_openapi_unauth.status_code, 401)
                self.assertEqual(r_openapi_unauth.headers.get("www-authenticate"), "Bearer")
                self.assertEqual(r_openapi_unauth.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(r_openapi_unauth.headers.get("x-frame-options"), "DENY")
                self.assertEqual(r_openapi_unauth.headers.get("cache-control"), "no-store")
                self.assertEqual(r_openapi_unauth.headers.get("referrer-policy"), "no-referrer")
                self.assertEqual(client.get("/docs").status_code, 401)
                self.assertEqual(client.get("/api/v1/graph/catalog").status_code, 401)

                now = int(time.time())
                alice_tok = jwt.encode(
                    {"iss": "https://idp.example.org", "aud": "omnibus-api", "sub": "alice", "groups": ["developers"], "exp": now + 300},
                    self.rsa_priv,
                    algorithm="RS256",
                    headers={"kid": "rsa-2048"},
                )
                bob_tok = jwt.encode(
                    {
                        "iss": "https://idp.example.org",
                        "aud": "omnibus-api",
                        "sub": "bob",
                        "groups": ["security-enclave", "platform-writers"],
                        "exp": now + 300,
                    },
                    self.ed_priv,
                    algorithm="EdDSA",
                    headers={"kid": "ed-25519"},
                )
                alice_h = {"Authorization": f"Bearer {alice_tok}"}
                bob_h = {"Authorization": f"Bearer {bob_tok}"}

                # OpenAPI succeeds once authenticated.
                r_openapi_auth = client.get("/openapi.json", headers=alice_h)
                self.assertEqual(r_openapi_auth.status_code, 200)
                self.assertIn("paths", r_openapi_auth.json())

                # Reader-only principal gets 200 on read/catalog/ask/backstage/slice endpoints,
                # and ?rank=100&compartments=crown-jewel NEVER escalates above verified clearance.
                r_cat = client.get("/api/v1/graph/catalog?rank=100&compartments=crown-jewel", headers=alice_h)
                self.assertEqual(r_cat.status_code, 200)
                cat_ids = {n["id"] for n in r_cat.json()["nodes"]}
                self.assertIn("svc:public-api", cat_ids)
                self.assertNotIn("svc:enclave-keyring", cat_ids)
                self.assertNotIn("svc:vault-root", cat_ids)

                r_ask = client.post(
                    "/api/v1/ask?rank=100&compartments=crown-jewel",
                    headers=alice_h,
                    json={"question": "vault root enclave keyring public api"},
                )
                self.assertEqual(r_ask.status_code, 200)
                ask_body = r_ask.json()
                ask_ids = {n["id"] for n in ask_body["matched_nodes"]}
                self.assertIn("svc:public-api", ask_ids)
                self.assertNotIn("svc:enclave-keyring", ask_ids)
                self.assertNotIn("svc:vault-root", ask_ids)
                self.assertNotIn("Vault Root Enclave", ask_body["answer"])

                r_ops = client.get("/api/v1/opscryer/graph?rank=100&compartments=crown-jewel", headers=alice_h)
                self.assertEqual(r_ops.status_code, 200)
                self.assertEqual(r_ops.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(r_ops.headers.get("x-frame-options"), "DENY")
                self.assertEqual(r_ops.headers.get("cache-control"), "no-store")
                self.assertEqual(r_ops.headers.get("referrer-policy"), "no-referrer")
                ops_ids = {n["id"] for n in r_ops.json()["nodes"]}
                self.assertIn("svc:public-api", ops_ids)
                self.assertNotIn("svc:enclave-keyring", ops_ids)
                self.assertNotIn("svc:vault-root", ops_ids)

                r_bs = client.get("/api/v1/backstage/entities?rank=100&compartments=crown-jewel", headers=alice_h)
                self.assertEqual(r_bs.status_code, 200)
                bs_ids = {e["metadata"]["annotations"]["omnibus-engine/node-id"] for e in r_bs.json()["entities"]}
                self.assertIn("svc:public-api", bs_ids)
                self.assertNotIn("svc:enclave-keyring", bs_ids)
                self.assertNotIn("svc:vault-root", bs_ids)

                # /api/v1/slice enforces both rank AND compartments (no escalation, preserves verified compartments).
                r_slice_esc = client.get("/api/v1/slice?rank=100&compartments=crown-jewel", headers=alice_h)
                self.assertEqual(r_slice_esc.status_code, 200)
                slice_esc_ids = {n["id"] for n in r_slice_esc.json()["nodes"]}
                self.assertIn("svc:public-api", slice_esc_ids)
                self.assertNotIn("svc:enclave-keyring", slice_esc_ids)
                self.assertNotIn("svc:vault-root", slice_esc_ids)

                r_slice_alice = client.get("/api/v1/slice", headers=alice_h)
                self.assertEqual(r_slice_alice.status_code, 200)
                slice_alice_ids = {n["id"] for n in r_slice_alice.json()["nodes"]}
                self.assertIn("svc:public-api", slice_alice_ids)
                self.assertIn("svc:platform-core", slice_alice_ids)
                self.assertNotIn("svc:enclave-keyring", slice_alice_ids)
                self.assertNotIn("svc:vault-root", slice_alice_ids)

                # Lease spoofing attempt -> strictly bound to alice & downward-clamped clearance.
                lease_r = client.post(
                    "/api/v1/lease",
                    headers=alice_h,
                    json={"subject": "admin", "user_rank": 50, "user_compartments": ["crown-jewel"]},
                )
                self.assertEqual(lease_r.status_code, 200)
                lease_body = lease_r.json()
                self.assertEqual(lease_body["subject"], "alice")
                self.assertLessEqual(lease_body["effective_label"]["rank"], 10)
                self.assertNotIn("crown-jewel", lease_body["effective_label"]["compartments"])

                # Reader-only principal MUST receive 403 Forbidden on EVERY mutating route.
                mutating_calls = (
                    ("/api/v1/nodes", {"tier": "company", "node": {"id": "svc:injected", "label": "Injected"}}),
                    ("/api/v1/edges", {"tier": "company", "edge": {"source": "svc:public-api", "target": "svc:platform-core", "relation": "calls"}}),
                    ("/api/v1/nodes/delete", {"node_id": "svc:public-api"}),
                    ("/api/v1/graph/dynamic-event", {"event_type": "alert", "payload": {"node_id": "svc:public-api"}}),
                    ("/api/v1/scopes", {"id": "scope-rogue", "name": "Rogue Scope", "tiers": ["company"], "sources": ["omnibus-kg"]}),
                    ("/api/v1/graph/sources/refresh", None),
                    ("/api/v1/graph/refresh", None),
                    ("/api/v1/telemetry/refresh", None),
                )
                for path, payload in mutating_calls:
                    resp = (
                        client.post(path, headers=alice_h, json=payload)
                        if payload is not None
                        else client.post(path, headers=alice_h)
                    )
                    self.assertEqual(resp.status_code, 403, f"Expected 403 for reader on POST {path}, got {resp.status_code}")

                # High-clearance writer (Bob, EdDSA) sees enclave nodes, can narrow downward, and can mutate.
                r_bob_ops = client.get("/api/v1/opscryer/graph", headers=bob_h)
                self.assertEqual(r_bob_ops.status_code, 200)
                bob_ids = {n["id"] for n in r_bob_ops.json()["nodes"]}
                self.assertIn("svc:vault-root", bob_ids)
                self.assertIn("svc:enclave-keyring", bob_ids)

                r_bob_slice = client.get("/api/v1/slice", headers=bob_h)
                self.assertEqual(r_bob_slice.status_code, 200)
                self.assertIn("svc:vault-root", {n["id"] for n in r_bob_slice.json()["nodes"]})

                # Voluntary downward narrowing by rank and by compartment works cleanly.
                r_bob_narrow_rank = client.get("/api/v1/opscryer/graph?rank=10", headers=bob_h)
                self.assertNotIn("svc:vault-root", {n["id"] for n in r_bob_narrow_rank.json()["nodes"]})
                r_bob_narrow_comp = client.get("/api/v1/slice?compartments=platform", headers=bob_h)
                bob_comp_ids = {n["id"] for n in r_bob_narrow_comp.json()["nodes"]}
                self.assertIn("svc:platform-core", bob_comp_ids)
                self.assertNotIn("svc:enclave-keyring", bob_comp_ids)
                self.assertNotIn("svc:vault-root", bob_comp_ids)

                # Explicit downward lease narrowing to rank=0 and rank=10 (preserving compartments) works.
                bob_lease_zero = client.post("/api/v1/lease", headers=bob_h, json={"user_rank": 0})
                self.assertEqual(bob_lease_zero.status_code, 200)
                self.assertEqual(bob_lease_zero.json()["effective_label"]["rank"], 0)
                bob_lease_10 = client.post("/api/v1/lease", headers=bob_h, json={"user_rank": 10})
                self.assertEqual(bob_lease_10.status_code, 200)
                self.assertEqual(bob_lease_10.json()["effective_label"]["rank"], 10)
                self.assertIn("platform", bob_lease_10.json()["effective_label"]["compartments"])

                # Writer succeeds on mutating endpoints.
                self.assertEqual(
                    client.post("/api/v1/nodes", headers=bob_h, json={"tier": "company", "node": {"id": "svc:approved", "label": "Approved"}}).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/edges",
                        headers=bob_h,
                        json={"tier": "company", "edge": {"source": "svc:public-api", "target": "svc:approved", "relation": "calls"}},
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post("/api/v1/graph/dynamic-event", headers=bob_h, json={"event_type": "deploy", "payload": {"node_id": "svc:approved"}}).status_code,
                    200,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/scopes",
                        headers=bob_h,
                        json={"id": "scope-ops", "name": "Ops Scope", "tiers": ["company"], "sources": ["omnibus-kg"]},
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.post("/api/v1/nodes/delete", headers=bob_h, json={"node_id": "svc:approved"}).status_code,
                    200,
                )

                # HTTP perimeter checks: DNS-rebinding Host, CSRF Origin, and 64 KiB body cap.
                self.assertEqual(client.get("/api/status", headers={**alice_h, "Host": "evil.example.org"}).status_code, 403)
                self.assertEqual(
                    client.post(
                        "/api/v1/nodes",
                        headers={**bob_h, "Origin": "https://evil.example.org"},
                        json={"tier": "company", "node": {"id": "svc:csrf", "label": "CSRF"}},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        "/api/v1/graph/dynamic-event",
                        headers=bob_h,
                        json={"event_type": "oversized", "payload": {"blob": "x" * 70000}},
                    ).status_code,
                    413,
                )
            finally:
                store.close()

    def test_oidc_session_encrypted_at_rest_and_tamper_evident(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "omnibus_home"
            secret_token = "eyJ.SYNTHETIC_ACCESS_TOKEN.sig"
            saved_path = save_oidc_session({"access_token": secret_token, "sub": "alice"}, home=home)
            self.assertEqual(saved_path.name, "oidc-session.aead.json")
            raw_disk = saved_path.read_text(encoding="utf-8")
            # Plaintext token must NEVER appear on disk!
            self.assertNotIn(secret_token, raw_disk)
            self.assertIn("omnibus-secret/v1", raw_disk)

            loaded = load_oidc_session(home=home)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["access_token"], secret_token)

            # Tampering ciphertext fails closed (returns None instead of accepting corrupted data).
            doc = json.loads(raw_disk)
            ct_hex = str(doc["ct"])
            doc["ct"] = ("ff" if not ct_hex.startswith("ff") else "00") + ct_hex[2:]
            saved_path.write_text(json.dumps(doc) + "\n", encoding="utf-8", newline="\n")
            self.assertIsNone(load_oidc_session(home=home))

            self.assertTrue(clear_oidc_session(home=home))
            self.assertFalse(saved_path.exists())


if __name__ == "__main__":
    unittest.main()
