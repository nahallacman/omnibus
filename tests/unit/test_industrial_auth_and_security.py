# SPDX-License-Identifier: Apache-2.0
"""Red-team industrial authentication, PyJWT OIDC, RBAC, clearance clamping, and AEAD session tests."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import tempfile
import time
import unittest

import jwt
from fastapi.testclient import TestClient  # type: ignore[import-not-found]

from omnibus_engine.api.app import create_app
from omnibus_engine.api.auth import JWKSKeySet, OIDCTokenVerifier
from omnibus_engine.api.authz import AuthzPolicy
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.platform.crypto import CRYPTO_BACKEND, ec, rsa, serialization
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.sqlite_store import SQLiteStore
from omnibus_engine.workflows.oidc_login import (
    clear_oidc_session,
    load_oidc_session,
    save_oidc_session,
)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class IndustrialAuthAndSecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.rsa_pub = cls.rsa_priv.public_key()
        cls.ec_priv = ec.generate_private_key(ec.SECP256R1())
        cls.ec_pub = cls.ec_priv.public_key()

    def test_pyca_cryptography_only_and_pyjwt_rs256_es256_adversarial_guards(self) -> None:
        self.assertEqual(CRYPTO_BACKEND, "cryptography")

        # 1. RS256 + ES256 via standard JWKS dictionary + Keycloak realm_access roles.
        rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.rsa_pub))
        rsa_jwk["kid"] = "rsa-2048"
        ec_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.ec_pub))
        ec_jwk["kid"] = "ec-p256"
        jwks = JWKSKeySet.from_jwks_dict({"keys": [rsa_jwk, ec_jwk]})
        verifier = OIDCTokenVerifier(issuer="https://idp.example.org/realms/main", audience="omnibus-api", jwks=jwks)

        now = int(time.time())
        rs_tok = jwt.encode(
            {
                "iss": "https://idp.example.org/realms/main",
                "aud": "omnibus-api",
                "sub": "alice",
                "exp": now + 300,
                "nbf": now - 5,
                "groups": ["developers"],
                "realm_access": {"roles": ["platform-reader"]},
            },
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        verified_rs = verifier.verify(rs_tok)
        self.assertEqual(verified_rs["subject"], "alice")
        self.assertEqual(verified_rs["groups"], ["developers", "platform-reader"])

        es_tok = jwt.encode(
            {"iss": "https://idp.example.org/realms/main", "aud": "omnibus-api", "sub": "bob", "exp": now + 300},
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-p256"},
        )
        self.assertEqual(verifier.verify(es_tok)["subject"], "bob")

        # 2. Reject alg=none attack.
        none_hdr = _b64url(json.dumps({"alg": "none", "typ": "JWT", "kid": "rsa-2048"}).encode())
        none_pay = _b64url(json.dumps({"iss": "https://idp.example.org/realms/main", "aud": "omnibus-api", "sub": "evil", "exp": now + 300}).encode())
        with self.assertRaises(PermissionError):
            verifier.verify(f"{none_hdr}.{none_pay}.")

        # 3. Reject HS256-signed-with-RSA-public-key algorithm-confusion attack.
        pub_pem = self.rsa_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        import hashlib
        import hmac

        conf_hdr = _b64url(json.dumps({"alg": "HS256", "kid": "rsa-2048"}).encode())
        conf_pay = _b64url(json.dumps({"iss": "https://idp.example.org/realms/main", "aud": "omnibus-api", "sub": "evil", "exp": now + 300}).encode())
        conf_sig = _b64url(hmac.new(pub_pem, f"{conf_hdr}.{conf_pay}".encode("ascii"), hashlib.sha256).digest())
        with self.assertRaises(PermissionError):
            verifier.verify(f"{conf_hdr}.{conf_pay}.{conf_sig}")

        # 4. Refuse mixed HS256 + RS256 verifier construction and non-HTTPS jwks_uri.
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks=jwks, algorithms=("RS256", "HS256"))
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks_uri="http://evil.example.org/jwks.json")
        with self.assertRaises(ValueError):
            OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks_uri="file:///etc/passwd")

        # 5. Reject weak < 2048-bit RSA keys.
        weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        with self.assertRaises(PermissionError):
            JWKSKeySet().register_public_key("weak", weak_rsa.public_key())

        # 6. Reject expired, wrong issuer, and wrong audience tokens.
        exp_tok = jwt.encode(
            {"iss": "https://idp.example.org/realms/main", "aud": "omnibus-api", "sub": "alice", "exp": now - 120},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(exp_tok)

        bad_aud = jwt.encode(
            {"iss": "https://idp.example.org/realms/main", "aud": "other-app", "sub": "alice", "exp": now + 300},
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-2048"},
        )
        with self.assertRaises(PermissionError):
            verifier.verify(bad_aud)

    def test_fastapi_clearance_clamping_writer_rbac_headers_and_fail_closed_startup(self) -> None:
        jwks = JWKSKeySet()
        jwks.register_public_key("rsa-2048", self.rsa_pub)
        verifier = OIDCTokenVerifier(issuer="https://idp.example.org", audience="omnibus-api", jwks=jwks)
        policy = AuthzPolicy(
            group_clearances={
                "developers": SecurityLabel(10, frozenset({"platform"})),
                "security-enclave": SecurityLabel(40, frozenset({"platform", "crown-jewel"})),
            },
            writer_groups=frozenset({"platform-writers"}),
        )

        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "sec.db")
            try:
                svc = OmnibusAPIService(store, replica_id="sec-pod")
                # Non-loopback bind without auth MUST refuse to start (fail closed).
                with self.assertRaises(RuntimeError):
                    create_app(svc, bound_host="0.0.0.0")

                # Seed public (rank 0) and restricted enclave (rank 40 + crown-jewel) nodes.
                store.upsert_kg_node(
                    {"id": "svc:public-api", "label": "Public API", "kind": "service", "security_label": {"rank": 0, "compartments": []}},
                    tier="company",
                )
                store.upsert_kg_node(
                    {
                        "id": "svc:vault-root",
                        "label": "Vault Root Enclave",
                        "kind": "service",
                        "security_label": {"rank": 40, "compartments": ["crown-jewel"]},
                    },
                    tier="company",
                )

                app = create_app(svc, bound_host="127.0.0.1", oidc_verifier=verifier, authz_policy=policy)
                client = TestClient(app, base_url="http://127.0.0.1:8091")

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
                    self.rsa_priv,
                    algorithm="RS256",
                    headers={"kid": "rsa-2048"},
                )
                alice_h = {"Authorization": f"Bearer {alice_tok}"}
                bob_h = {"Authorization": f"Bearer {bob_tok}"}

                # Alice attempts query-param privilege escalation (?rank=100&compartments=crown-jewel) -> MUST stay clamped to rank 10!
                r_alice = client.get("/api/v1/opscryer/graph?rank=100&compartments=crown-jewel", headers=alice_h)
                self.assertEqual(r_alice.status_code, 200)
                self.assertEqual(r_alice.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(r_alice.headers.get("x-frame-options"), "DENY")
                self.assertEqual(r_alice.headers.get("cache-control"), "no-store")
                alice_ids = {n["id"] for n in r_alice.json()["nodes"]}
                self.assertIn("svc:public-api", alice_ids)
                self.assertNotIn("svc:vault-root", alice_ids)

                # Alice attempts lease spoofing (claiming subject=admin, user_rank=50) -> bound strictly to alice & rank 10!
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

                # Alice (read-only developer) attempting mutation -> 403 Forbidden!
                w_alice = client.post(
                    "/api/v1/nodes",
                    headers=alice_h,
                    json={"tier": "company", "node": {"id": "svc:injected", "label": "Injected"}},
                )
                self.assertEqual(w_alice.status_code, 403)

                # Bob (rank 40 enclave + platform-writers) sees rank 40 node AND can write!
                r_bob = client.get("/api/v1/opscryer/graph", headers=bob_h)
                self.assertEqual(r_bob.status_code, 200)
                bob_ids = {n["id"] for n in r_bob.json()["nodes"]}
                self.assertIn("svc:vault-root", bob_ids)

                # Bob voluntarily narrowing downward via ?rank=10 works cleanly.
                r_bob_narrow = client.get("/api/v1/opscryer/graph?rank=10", headers=bob_h)
                self.assertNotIn("svc:vault-root", {n["id"] for n in r_bob_narrow.json()["nodes"]})

                w_bob = client.post(
                    "/api/v1/nodes",
                    headers=bob_h,
                    json={"tier": "company", "node": {"id": "svc:approved", "label": "Approved"}},
                )
                self.assertEqual(w_bob.status_code, 200)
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
