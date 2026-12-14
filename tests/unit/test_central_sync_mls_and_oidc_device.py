# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Central Sync MLS writer checks, AEAD local cache sealing, and OIDC device flow."""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest

from omnibus_engine.api.central_server import build_central_server
from omnibus_engine.api.central_sync import (
    CACHE_ENVELOPE_FILE,
    CentralOIDCVerifier,
    CentralSyncClient,
    CentralSyncError,
    CentralSyncPolicy,
    CentralSyncService,
    MemoryGraphStore,
    OIDCVerificationError,
    encode_lease_header,
    load_aead_local_cache,
    sync_aead_local_cache,
)
from omnibus_engine.dev_idp import DevIdentityProvider, build_dev_idp_server
from omnibus_engine.workflows.oidc_login import (
    OIDCClientConfig,
    interactive_login,
    load_device_session,
    refresh_tokens,
    session_id_token,
)


def _sample_graph() -> dict:
    return {
        "nodes": {
            "pub:doc": {"label": "Public", "summary": "public info", "classification": {"rank": 0, "compartments": []}},
            "alpha:sec": {"label": "Alpha Sec", "summary": "alpha-secret-xyz", "classification": {"rank": 30, "compartments": ["alpha"]}},
            "alpha:enclave": {"label": "Enclave", "summary": "enclave-crown-999", "classification": {"rank": 40, "compartments": ["alpha"]}},
            "beta:only": {"label": "Beta", "summary": "beta-secret-abc", "classification": {"rank": 20, "compartments": ["beta"]}},
        },
        "edges": [
            {"source": "pub:doc", "target": "alpha:sec", "relation": "links"},
            {"source": "alpha:sec", "target": "beta:only", "relation": "hidden_link"},
        ],
    }


def _sample_policy(issuer: str) -> CentralSyncPolicy:
    return CentralSyncPolicy.from_dict({
        "oidc": {"issuer": issuer, "audience": "omnibus-central", "client_id": "omnibus-central", "allow_insecure_http": True},
        "groups_claim": "groups",
        "default_label": {"rank": 0, "compartments": []},
        "group_mappings": {
            "team-alpha": {"rank": 30, "compartments": ["alpha"]},
            "alpha-enclave": {"rank": 40, "compartments": ["alpha"]},
            "team-beta": {"rank": 20, "compartments": ["beta"]},
        },
        "unlabeled_node_label": {"rank": 10, "compartments": []},
        "stream_only_min_rank": 40,
        "lease_ttl_seconds": 300,
        "writer_groups": ["kg-writers"],
    })


class TestCentralSyncMLSAndOIDCDevice(unittest.TestCase):
    def test_writer_mls_dominance_anti_downgrade_and_oracle_protection(self) -> None:
        idp = DevIdentityProvider(
            "http://127.0.0.1:9999",
            users={
                "alice": ["team-alpha", "alpha-enclave", "kg-writers"],
                "bob": ["team-beta"],
                "beta-writer": ["team-beta", "kg-writers"],
            },
            client_ids=["omnibus-central"],
        )
        policy = _sample_policy(idp.issuer)
        verifier = CentralOIDCVerifier(
            idp.issuer, "omnibus-central", allow_insecure_http=True, jwks_fetcher=idp.jwks
        )
        store = MemoryGraphStore(_sample_graph())
        svc = CentralSyncService(policy, verifier, secrets.token_bytes(32), store)

        alice_claims = svc.authenticate(f"Bearer {idp.id_token('alice', 'omnibus-central')}")
        alice_lease = encode_lease_header(svc.issue_lease(alice_claims, {"machine_id": "m1"}))

        bob_claims = svc.authenticate(f"Bearer {idp.id_token('bob', 'omnibus-central')}")
        bob_lease = encode_lease_header(svc.issue_lease(bob_claims, {"machine_id": "m2"}))

        bw_claims = svc.authenticate(f"Bearer {idp.id_token('beta-writer', 'omnibus-central')}")
        bw_lease = encode_lease_header(svc.issue_lease(bw_claims, {"machine_id": "m3"}))

        # Non-writer bob rejected
        with self.assertRaises(OIDCVerificationError):
            svc.upsert_node(bob_claims, bob_lease, {"node_id": "beta:n1", "tier": "group", "classification": {"rank": 10}})

        # Writer cannot write above own clearance (beta-writer writing alpha compartment)
        with self.assertRaises(OIDCVerificationError):
            svc.upsert_node(bw_claims, bw_lease, {"node_id": "alpha:forged", "tier": "group", "classification": {"rank": 30, "compartments": ["alpha"]}})

        # Anti-downgrade: alice cannot lower alpha:sec from rank 30 -> rank 10
        with self.assertRaises(OIDCVerificationError):
            svc.upsert_node(alice_claims, alice_lease, {"node_id": "alpha:sec", "tier": "group", "classification": {"rank": 10}})

        # Oracle protection: removing missing vs invisible node returns identical error message
        with self.assertRaises(OIDCVerificationError) as err_missing:
            svc.remove_node(bw_claims, bw_lease, {"node_id": "does:not:exist"})
        with self.assertRaises(OIDCVerificationError) as err_hidden:
            svc.remove_node(bw_claims, bw_lease, {"node_id": "alpha:enclave"})
        self.assertEqual(str(err_missing.exception), str(err_hidden.exception))

        # Removing alpha:sec only counts edges visible to alice (pub:doc->alpha:sec, NOT alpha:sec->beta:only)
        rem = svc.remove_node(alice_claims, alice_lease, {"node_id": "alpha:sec"})
        self.assertEqual(rem["edges_removed"], 1)

    def test_device_flow_aead_cache_isolation_and_401_purge(self) -> None:
        idp = DevIdentityProvider(
            "http://127.0.0.1:0",
            users={"alice": ["team-alpha", "alpha-enclave", "kg-writers"]},
            client_ids=["omnibus-central"],
            auto_approve=True,
            id_token_ttl=120,
        )
        idp_srv = build_dev_idp_server(idp, "127.0.0.1", 0, quiet=True)
        idp_port = idp_srv.server_address[1]
        idp.issuer = f"http://127.0.0.1:{idp_port}"
        t_idp = threading.Thread(target=idp_srv.serve_forever, daemon=True)
        t_idp.start()

        policy = _sample_policy(idp.issuer)
        verifier = CentralOIDCVerifier(idp.issuer, "omnibus-central", allow_insecure_http=True)
        svc = CentralSyncService(policy, verifier, secrets.token_bytes(32), MemoryGraphStore(_sample_graph()))
        cen_srv = build_central_server(svc, host="127.0.0.1", port=0, quiet=True)
        cen_port = cen_srv.server_address[1]
        t_cen = threading.Thread(target=cen_srv.serve_forever, daemon=True)
        t_cen.start()

        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                key = secrets.token_bytes(32)
                cfg = OIDCClientConfig(issuer=idp.issuer, client_id="omnibus-central", allow_insecure_http=True)
                sess = interactive_login(cfg, root, key, say=lambda _: None, open_browser=False, login_hint="alice")
                self.assertIn("id_token", sess)
                self.assertIsNotNone(load_device_session(root, key))

                # Silent refresh_token rotation
                refreshed = refresh_tokens(cfg, sess["refresh_token"])
                self.assertNotEqual(refreshed["refresh_token"], sess["refresh_token"])
                self.assertTrue(bool(session_id_token(root, key, cfg, min_validity=10.0)))

                cache_dir = root / "cache"
                client = CentralSyncClient(f"http://127.0.0.1:{cen_port}", sess["id_token"], allow_insecure_http=True)
                sync_res = sync_aead_local_cache(client, cache_dir, key, machine_id="lap-1")
                self.assertEqual(sync_res["manifest"]["cached_node_count"], 2)
                self.assertEqual(sync_res["manifest"]["stream_only_node_count"], 1)
                self.assertIn("alpha:enclave", sync_res["stream_only"]["nodes"])

                # Verify zero plaintext secret or enclave node leaked to disk
                raw_disk = b"".join(p.read_bytes() for p in cache_dir.rglob("*") if p.is_file())
                self.assertNotIn(b"alpha-secret-xyz", raw_disk)
                self.assertNotIn(b"enclave-crown-999", raw_disk)
                self.assertNotIn(b"alpha:enclave", raw_disk)

                # Verify decrypted cache restores rank < 40 nodes cleanly
                loaded = load_aead_local_cache(cache_dir, key)
                self.assertEqual(set(loaded["nodes"].keys()), {"pub:doc", "alpha:sec"})

                # 401 from server automatically purges local encrypted cache
                bad_client = CentralSyncClient(f"http://127.0.0.1:{cen_port}", "not.a.jwt", allow_insecure_http=True)
                with self.assertRaises(CentralSyncError) as ctx:
                    sync_aead_local_cache(bad_client, cache_dir, key, machine_id="lap-1")
                self.assertEqual(ctx.exception.status, 401)
                self.assertFalse((cache_dir / CACHE_ENVELOPE_FILE).exists())
        finally:
            cen_srv.shutdown()
            cen_srv.server_close()
            idp_srv.shutdown()
            idp_srv.server_close()


if __name__ == "__main__":
    unittest.main()
