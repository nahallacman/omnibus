# SPDX-License-Identifier: Apache-2.0
"""Phase 6 adversarial security depth, MLS/AEAD tamper, consent pinning, and contract parity tests."""

from __future__ import annotations

import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
from pathlib import Path
import socket
import tempfile
import unittest

import yaml
try:
    from meshworks.airgap import AirGapViolationError, enforce_airgap_socket_trap
    _HAS_MESHWORKS = True
except ImportError:
    AirGapViolationError = PermissionError  # type: ignore[assignment,misc]
    enforce_airgap_socket_trap = None  # type: ignore[assignment]
    _HAS_MESHWORKS = False

from omnibus_engine.api.auth import (
    JWKSKeySet,
    OIDCTokenVerifier,
    is_allowed_host_header,
    is_allowed_origin,
    verify_live_api_bearer,
)
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.harvesters.gitlab import BackstageGitLabHarvester, GitLabDirectHarvester
from omnibus_engine.harvesters.registry import HarvestContext
from omnibus_engine.integrations.task_cast import select_safe_cast_tier
from omnibus_engine.kg.backstage_export import BACKSTAGE_API_VERSION
from omnibus_engine.kg.graph import SPATIAL_SCHEMA_VERSION
from omnibus_engine.platform.crypto import InvalidTag
from omnibus_engine.security.aead_envelopes import (
    AEADEnvelopeStore,
    RemoteEnclaveStreamAdapter,
    open_envelope_with_dek,
    seal_envelope_with_dek,
)
from omnibus_engine.security.capsules import (
    ApproverSignature,
    DeclassificationCapsule,
    DeclassificationCapsuleGate,
    sign_capsule_as_human,
)
from omnibus_engine.security.harness_guard import GitAndEgressGuard, HarnessBoundaryError
from omnibus_engine.security.mls_lattice import (
    AccessLease,
    ClassificationPolicyRegistry,
    HostRating,
    LeaseExpiredError,
    MLSViolationError,
    SecurityLabel,
    apply_visibility_filter,
    is_forbidden_ssrf_ip,
    issue_access_lease,
)
from omnibus_engine.skills.project_layer import OverrideConsentRegistry
from omnibus_engine.skills.sync import apply_sync
from omnibus_engine.store.sqlite_store import SQLiteStore


class Phase6AdversarialParityTest(unittest.TestCase):
    """Ruthless adversarial tests verifying Phase 1 security & behavioral parity in Omnibus v2."""

    def test_mls_dominance_enclave_rejection_fail_closed_and_ssrf_hardening(self) -> None:
        reg = ClassificationPolicyRegistry()
        # Lateral compartment bleed must fail even when rank is equal or higher.
        self.assertFalse(SecurityLabel(40, frozenset({"ops"})).dominates(SecurityLabel(30, frozenset({"sec"}))))
        self.assertTrue(SecurityLabel(40, frozenset({"ops", "sec"})).dominates(SecurityLabel(30, frozenset({"sec"}))))

        # Unknown classification strings and malformed carriers must fail closed (never public).
        with self.assertRaises(ValueError):
            reg.resolve_label({"classification": "unknown_secret_band"})
        with self.assertRaises(ValueError):
            reg.resolve_label(12345)  # type: ignore[arg-type]

        items = [
            {"id": "pub", "security_label": {"rank": 0, "compartments": []}},
            {"id": "malformed-str", "security_label": "not-a-valid-band"},
            {"id": "malformed-type", "security_label": 999},
            {"id": "opscryer-mls", "mls": {"classification_rank": 30, "compartments": ["sec"]}},
            {"id": "split-carriers", "security_label": {"rank": 0}, "mls": {"classification_rank": 40}},
        ]
        visible_low = apply_visibility_filter(items, SecurityLabel(10))
        self.assertEqual([n["id"] for n in visible_low], ["pub"])

        visible_high = apply_visibility_filter(items, SecurityLabel(40, frozenset({"sec"})))
        self.assertEqual([n["id"] for n in visible_high], ["pub", "opscryer-mls", "split-carriers"])

        # SSRF hardening blocks IMDS v4, IPv4-mapped IPv6, AWS IPv6 IMDS, Alibaba IMDS, octal/decimal/hex IPv4.
        egress = GitAndEgressGuard()
        for bad_host in (
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "100.100.100.200",
            "0251.0376.0251.0376",
            "2852039166",
            "0xA9FEA9FE",
        ):
            self.assertTrue(is_forbidden_ssrf_ip(bad_host), f"SSRF IP not blocked: {bad_host}")
            url_host = f"[{bad_host}]" if ":" in bad_host else bad_host
            with self.assertRaises(HarnessBoundaryError, msg=f"Outbound URL not blocked: {bad_host}"):
                egress.validate_outbound_url(f"http://{url_host}/latest/meta-data/")

    def test_aead_tamper_detection_lease_hmac_verification_and_zeroization(self) -> None:
        master = b"M" * 32
        signing_key = b"S" * 32
        label = SecurityLabel(25, frozenset({"ops"}))
        env = seal_envelope_with_dek(
            object_id="doc-42",
            plaintext=b'{"secret":"integrity-checked"}',
            label=label,
            master_key=master,
        )
        opened = open_envelope_with_dek(env, master)
        self.assertEqual(bytes(opened), b'{"secret":"integrity-checked"}')

        # 1. Tampered ciphertext fails AES-GCM authentication tag verification.
        bad_ct = deepcopy(env)
        ct_raw = bytearray(base64.b64decode(bad_ct["ciphertext_b64"]))
        ct_raw[0] ^= 0xFF
        bad_ct["ciphertext_b64"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
        with self.assertRaises(InvalidTag):
            open_envelope_with_dek(bad_ct, master)

        # 2. Tampered nonce fails decryption.
        bad_nonce = deepcopy(env)
        n_raw = bytearray(base64.b64decode(bad_nonce["nonce_b64"]))
        n_raw[0] ^= 0x01
        bad_nonce["nonce_b64"] = base64.b64encode(bytes(n_raw)).decode("ascii")
        with self.assertRaises(InvalidTag):
            open_envelope_with_dek(bad_nonce, master)

        # 3. Tampered AAD (label downgrade attack or object_id swap) fails decryption.
        bad_label = deepcopy(env)
        bad_label["security_label"] = {"rank": 0, "compartments": []}
        with self.assertRaises(InvalidTag):
            open_envelope_with_dek(bad_label, master)

        bad_oid = deepcopy(env)
        bad_oid["object_id"] = "doc-999"
        with self.assertRaises(InvalidTag):
            open_envelope_with_dek(bad_oid, master)

        # 4. Store enforces MLS_REMOTE_ONLY_ENCLAVE at rank >= 40, HMAC lease verification, and RAM zeroization.
        with tempfile.TemporaryDirectory() as tmp:
            store = AEADEnvelopeStore(Path(tmp) / "vault", master, lease_signing_key=signing_key)
            with self.assertRaises(MLSViolationError) as ctx:
                store.put("enclave-obj", b"secret", SecurityLabel(40))
            self.assertIn("MLS_REMOTE_ONLY_ENCLAVE", str(ctx.exception))

            store.put("doc-42", {"payload": "classified"}, label)
            forged = AccessLease(
                lease_id="lease-forged",
                subject="mallory",
                host_id="evil",
                effective_label=SecurityLabel(100, frozenset({"ops"})),
                issued_at="2026-01-01T00:00:00Z",
                expires_at="2099-01-01T00:00:00Z",
                signature="00" * 32,
            )
            with self.assertRaises(LeaseExpiredError):
                store.get_with_lease("doc-42", forged)

            enclave_adapter = RemoteEnclaveStreamAdapter(lambda _oid, _lease: b"enclave-ram", lease_signing_key=signing_key)
            with self.assertRaises(LeaseExpiredError):
                enclave_adapter.stream_object("enclave-obj", SecurityLabel(45), forged)

            valid_lease = issue_access_lease(
                subject="alice",
                user_clearance=SecurityLabel(30, frozenset({"ops"})),
                host_rating=HostRating("ws-trusted", SecurityLabel(30, frozenset({"ops"}))),
                signing_key=signing_key,
            )
            buf = store.get_with_lease("doc-42", valid_lease)
            self.assertIn(b"classified", bytes(buf))
            self.assertEqual(store.revoke_lease(valid_lease.lease_id), 1)
            self.assertEqual(bytes(buf), b"\x00" * len(buf))
            store.zeroize_all()

    def test_m_of_n_capsule_quorum_duplicate_signer_expiry_dlp_and_payload_pinning(self) -> None:
        payload = b'{"metric": "uptime", "value": 99.95}'
        sha = hashlib.sha256(payload).hexdigest()
        keys = {"alice": b"a" * 32, "bob": b"b" * 32}
        gate = DeclassificationCapsuleGate(keys, min_quorum=2)
        future_exp = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

        cap = DeclassificationCapsule(
            capsule_id="cap-p6-01",
            source_label=SecurityLabel(35, frozenset({"sec"})),
            target_label=SecurityLabel(0),
            payload_sha256=sha,
            justification="Quarterly SLO publish",
            quorum_m=2,
            expires_at=future_exp,
        )
        sig_alice = sign_capsule_as_human(cap, approver_id="alice", approver_secret=keys["alice"])
        sig_bob = sign_capsule_as_human(cap, approver_id="bob", approver_secret=keys["bob"])

        # Duplicate signature from same human cannot satisfy 2-of-N quorum.
        cap_dup = DeclassificationCapsule(**{**cap.__dict__, "signatures": (sig_alice, sig_alice)})
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(cap_dup, payload)

        # AI agent signature cannot satisfy quorum even with valid HMAC bytes.
        agent_sig = ApproverSignature(approver_id="bob", approver_kind="ai_agent", signature_hex=sig_bob.signature_hex)
        cap_ai = DeclassificationCapsule(**{**cap.__dict__, "signatures": (sig_alice, agent_sig)})
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(cap_ai, payload)

        # Tampered payload fails SHA-256 pinning.
        cap_valid = DeclassificationCapsule(**{**cap.__dict__, "signatures": (sig_alice, sig_bob)})
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(cap_valid, b'{"metric": "tampered"}')

        # Expired capsule fails closed.
        past_cap = DeclassificationCapsule(
            **{
                **cap.__dict__,
                "capsule_id": "cap-expired",
                "expires_at": "2020-01-01T00:00:00Z",
                "signatures": (sig_alice, sig_bob),
            }
        )
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(past_cap, payload)

        # Payload carrying secret material fails DLP even with valid human signatures.
        leaked_payload = ("-----BEGIN " + "PRIVATE KEY-----\nfake").encode("utf-8")
        dlp_cap = DeclassificationCapsule(
            **{**cap.__dict__, "capsule_id": "cap-dlp", "payload_sha256": hashlib.sha256(leaked_payload).hexdigest()}
        )
        dlp_cap_signed = DeclassificationCapsule(
            **{
                **dlp_cap.__dict__,
                "signatures": (
                    sign_capsule_as_human(dlp_cap, approver_id="alice", approver_secret=keys["alice"]),
                    sign_capsule_as_human(dlp_cap, approver_id="bob", approver_secret=keys["bob"]),
                ),
            }
        )
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(dlp_cap_signed, leaked_payload)

        # Valid 2-of-2 human release succeeds once and blocks replay.
        receipt = gate.verify_and_consume(cap_valid, payload)
        self.assertEqual(receipt["verified_humans"], ["alice", "bob"])
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(cap_valid, payload)

    def test_five_tier_skills_precedence_and_consent_hash_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tiers = {t: root / t for t in ("company", "group", "personal", "project", "project_local")}
            for tier_name, tdir in tiers.items():
                (tdir / "workflow-skill").mkdir(parents=True)
                (tdir / "workflow-skill" / "SKILL.md").write_text(
                    f"---\nid: workflow-skill\n---\n# Body\nfrom-{tier_name}\n",
                    encoding="utf-8",
                    newline="\n",
                )
            # Locked company baseline cannot be overridden even by consented project_local.
            (tiers["company"] / "baseline-sec").mkdir(parents=True)
            (tiers["company"] / "baseline-sec" / "SKILL.md").write_text(
                "---\nid: baseline-sec\nnon_overridable: true\n---\n# Locked\ncompany-locked\n",
                encoding="utf-8",
                newline="\n",
            )
            (tiers["project_local"] / "baseline-sec").mkdir(parents=True)
            (tiers["project_local"] / "baseline-sec" / "SKILL.md").write_text(
                "---\nid: baseline-sec\n---\n# Attempt\nlocal-bypass\n",
                encoding="utf-8",
                newline="\n",
            )

            consent = OverrideConsentRegistry(root / "consent.json")
            target = root / "synced"

            # 1. Without consent, project_local is blocked and project tier wins.
            r1 = apply_sync(tiers, target, consent_registry=consent, project_id="demo-proj")
            self.assertIn("from-project", (target / "workflow-skill" / "SKILL.md").read_text(encoding="utf-8"))
            self.assertIn("company-locked", (target / "baseline-sec" / "SKILL.md").read_text(encoding="utf-8"))
            reasons = {(b["skill_id"], b["reason"]) for b in r1["blocked_overrides"]}
            self.assertIn(("workflow-skill", "UNCONSENTED_LOCAL_OVERRIDE"), reasons)
            self.assertIn(("baseline-sec", "NON_OVERRIDABLE_SKILL_LOCK"), reasons)

            # 2. Granting SHA-256 hash-pinned consent enables project_local override for workflow-skill only.
            local_md = (tiers["project_local"] / "workflow-skill" / "SKILL.md").read_text(encoding="utf-8")
            local_sha = hashlib.sha256(local_md.encode("utf-8")).hexdigest()
            consent.grant(
                project_id="demo-proj",
                skill_id="workflow-skill",
                granted_by="alice",
                reason="local tuning",
                override_sha256=local_sha,
            )
            consent.grant(
                project_id="demo-proj",
                skill_id="baseline-sec",
                granted_by="alice",
                reason="must still be blocked by non_overridable",
                override_sha256=hashlib.sha256(
                    (tiers["project_local"] / "baseline-sec" / "SKILL.md").read_text(encoding="utf-8").encode("utf-8")
                ).hexdigest(),
            )
            r2 = apply_sync(tiers, target, consent_registry=consent, project_id="demo-proj")
            self.assertIn("from-project_local", (target / "workflow-skill" / "SKILL.md").read_text(encoding="utf-8"))
            self.assertIn("company-locked", (target / "baseline-sec" / "SKILL.md").read_text(encoding="utf-8"))
            self.assertNotIn(("workflow-skill", "UNCONSENTED_LOCAL_OVERRIDE"), {(b["skill_id"], b["reason"]) for b in r2["blocked_overrides"]})

            # 3. Drifting project_local content invalidates hash-pinned consent (fail closed!).
            (tiers["project_local"] / "workflow-skill" / "SKILL.md").write_text(
                "---\nid: workflow-skill\n---\n# Body\ntampered-local\n",
                encoding="utf-8",
                newline="\n",
            )
            self.assertFalse(consent.is_consented("demo-proj", "workflow-skill", override_sha256="deadbeef"))
            r3 = apply_sync(tiers, target, consent_registry=consent, project_id="demo-proj")
            self.assertIn("from-project", (target / "workflow-skill" / "SKILL.md").read_text(encoding="utf-8"))
            self.assertIn(("workflow-skill", "CONSENT_HASH_MISMATCH"), {(b["skill_id"], b["reason"]) for b in r3["blocked_overrides"]})
            self.assertTrue(consent.revoke("demo-proj", "workflow-skill"))

    def test_zero_ai_ask_mls_gitlab_403_origin_csrf_and_spatial_backstage_contract(self) -> None:
        # CSRF Origin spoofing bypass attempts must be rejected.
        self.assertTrue(is_allowed_origin("http://localhost:3000"))
        self.assertTrue(is_allowed_origin("http://127.0.0.1:8091"))
        for evil_origin in (
            "http://localhost:8080.evil.invalid",
            "http://" + "127.0.0.1:80" + "@" + "evil.invalid",
            "https://evil.example.org",
            "null",
            "javascript:alert(1)",
        ):
            self.assertFalse(is_allowed_origin(evil_origin), f"Origin spoofing allowed: {evil_origin}")

        self.assertTrue(is_allowed_host_header("127.0.0.1:8091"))
        self.assertFalse(is_allowed_host_header("rebind.attacker.invalid"))
        self.assertTrue(verify_live_api_bearer("tok-ok", static_tokens={"tok-ok"})["authenticated"])
        self.assertFalse(verify_live_api_bearer("tok-bad", static_tokens={"tok-ok"})["authenticated"])

        # GitLab 401 and 403 skeleton suppression across both harvesters.
        for status_code in (401, 403):
            for harvester in (GitLabDirectHarvester("https://git.example.com"), BackstageGitLabHarvester("https://git.example.com")):
                res = harvester.harvest(
                    HarvestContext(
                        delegated_tokens={"gitlab": "bad"},
                        http_fetcher=lambda _u, _h, code=status_code: (code, b"{}"),
                    )
                )
                self.assertEqual(res.status, "auth_required")
                self.assertEqual(res.nodes, [])

        # Meshworks rank >= 20 cloud clamping accurately flagged by Omnibus's select_safe_cast_tier.
        if _HAS_MESHWORKS:
            clamped_20 = select_safe_cast_tier(requested_tier="hydrogen", security_label=SecurityLabel(20))
            self.assertTrue(clamped_20["clamped_by_mls"])
            self.assertNotEqual(clamped_20["tier"], "hydrogen")

        # Multi-replica SQLiteStore + MLS-aware zero-AI ask + SpatialGraphContract v1 + Backstage YAML under air-gap trap.
        if _HAS_MESHWORKS and enforce_airgap_socket_trap is not None:
            trap_ctx = enforce_airgap_socket_trap()
        else:
            ci_verify_path = Path(__file__).resolve().parents[2] / "scripts" / "ci_verify.py"
            spec = importlib.util.spec_from_file_location("ci_verify_trap_p6", ci_verify_path)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            trap_ctx = mod._fallback_airgap_socket_trap()
        with trap_ctx:
            with self.assertRaises(AirGapViolationError):
                socket.getaddrinfo("example.com", 443)

            with tempfile.TemporaryDirectory() as tmp:
                db = Path(tmp) / "p6_shared.db"
                s1, s2 = SQLiteStore(db), SQLiteStore(db)
                try:
                    svc1 = OmnibusAPIService(s1, replica_id="pod-1")
                    svc2 = OmnibusAPIService(s2, replica_id="pod-2")
                    svc1.central_upsert_node(
                        {
                            "id": "svc:checkout",
                            "label": "Checkout API",
                            "kind": "service",
                            "summary": "Public checkout service",
                            "security_label": {"rank": 0, "compartments": []},
                        },
                        tier="company",
                    )
                    svc1.central_upsert_node(
                        {
                            "id": "svc:payroll-vault",
                            "label": "Payroll Enclave",
                            "kind": "service",
                            "summary": "Top secret payroll enclave",
                            "security_label": {"rank": 40, "compartments": ["finance"]},
                        },
                        tier="company",
                    )
                    svc1.central_add_edge(
                        {"source": "svc:checkout", "target": "svc:payroll-vault", "relation": "calls"},
                        tier="company",
                    )

                    # Ask enforces ai_invoked=False and MLS clearance.
                    ask_low = svc2.ask("payroll", clearance=SecurityLabel(0))
                    self.assertFalse(ask_low["ai_invoked"])
                    self.assertEqual(ask_low["matched_nodes"], [])

                    ask_pub = svc2.ask("checkout", clearance=SecurityLabel(0))
                    self.assertFalse(ask_pub["ai_invoked"])
                    self.assertEqual([n["id"] for n in ask_pub["matched_nodes"]], ["svc:checkout"])

                    # Spatial export matches SpatialGraphContract v1 and strips classified nodes + dangling edges.
                    exported = svc2.export_opscryer_graph(clearance=SecurityLabel(0))
                    self.assertEqual(exported["schema_version"], SPATIAL_SCHEMA_VERSION)
                    self.assertEqual(exported["schema_version"], "1.0-separable-spatial-graph-contract")
                    self.assertEqual([n["id"] for n in exported["nodes"]], ["svc:checkout"])
                    self.assertEqual(exported["edges"], [])

                    cat = svc2.graph_catalog(clearance=SecurityLabel(0))
                    self.assertEqual(cat["schema_version"], "1.0-separable-spatial-graph-contract")
                    self.assertIn("nodes", cat)
                    self.assertIn("svc:checkout", {n["id"] for n in cat["nodes"]})
                    self.assertNotIn("svc:payroll-vault", {n["id"] for n in cat["nodes"]})

                    # Backstage export respects clearance and emits valid backstage.io/v1alpha1 YAML & JSON.
                    bs_yaml = svc2.backstage_entities(fmt="yaml", namespace="prod", clearance=SecurityLabel(0))
                    self.assertFalse(bs_yaml["ai_invoked"])
                    docs = list(yaml.safe_load_all(bs_yaml["content"]))
                    self.assertEqual(len(docs), 1)
                    self.assertEqual(docs[0]["apiVersion"], BACKSTAGE_API_VERSION)
                    self.assertEqual(docs[0]["metadata"]["name"], "svc-checkout")

                    # Worker-thread SQLite connections close cleanly from the main thread (no WinError 32 FD leak).
                    import threading

                    worker_seen: list[int] = []

                    def _bg_read() -> None:
                        worker_seen.append(len(svc2.store.get_kg_nodes()))

                    t = threading.Thread(target=_bg_read)
                    t.start()
                    t.join(timeout=5)
                    self.assertEqual(worker_seen, [2])
                finally:
                    s1.close()
                    s2.close()

        # Verify PyJWT asymmetric OIDC verifier rejects malformed JWTs cleanly.
        from omnibus_engine.platform.crypto import rsa

        priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = JWKSKeySet()
        jwks.register_public_key("k1", priv_key.public_key())
        verifier = OIDCTokenVerifier(issuer="https://idp.example.com", audience="omnibus-api", jwks=jwks)
        with self.assertRaises(ValueError):
            verifier.verify("not-a-jwt")


if __name__ == "__main__":
    unittest.main()
