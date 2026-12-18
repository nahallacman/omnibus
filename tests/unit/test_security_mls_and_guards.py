# SPDX-License-Identifier: Apache-2.0
"""Unit tests for MLS lattice, AEAD envelopes, M-of-N capsules, boundary linter, and harness guards."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import tempfile
import unittest

from omnibus_engine.security.aead_envelopes import AEADEnvelopeStore
from omnibus_engine.security.boundary_linter import (
    enforce_graph_boundary_gate,
    lint_graph_payload,
    sanitize_git_url,
    scrub_graph_credentials,
)
from omnibus_engine.security.capsules import (
    ApproverSignature,
    DeclassificationCapsule,
    DeclassificationCapsuleGate,
    SessionTaintTracker,
    sign_capsule_as_human,
)
from omnibus_engine.security.harness_guard import (
    ClusterBoundaryGuard,
    GitAndEgressGuard,
    HarnessBoundaryError,
    redact_argv,
)
from omnibus_engine.security.harness_invariants import (
    build_attestation_receipt,
    verify_attestation_receipt,
    verify_disjoint_scopes,
    verify_post_run_scope_and_hashes,
    verify_worktree_inodes,
)
from omnibus_engine.security.mls_lattice import (
    ClassificationPolicyRegistry,
    HostRating,
    MLSViolationError,
    SecurityLabel,
    apply_visibility_filter,
    is_forbidden_ssrf_ip,
    issue_access_lease,
    verify_access_lease,
)


class SecurityAndGuardsTest(unittest.TestCase):
    def test_mls_lattice_and_lease_clamping(self) -> None:
        reg = ClassificationPolicyRegistry()
        high = SecurityLabel(40, frozenset({"ops", "sec"}))
        mid = SecurityLabel(30, frozenset({"ops"}))
        self.assertTrue(high.dominates(mid))
        self.assertFalse(mid.dominates(high))
        self.assertEqual(reg.storage_mode_for(SecurityLabel(25)), "aead_envelope")
        self.assertEqual(reg.storage_mode_for(SecurityLabel(45)), "remote_only_enclave")
        self.assertFalse(reg.allows_external_cloud(SecurityLabel(30)))

        key = b"k" * 32
        lease = issue_access_lease(
            subject="alice",
            user_clearance=high,
            host_rating=HostRating(host_id="laptop-1", max_label=mid),
            signing_key=key,
        )
        self.assertEqual(lease.effective_label, mid)
        self.assertTrue(verify_access_lease(lease, key))

        filtered = apply_visibility_filter(
            [
                {"id": "n1", "security_label": {"rank": 10, "compartments": []}},
                {"id": "n2", "security_label": {"rank": 30, "compartments": ["ops"]}},
                {"id": "n3", "security_label": {"rank": 40, "compartments": ["sec"]}},
            ],
            lease.effective_label,
        )
        self.assertEqual([n["id"] for n in filtered], ["n1", "n2"])

        self.assertTrue(is_forbidden_ssrf_ip("169.254.169.254"))
        self.assertTrue(is_forbidden_ssrf_ip("::ffff:169.254.169.254"))

    def test_aead_envelope_store_and_zeroization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            master = b"m" * 32
            key = b"s" * 32
            store = AEADEnvelopeStore(Path(tmp) / "envelopes", master, lease_signing_key=key)
            conf = SecurityLabel(25, frozenset({"ops"}))
            store.put("obj-1", {"secret": "classified-diagram"}, conf)

            with self.assertRaises(MLSViolationError):
                store.put("obj-top", b"top-secret", SecurityLabel(45))

            lease = issue_access_lease(
                subject="alice",
                user_clearance=SecurityLabel(30, frozenset({"ops"})),
                host_rating=HostRating("ws-1", SecurityLabel(30, frozenset({"ops"}))),
                signing_key=key,
            )
            buf = store.get_with_lease("obj-1", lease)
            self.assertIn(b"classified-diagram", bytes(buf))
            wiped = store.revoke_lease(lease.lease_id)
            self.assertEqual(wiped, 1)
            self.assertEqual(bytes(buf), b"\x00" * len(buf))
            store.zeroize_all()

    def test_session_taint_and_m_of_n_human_capsule(self) -> None:
        tracker = SessionTaintTracker()
        tracker.observe(SecurityLabel(30, frozenset({"ops"})), source="kg_read")
        self.assertFalse(tracker.can_write_to(SecurityLabel(10)))
        with self.assertRaises(MLSViolationError):
            tracker.assert_can_write_to(SecurityLabel(10), destination="public_mr")

        payload = b'{"summary": "sanitized incident metrics"}'
        sha = hashlib.sha256(payload).hexdigest()
        exp = (datetime.now(timezone.utc) + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
        keys = {"alice": b"a" * 32, "bob": b"b" * 32}
        gate = DeclassificationCapsuleGate(keys, min_quorum=2)

        base_cap = DeclassificationCapsule(
            capsule_id="cap-001",
            source_label=SecurityLabel(30, frozenset({"ops"})),
            target_label=SecurityLabel(10),
            payload_sha256=sha,
            justification="Redacted postmortem release",
            quorum_m=2,
            expires_at=exp,
        )
        sig_alice = sign_capsule_as_human(base_cap, approver_id="alice", approver_secret=keys["alice"])
        sig_agent = ApproverSignature(approver_id="bob", approver_kind="agent", signature_hex=sig_alice.signature_hex)
        cap_agent = DeclassificationCapsule(**{**base_cap.__dict__, "signatures": (sig_alice, sig_agent)})
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(cap_agent, payload)

        sig_bob = sign_capsule_as_human(base_cap, approver_id="bob", approver_secret=keys["bob"])
        cap_valid = DeclassificationCapsule(**{**base_cap.__dict__, "signatures": (sig_alice, sig_bob)})
        receipt = gate.verify_and_consume(cap_valid, payload)
        self.assertEqual(receipt["status"], "declassified")
        # Single-use replay protection.
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(cap_valid, payload)

    def test_boundary_linter_blocks_write_down_and_raw_secrets(self) -> None:
        bad_payload = {
            "nodes": [
                {"id": "n1", "provenance_tier": "personal", "api_key": "plaintext-not-a-vault-ref"},
            ]
        }
        report = lint_graph_payload(bad_payload, target_tier="company")
        self.assertFalse(report["ok"])
        codes = {v["code"] for v in report["violations"]}
        self.assertIn("NO_WRITE_DOWN_PROVENANCE", codes)
        self.assertIn("RAW_SECRET_LITERAL", codes)
        with self.assertRaises(ValueError):
            enforce_graph_boundary_gate(bad_payload, target_tier="company")

        fake_url = "https://user:" + "supersecret@" + "git.example.com/org/repo.git"
        self.assertEqual(sanitize_git_url(fake_url), "https://git.example.com/org/repo.git")
        scrubbed = scrub_graph_credentials({"remote": fake_url})
        self.assertEqual(scrubbed["remote"], "https://git.example.com/org/repo.git")

    def test_harness_guards_and_invariants(self) -> None:
        k8s = ClusterBoundaryGuard(allowed_namespaces=frozenset({"dev", "staging"}))
        self.assertTrue(k8s.validate_kubectl(["kubectl", "get", "pods", "-n", "dev"])["ok"])
        with self.assertRaises(HarnessBoundaryError):
            k8s.validate_kubectl(["kubectl", "get", "secrets", "-n", "dev"])
        with self.assertRaises(HarnessBoundaryError):
            k8s.validate_kubectl(["kubectl", "delete", "pod", "x", "-n", "dev"])
        with self.assertRaises(HarnessBoundaryError):
            k8s.validate_kubectl(["kubectl", "get", "pods", "-n", "prod"])

        egress = GitAndEgressGuard()
        with self.assertRaises(HarnessBoundaryError):
            egress.validate_git(["git", "push", "--force", "origin", "feature"])
        with self.assertRaises(HarnessBoundaryError):
            egress.validate_outbound_url("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(redact_argv(["tool", "--token", "secret123"])[2], "<REDACTED>")

        self.assertTrue(verify_disjoint_scopes({"w1": ["src/a"], "w2": ["src/b"]})["ok"])
        self.assertFalse(verify_disjoint_scopes({"w1": ["src/a"], "w2": ["src/a/sub"]})["ok"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            d1, d2 = root / "wt1", root / "wt2"
            d1.mkdir()
            d2.mkdir()
            (d1 / "ok.txt").write_text("hello\n", encoding="utf-8", newline="\n")
            self.assertTrue(verify_worktree_inodes([d1, d2])["ok"])
            scope_res = verify_post_run_scope_and_hashes(
                root_dir=d1,
                allowed_scopes=["ok.txt"],
                touched_files=["ok.txt"],
            )
            self.assertTrue(scope_res["ok"])
            receipt = build_attestation_receipt(
                run_id="r1",
                worker_id="w1",
                file_hashes=scope_res["file_hashes"],
                signing_key=b"z" * 32,
            )
            self.assertTrue(verify_attestation_receipt(receipt, b"z" * 32))


if __name__ == "__main__":
    unittest.main()
