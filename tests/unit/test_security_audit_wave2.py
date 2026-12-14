# SPDX-License-Identifier: Apache-2.0
"""Wave 2 adversarial security audit & regression tests across MCP, harvesters, AEAD, MLS, capsules, and harness guards."""

from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from omnibus_engine.harvesters.obsidian import harvest_obsidian_vault, is_reserved_device_name, read_safe_markdown_text
from omnibus_engine.harvesters.vault_browser import browse_vault_directory, discover_obsidian_vaults, preview_vault_markdown
from omnibus_engine.mcp import server as mcp_server_mod
from omnibus_engine.mcp.server import MAX_MCP_HEADERS, MCPProtocolError, OmnibusMCPServer, _read_message, serve_stdio
from omnibus_engine.platform.crypto import InvalidTag
from omnibus_engine.security.aead_envelopes import (
    AEADEnvelopeStore, derive_subkey_hkdf, open_envelope_with_dek, seal_envelope_with_dek,
)
from omnibus_engine.security.capsules import (
    ApproverSignature, DeclassificationCapsule, DeclassificationCapsuleGate,
    SessionTaintTracker, scan_payload_for_dlp, sign_capsule_as_human,
)
from omnibus_engine.security.harness_guard import (
    ClusterBoundaryGuard, GitAndEgressGuard, HarnessBoundaryError, redact_argv, resolve_harness_environment,
)
from omnibus_engine.security.mls_lattice import (
    AccessLease, ClassificationPolicyRegistry, HostRating, LeaseExpiredError, MLSViolationError,
    SecurityLabel, apply_visibility_filter, is_forbidden_ssrf_ip, is_local_or_incluster_url,
    issue_access_lease, verify_access_lease,
)


class TestMCPStdioSecurity(unittest.TestCase):
    """Adversarial framing, JSON-RPC validation, URL injection, and file-write tests for MCP stdio."""

    def test_unbounded_content_length_and_line_length_dos_blocked(self) -> None:
        with self.assertRaises(MCPProtocolError) as ctx:
            _read_message(io.BytesIO(b"Content-Length: 999999999\r\n\r\n{}"), max_bytes=1024)
        self.assertEqual(ctx.exception.code, -32600)
        self.assertTrue(ctx.exception.fatal)

        with self.assertRaises(MCPProtocolError) as line_ctx:
            _read_message(io.BytesIO(b"{" + (b"a" * 2048) + b"}\n"), max_bytes=512)
        self.assertEqual(line_ctx.exception.code, -32600)

        header_flood = (b"X-Flood: 1\r\n" * (MAX_MCP_HEADERS + 2)) + b"\r\n"
        with self.assertRaises(MCPProtocolError) as hdr_ctx:
            _read_message(io.BytesIO(header_flood), max_bytes=1024)
        self.assertEqual(hdr_ctx.exception.code, -32600)

    def test_stdio_survives_malformed_json_and_bad_content_length(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            in_data = b'{broken json\n[1, 2, 3]\n{"jsonrpc":"2.0","id":7,"method":"ping"}\n'
            out_buf = io.BytesIO()
            self.assertEqual(serve_stdio(data_dir=td, stdin_buf=io.BytesIO(in_data), stdout_buf=out_buf), 0)
            lines = [json.loads(ln.decode("utf-8")) for ln in out_buf.getvalue().splitlines() if ln.strip()]
            self.assertEqual([lines[0]["error"]["code"], lines[1]["error"]["code"], lines[2]["id"]], [-32700, -32600, 7])

            lsp_out = io.BytesIO()
            self.assertEqual(
                serve_stdio(data_dir=td, stdin_buf=io.BytesIO(b"Content-Length: notanumber\r\n\r\n"), stdout_buf=lsp_out),
                0,
            )
            raw = lsp_out.getvalue()
            self.assertIn(b"Content-Length:", raw)
            self.assertEqual(json.loads(raw.split(b"\r\n\r\n", 1)[1].decode("utf-8"))["error"]["code"], -32600)

    def test_handle_request_rejects_malformed_params_and_resource_uri_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv = OmnibusMCPServer(data_dir=td)
            self.assertEqual(srv.handle_request(["bad"])["error"]["code"], -32600)  # type: ignore[arg-type,index]
            self.assertEqual(srv.handle_request({"id": 1, "method": 99})["error"]["code"], -32600)  # type: ignore[index]
            self.assertEqual(srv.handle_request({"id": 2, "method": "ping", "params": ["bad"]})["error"]["code"], -32602)  # type: ignore[index]
            bad_args = srv.handle_request({"id": 3, "method": "tools/call", "params": {"name": "omnibus_status", "arguments": "bad"}})
            self.assertEqual(bad_args["error"]["code"], -32602)  # type: ignore[index]
            bad_uri = srv.handle_request({"id": 4, "method": "resources/read", "params": {"uri": "file:///etc/passwd"}})
            self.assertEqual(bad_uri["error"]["code"], -32602)  # type: ignore[index]

    def test_mcp_blocks_unsafe_opscryer_urls_and_harvest_output_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            vault = tmp / "vault"
            vault.mkdir()
            (vault / "note.md").write_text("# Clean\nHello world.\n", encoding="utf-8")
            srv = OmnibusMCPServer(data_dir=tmp / "metrics")
            with patch.dict(os.environ, {"OMNIBUS_HOME": str(tmp / "home"), "OMNIBUS_DATA_DIR": str(tmp / "data")}):
                for evil_url in (
                    "javascript:alert(1)",
                    "file:///etc/passwd",
                    "https://user:secretpass@cockpit.example.com",
                    "https://safe.example/x)[Phish](javascript:alert(1)",
                    "http://169.254.169.254",
                ):
                    res = srv._call_tool("omnibus_query", {"query": "test", "opscryer_url": evil_url})
                    self.assertTrue(res["isError"], msg=f"Expected rejection for {evil_url}")
                    self.assertNotIn("secretpass", res["structuredContent"]["error"])

                repo_target = Path(mcp_server_mod.__file__).resolve().parent / "injected.json"
                for bad_out, check_absent in ((tmp / "evil.py", True), (tmp / "CON.json", False), (repo_target, True)):
                    res = srv._call_tool("omnibus_harvest_obsidian", {"vault": str(vault), "output": str(bad_out)})
                    self.assertTrue(res["isError"], msg=f"Expected output rejection for {bad_out}")
                    if check_absent:
                        self.assertFalse(bad_out.exists())

                self.assertTrue(srv._call_tool("omnibus_open_inspector", {"tab": "invalid_tab"})["isError"])
                self.assertTrue(srv._call_tool("omnibus_browse_vault", {"action": "delete"})["isError"])


class TestObsidianAndVaultBrowserSecurity(unittest.TestCase):
    """Adversarial file-size, binary, YAML-bomb, exclusion-case, device-name, depth, and symlink tests."""

    def test_obsidian_blocks_oversized_binary_yaml_alias_and_case_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "vault"
            vault.mkdir()
            (vault / "good.md").write_text("# Safe Note\nNormal body.\n", encoding="utf-8")
            (vault / "huge.md").write_text("# Huge\n" + ("A" * 4096), encoding="utf-8")
            (vault / "binary.md").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake")
            (vault / "yaml_bomb.md").write_text("---\na: &a [x, x]\nb: [*a, *a]\n---\n# Body\nOk.\n", encoding="utf-8")
            (vault / "PRIVATE").mkdir()
            (vault / "PRIVATE" / "secret.md").write_text("# Secret\nPrivate.\n", encoding="utf-8")
            (vault / ".GIT").mkdir()
            (vault / ".GIT" / "hook.md").write_text("# Git\nHook.\n", encoding="utf-8")
            deep = vault / "d1" / "d2" / "d3" / "d4" / "d5"
            deep.mkdir(parents=True)
            (deep / "too_deep.md").write_text("# Deep\nToo deep.\n", encoding="utf-8")

            doc = harvest_obsidian_vault(vault, max_note_bytes=1024, max_depth=3)
            ids = [n["id"] for n in doc["nodes"]]
            self.assertTrue(any("good" in nid for nid in ids))
            for blocked in ("huge", "binary", "secret", "hook", "too-deep"):
                self.assertFalse(any(blocked in nid for nid in ids), msg=f"Unexpectedly indexed {blocked}")
            self.assertGreaterEqual(doc["stats"]["skipped_unsafe"], 2)
            self.assertTrue(any("aliases" in w.lower() for w in doc["warnings"]))

    def test_reserved_device_names_and_unc_links_rejected(self) -> None:
        for name in ("CON", "CON.md", "nul.md", "AUX.txt", "PRN", "COM1.md", "LPT9.md", "NUL .md"):
            self.assertTrue(is_reserved_device_name(name), msg=f"Expected reserved name: {name}")
        self.assertFalse(is_reserved_device_name("context.md"))
        with self.assertRaises(ValueError):
            read_safe_markdown_text(Path("CON.md"))

        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "vault"
            vault.mkdir()
            (vault / "unc.md").write_text("# UNC\n[smb](//198.51.100.10/share/x.md) [f](file:///etc/passwd)\n", encoding="utf-8")
            doc = harvest_obsidian_vault(vault)
            self.assertEqual([e for e in doc["edges"] if e["relation"] == "links_to"], [])

    def test_vault_browser_blocks_excluded_hidden_oversized_binary_and_root_vault(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            u_home, o_home = tmp / "home", tmp / "omnibus"
            vault = u_home / "vault"
            (vault / ".obsidian").mkdir(parents=True)
            (vault / "PRIVATE").mkdir()
            (vault / "PRIVATE" / "hidden.md").write_text("# Private\nSecret.\n", encoding="utf-8")
            (u_home / ".ssh").mkdir()
            (u_home / ".ssh" / "readme.md").write_text("# SSH\nSecret.\n", encoding="utf-8")
            (vault / "huge.md").write_text("# Huge\n" + ("X" * 4096), encoding="utf-8")
            (vault / "bin.md").write_bytes(b"hello\x00world")
            (vault / "ok.md").write_text("# Ok\nClean note.\n", encoding="utf-8")

            o_home.mkdir(parents=True)
            fs_root = str(Path(tmp.anchor).resolve())
            (o_home / "config.json").write_text(json.dumps({"obsidian_vaults": [fs_root, str(vault)]}), encoding="utf-8")
            self.assertFalse(any(v["path"] == fs_root for v in discover_obsidian_vaults(home=o_home, user_home=u_home)))

            for bad_dir in (vault / "PRIVATE", u_home / ".ssh"):
                with self.assertRaises(PermissionError):
                    browse_vault_directory(bad_dir, home=o_home, user_home=u_home)
            for bad_md in (vault / "PRIVATE" / "hidden.md", u_home / ".ssh" / "readme.md", vault / "CON.md"):
                with self.assertRaises(PermissionError):
                    preview_vault_markdown(bad_md, home=o_home, user_home=u_home)
            with self.assertRaises(ValueError):
                preview_vault_markdown(vault / "huge.md", home=o_home, user_home=u_home, max_note_bytes=512)
            with self.assertRaises(ValueError):
                preview_vault_markdown(vault / "bin.md", home=o_home, user_home=u_home)
            self.assertTrue(preview_vault_markdown(vault / "ok.md", home=o_home, user_home=u_home)["ok"])

    def test_symlink_parent_and_file_escape_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            u_home, o_home = tmp / "home", tmp / "omnibus"
            vault, outside = u_home / "vault", tmp / "outside"
            vault.mkdir(parents=True)
            outside.mkdir()
            (outside / "leak.md").write_text("# Outside\nSecret.\n", encoding="utf-8")
            (u_home / "other").mkdir()
            (u_home / "other" / "inside.md").write_text("# Inside\nNested.\n", encoding="utf-8")
            try:
                (vault / "link_out.md").symlink_to(outside / "leak.md")
                (vault / "link_dir").symlink_to(u_home / "other", target_is_directory=True)
            except OSError:
                self.skipTest("Symlink creation requires elevated privileges on this host.")

            self.assertGreaterEqual(harvest_obsidian_vault(vault)["stats"]["skipped_symlinks"], 2)
            with self.assertRaises(PermissionError):
                preview_vault_markdown(vault / "link_out.md", home=o_home, user_home=u_home)
            with self.assertRaises(PermissionError):
                preview_vault_markdown(vault / "link_dir" / "inside.md", home=o_home, user_home=u_home)


class TestAEADEnvelopeSecurity(unittest.TestCase):
    """Adversarial AEAD tampering, nonce/key validation, file-swap, and post-zeroize tests."""

    def test_tampered_ciphertext_aad_sha_nonce_and_weak_key_rejected(self) -> None:
        master = b"M" * 32
        lbl = SecurityLabel(25, frozenset({"finance"}))
        env = seal_envelope_with_dek(object_id="doc-1", plaintext=b"classified", label=lbl, master_key=master)
        self.assertEqual(bytes(open_envelope_with_dek(env, master, expected_object_id="doc-1")), b"classified")

        ct = bytearray(base64.b64decode(env["ciphertext_b64"]))
        ct[0] ^= 0xFF
        with self.assertRaises(InvalidTag):
            open_envelope_with_dek({**env, "ciphertext_b64": base64.b64encode(bytes(ct)).decode("ascii")}, master)
        with self.assertRaises(InvalidTag):
            open_envelope_with_dek({**env, "security_label": {"rank": 0, "compartments": []}}, master)
        with self.assertRaises(ValueError):
            open_envelope_with_dek({**env, "plaintext_sha256": "0" * 64}, master)
        with self.assertRaises(ValueError):
            open_envelope_with_dek({**env, "nonce_b64": base64.b64encode(b"12345678").decode("ascii")}, master)
        with self.assertRaises(ValueError):
            open_envelope_with_dek({**env, "salt_b64": base64.b64encode(b"short").decode("ascii")}, master)
        with self.assertRaises(ValueError):
            derive_subkey_hkdf(b"too-short", salt=b"S" * 16, info=b"ctx")

    def test_store_blocks_forged_lease_file_swap_and_use_after_zeroize(self) -> None:
        master, lease_key = b"K" * 32, b"L" * 32
        lbl = SecurityLabel(25, frozenset({"ops"}))
        lease = issue_access_lease(
            subject="alice",
            user_clearance=SecurityLabel(35, frozenset({"ops"})),
            host_rating=HostRating("workstation-1", SecurityLabel(35, frozenset({"ops"}))),
            signing_key=lease_key,
        )
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                AEADEnvelopeStore(Path(td), b"short-key")
            with self.assertRaises(ValueError):
                AEADEnvelopeStore(Path(td), master, lease_signing_key=b"")

            store = AEADEnvelopeStore(Path(td), master, lease_signing_key=lease_key)
            store.put("obj-a", b"payload-a", lbl)
            store.put("obj-b", b"payload-b", lbl)
            with self.assertRaises(LeaseExpiredError):
                store.get_with_lease("obj-a", replace(lease, signature="0" * 64))

            # Swapping envelope files on disk must fail object_id binding.
            store._envelope_path("obj-b").write_bytes(store._envelope_path("obj-a").read_bytes())
            with self.assertRaises(ValueError):
                store.get_with_lease("obj-b", lease)

            store.zeroize_all()
            with self.assertRaises(RuntimeError):
                store.put("obj-c", b"after-wipe", lbl)
            with self.assertRaises(RuntimeError):
                store.get_with_lease("obj-a", lease)


class TestCapsulesAndTaintSecurity(unittest.TestCase):
    """Adversarial tests for M-of-N capsules, DLP, and monotonic Bell-LaPadula tainting."""

    def test_duplicate_signer_stuffing_ai_forgeries_expiry_and_replay_blocked(self) -> None:
        k_alice, k_bob = b"alice-signing-key", b"bob-signing-key"
        with self.assertRaises(ValueError):
            DeclassificationCapsuleGate({"alice": k_alice, "Alice": k_bob})
        with self.assertRaises(ValueError):
            DeclassificationCapsuleGate({"alice": b""})

        payload = b"sanitized executive summary"
        sha = hashlib.sha256(payload).hexdigest()
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        src, dst = SecurityLabel(40, frozenset({"fin"})), SecurityLabel(10)

        with self.assertRaises(ValueError):
            DeclassificationCapsule("cap|injected", src, dst, sha, "ok", 2, future)

        base = DeclassificationCapsule("cap-1", src, dst, sha, "approved", 2, future)
        sig_alice = sign_capsule_as_human(base, approver_id="alice", approver_secret=k_alice)
        sig_bob = sign_capsule_as_human(base, approver_id="bob", approver_secret=k_bob)
        gate = DeclassificationCapsuleGate({"alice": k_alice, "bob": k_bob}, min_quorum=2)

        # Duplicate-signer stuffing, AI signers, non-ASCII forged sigs, expired & naive timestamps all fail.
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(replace(base, signatures=(sig_alice, sig_alice)), payload)
        ai_sig = ApproverSignature("bob", "ai", sig_bob.signature_hex)
        non_ascii = ApproverSignature("bob", "human", "forged-\u00e9-sig")
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(replace(base, signatures=(sig_alice, ai_sig, non_ascii)), payload)

        exp_base = replace(base, capsule_id="cap-exp", expires_at=past)
        exp_sigs = (
            sign_capsule_as_human(exp_base, approver_id="alice", approver_secret=k_alice),
            sign_capsule_as_human(exp_base, approver_id="bob", approver_secret=k_bob),
        )
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(replace(exp_base, signatures=exp_sigs), payload)
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(replace(base, capsule_id="cap-naive", expires_at="2099-01-01T00:00:00", signatures=exp_sigs), payload)

        valid_cap = replace(base, signatures=(sig_alice, sig_bob))
        self.assertEqual(
            gate.verify_and_consume(valid_cap, payload, expected_source_label=src, expected_target_label=dst)["status"],
            "declassified",
        )
        with self.assertRaises(MLSViolationError):
            gate.verify_and_consume(valid_cap, payload)

    def test_dlp_catches_expanded_secret_patterns_and_taint_is_strictly_monotonic(self) -> None:
        samples = (
            "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----",
            "github_" + "pat_" + ("a" * 20),
            "sk-" + "proj-" + ("b" * 16),
            "AS" + "IA" + ("1" * 16),
            "Authorization: Bearer " + ("c" * 24) + "+/==",
        )
        for text in samples:
            self.assertTrue(scan_payload_for_dlp(text))

        tracker = SessionTaintTracker(SecurityLabel(10))
        tracker.observe(SecurityLabel(40, frozenset({"fin"})))
        tracker.observe(SecurityLabel(5, frozenset({"ops"})))
        self.assertEqual((tracker.high_water.rank, tracker.high_water.compartments), (40, frozenset({"fin", "ops"})))
        self.assertFalse(tracker.can_write_to(SecurityLabel(40, frozenset({"fin"}))))
        with self.assertRaises(MLSViolationError):
            tracker.assert_can_write_to(SecurityLabel(20, frozenset({"fin", "ops"})))
        with self.assertRaises(AttributeError):
            tracker.high_water = SecurityLabel(0)  # type: ignore[misc]
        with self.assertRaises(TypeError):
            tracker.observe({"rank": 0})  # type: ignore[arg-type]


class TestMLSLatticeAndSSRFSecurity(unittest.TestCase):
    """Adversarial tests for MLS labels, lease delimiter injection, visibility filter, and SSRF."""

    def test_label_validation_conflicting_dicts_and_malformed_visibility_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            SecurityLabel(rank=True)
        with self.assertRaises(TypeError):
            SecurityLabel(rank=10, compartments="finance")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            SecurityLabel(rank=10, compartments=frozenset({"fin|ops"}))

        reg = ClassificationPolicyRegistry()
        self.assertEqual(reg.resolve_label({"rank": 0, "classification": "secret"}).rank, 40)
        with self.assertRaises(ValueError):
            reg.resolve_label(":::")

        items = [
            {"id": "pub", "classification": "public"},
            {"id": "colon_crash", "classification": ":::"},
            {"id": "conflict", "security_label": {"rank": 0, "classification": "secret"}},
        ]
        self.assertEqual([i["id"] for i in apply_visibility_filter(items, SecurityLabel(10))], ["pub"])

    def test_lease_delimiter_injection_expiry_and_ssrf_unwrapping(self) -> None:
        key, host = b"lease-hmac-key", HostRating("node-1", SecurityLabel(30))
        with self.assertRaises(ValueError):
            issue_access_lease(subject="alice|node-2", user_clearance=SecurityLabel(30), host_rating=host, signing_key=key)
        with self.assertRaises(ValueError):
            issue_access_lease(subject="alice", user_clearance=SecurityLabel(30), host_rating=host, signing_key=b"")

        lease = issue_access_lease(subject="alice", user_clearance=SecurityLabel(30), host_rating=host, signing_key=key)
        self.assertTrue(verify_access_lease(lease, key))
        self.assertFalse(verify_access_lease(lease, b""))
        self.assertFalse(verify_access_lease(replace(lease, signature="bad-\u00e9"), key))
        self.assertTrue(AccessLease("l1", "alice", "node-1", SecurityLabel(10), lease.issued_at, "2099-01-01T00:00:00", lease.signature).is_expired())

        for ssrf_ip in ("64:ff9b::169.254.169.254", "::ffff:0:169.254.169.254", "::169.254.169.254", "fd00:ec2::254"):
            self.assertTrue(is_forbidden_ssrf_ip(ssrf_ip), msg=f"Expected SSRF block: {ssrf_ip}")
        self.assertFalse(is_local_or_incluster_url("http://[fd00:ec2::254]/latest/meta-data/"))
        self.assertFalse(is_local_or_incluster_url("http://0.0.0.0:8080/"))
        self.assertFalse(is_local_or_incluster_url("file://localhost/etc/passwd"))
        self.assertTrue(is_local_or_incluster_url("http://127.0.0.1:8088"))


class TestHarnessGuardSecurity(unittest.TestCase):
    """Adversarial bypass tests for kubectl, helm, git, egress URLs, and subprocess env scrubbing."""

    def test_kubectl_and_helm_flag_confusion_and_resource_bypasses_blocked(self) -> None:
        guard = ClusterBoundaryGuard(allowed_namespaces=frozenset({"default", "dev"}), allowed_contexts=frozenset({"dev-ctx"}))
        self.assertTrue(guard.validate_kubectl(["kubectl", "get", "pods", "-n", "dev"])["ok"])
        self.assertTrue(guard.validate_helm(["helm", "list", "-n", "dev"])["ok"])

        for cmd in (
            ["kubectl", "--kubeconfig", "/tmp/k", "delete", "pods", "p1"],
            ["kubectl", "--", "delete", "pods", "p1"],
            ["kubectl", "apply", "-f", "manifest.yaml"],
            ["kubectl", "-nkube-system", "get", "pods"],
            ["kubectl", "-n=kube-system", "get", "pods"],
            ["kubectl", "get", "pods,secrets", "-n", "dev"],
            ["kubectl", "get", "secrets.v1", "-n", "dev"],
            ["kubectl", "get", "--raw", "/api/v1/secrets"],
        ):
            with self.assertRaises(HarnessBoundaryError, msg=f"Expected block for {cmd}"):
                guard.validate_kubectl(cmd)

        for cmd in (
            ["helm", "-n", "dev", "uninstall", "rel"],
            ["helm", "-nkube-system", "list"],
            ["helm", "--kube-context", "prod-ctx", "list"],
        ):
            with self.assertRaises(HarnessBoundaryError, msg=f"Expected block for {cmd}"):
                guard.validate_helm(cmd)

    def test_git_push_egress_trailing_dot_and_env_secret_stripping(self) -> None:
        guard = GitAndEgressGuard(allowed_egress_hosts=frozenset({"api.example.com"}))
        self.assertTrue(guard.validate_git(["git", "push", "origin", "feature/safe"])["ok"])
        for cmd in (
            ["git", "push", "origin", "+HEAD:feature/safe"],
            ["git", "push", "--force-with-lease=feature/safe:abc", "origin", "feature/safe"],
            ["git", "push", "origin", "HEAD:refs/heads/main"],
            ["git", "push", "--mirror", "origin"],
        ):
            with self.assertRaises(HarnessBoundaryError, msg=f"Expected block for {cmd}"):
                guard.validate_git(cmd)

        with self.assertRaises(HarnessBoundaryError):
            guard.validate_outbound_url("http://metadata.google.internal./computeMetadata/v1/")
        self.assertTrue(guard.validate_outbound_url("https://api.example.com./v1")["ok"])

        scrubbed = resolve_harness_environment({
            "PATH": "/usr/bin",
            "OMNIBUS_HOME": "/tmp/omnibus",
            "OMNIBUS_JWT_SECRET": "do-not-leak",
            "OMNIBUS_DATABASE_URL": "postgresql://u:p@db/app",
            "HOME_API_SECRET": "do-not-leak",
        })
        self.assertIn("OMNIBUS_HOME", scrubbed)
        for leaked in ("OMNIBUS_JWT_SECRET", "OMNIBUS_DATABASE_URL", "HOME_API_SECRET"):
            self.assertNotIn(leaked, scrubbed)
        self.assertEqual(redact_argv(["cmd", "--api-key", "val", "--secret=val"]), ["cmd", "--api-key", "<REDACTED>", "--secret=<REDACTED>"])


if __name__ == "__main__":
    unittest.main()
