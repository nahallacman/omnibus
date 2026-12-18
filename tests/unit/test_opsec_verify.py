# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the two-layer OSS-safe OPSEC scanner in scripts/ci_verify.py."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_ci_verify():
    spec = importlib.util.spec_from_file_location("ci_verify_opsec_test", REPO_ROOT / "scripts" / "ci_verify.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OpsecVerifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ci_verify = _load_ci_verify()

    def test_generic_opsec_patterns_detect_personal_paths_pem_and_gcp_sa(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_deny = root / "absent-denylist.txt"

            (root / "home_linux.txt").write_text("cwd=" + "/home/" + "jdoe/repo\n", encoding="utf-8")
            (root / "home_macos.txt").write_text("cwd=" + "/Users/" + "alice_corp/work\n", encoding="utf-8")
            (root / "home_prefix.txt").write_text("cwd=" + "/home/" + "developer/src\n", encoding="utf-8")

            pem_headers = [
                "-----BEGIN " + "PRIVATE KEY-----",
                "-----BEGIN RSA " + "PRIVATE KEY-----",
                "-----BEGIN EC " + "PRIVATE KEY-----",
                "-----BEGIN DSA " + "PRIVATE KEY-----",
                "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
                "-----BEGIN ENCRYPTED " + "PRIVATE KEY-----",
            ]
            for idx, header in enumerate(pem_headers):
                (root / f"pem_{idx}.txt").write_text(f"{header}\nFAKEKEYDATA\n", encoding="utf-8")

            (root / "regex_def.py").write_text(
                'PAT = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")\n',
                encoding="utf-8",
            )
            (root / "gcp_sa.json").write_text(
                '{"type": "service_account", "private_'
                + 'key_id": "0123456789abcdef'
                + '0123456789abcdef", '
                + '"private_'
                + 'key": "'
                + "-----BEGIN "
                + 'PRIVATE KEY-----\\nFAKE\\n"}\n',
                encoding="utf-8",
            )

            findings = self.ci_verify.verify_opsec_and_zero_leaks(
                scan_roots=(root,),
                denylist_path=missing_deny,
            )
            joined = "\n".join(findings)

            self.assertIn("home_linux.txt: matched personal_home_path", joined)
            self.assertIn("home_macos.txt: matched personal_home_path", joined)
            self.assertIn("home_prefix.txt: matched personal_home_path", joined)
            for idx in range(len(pem_headers)):
                self.assertIn(f"pem_{idx}.txt: matched pem_private_key", joined)
            self.assertNotIn("regex_def.py", joined)
            self.assertIn("gcp_sa.json: matched gcp_sa_private_key", joined)

    def test_container_user_allowlist_permitted(self) -> None:
        allowlisted = ("dev", "omnibus", "linuxbrew", "user", "runner", "ubuntu", "alice", "bob")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lines: list[str] = []
            for name in allowlisted:
                lines.append(f"/home/{name}/workspace/project")
                lines.append(f"/Users/{name}/workspace/project")
            (root / "safe_paths.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

            findings = self.ci_verify.verify_opsec_and_zero_leaks(
                scan_roots=(root,),
                denylist_path=root / "absent-denylist.txt",
            )
            self.assertEqual(findings, [])

    def test_external_denylist_literal_regex_comments_and_non_leak_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            denylist = root / "private-denylist.txt"
            secret_literal = "SyntheticWidgetCorp"
            regex_expr = r"\binternal-k8s-[0-9]{3}\.invalid\b"
            comment_marker = "CommentedOutToken"
            denylist.write_text(
                "\n".join([
                    f"# {comment_marker}",
                    "",
                    f"  {secret_literal}  ",
                    f"re:{regex_expr}",
                ]) + "\n",
                encoding="utf-8",
            )

            scan_dir = root / "scan"
            scan_dir.mkdir()
            (scan_dir / "a_literal.txt").write_text("deploying syntheticwidgetcorp service\n", encoding="utf-8")
            (scan_dir / "b_regex.txt").write_text("host=internal-k8s-042.invalid\n", encoding="utf-8")
            (scan_dir / "c_comment_only.txt").write_text(f"safe {comment_marker} mention\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"OMNIBUS_OPSEC_DENYLIST": str(denylist)}, clear=False):
                findings = self.ci_verify.verify_opsec_and_zero_leaks(scan_roots=(scan_dir,))

            self.assertEqual(len(findings), 2)
            self.assertTrue(any("a_literal.txt: matched external_denylist:line_3" in f for f in findings))
            self.assertTrue(any("b_regex.txt: matched external_denylist:line_4" in f for f in findings))
            self.assertFalse(any("c_comment_only.txt" in f for f in findings))
            joined = "\n".join(findings)
            self.assertNotIn(secret_literal, joined)
            self.assertNotIn(secret_literal.lower(), joined)
            self.assertNotIn("internal-k8s-", joined)

    def test_external_denylist_home_default_and_missing_noop_and_invalid_regex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "fake_home"
            fake_home.mkdir()
            scan_dir = root / "scan"
            scan_dir.mkdir()
            (scan_dir / "clean.txt").write_text("ordinary synthetic content\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"OMNIBUS_OPSEC_DENYLIST": ""}, clear=False):
                with mock.patch("pathlib.Path.home", return_value=fake_home):
                    self.assertEqual(self.ci_verify.load_external_opsec_denylist(), ())
                    self.assertEqual(self.ci_verify.verify_opsec_and_zero_leaks(scan_roots=(scan_dir,)), [])

                    default_deny = fake_home / ".omnibus" / "opsec-denylist.txt"
                    default_deny.parent.mkdir(parents=True)
                    default_deny.write_text("ForbiddenSyntheticSlug\n", encoding="utf-8")
                    (scan_dir / "hit.txt").write_text("contains forbiddensyntheticslug here\n", encoding="utf-8")

                    findings = self.ci_verify.verify_opsec_and_zero_leaks(scan_roots=(scan_dir,))
                    self.assertEqual(len(findings), 1)
                    self.assertIn("hit.txt: matched external_denylist:line_1", findings[0])
                    self.assertNotIn("ForbiddenSyntheticSlug", findings[0])

            missing_env = root / "does-not-exist.txt"
            with mock.patch.dict(os.environ, {"OMNIBUS_OPSEC_DENYLIST": str(missing_env)}, clear=False):
                self.assertEqual(self.ci_verify.load_external_opsec_denylist(), ())

            bad_deny = root / "bad-denylist.txt"
            bad_pattern = "[unclosed-private-regex"
            bad_deny.write_text(f"re:{bad_pattern}\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                self.ci_verify.load_external_opsec_denylist(bad_deny)
            self.assertIn("line 1", str(ctx.exception))
            self.assertNotIn(bad_pattern, str(ctx.exception))

    def test_repo_scan_targets_include_new_dirs_and_pass_clean(self) -> None:
        roots = {p.relative_to(REPO_ROOT).as_posix() for p in self.ci_verify._COMMON_SCAN_ROOTS}
        self.assertTrue({"devcontainer", "examples", "harness"}.issubset(roots))
        self.assertEqual(self.ci_verify.verify_lf_endings(), [])
        self.assertEqual(
            self.ci_verify.verify_opsec_and_zero_leaks(denylist_path=REPO_ROOT / ".nonexistent-opsec-denylist"),
            [],
        )


if __name__ == "__main__":
    unittest.main()
