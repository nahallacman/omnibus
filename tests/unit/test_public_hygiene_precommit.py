# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the zero-dependency public clean-room hygiene, OPSEC, and Git hook linter."""

from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

import yaml

from omnibus_engine.cli.main import main as cli_main
from omnibus_engine.security import public_hygiene
from omnibus_engine.security.public_hygiene import (
    GENERIC_HYGIENE_PATTERNS,
    HYGIENE_IGNORE_DEFAULTS_ENV,
    HYGIENE_RULES_ENV,
    LOCAL_RULES_HOME_REL,
    LOCAL_RULES_REPO_FILENAME,
    OPSEC_PATTERNS,
    discover_local_hygiene_rule_files,
    install_git_hooks,
    is_forbidden_local_rules_path,
    load_local_hygiene_rules,
    scan_commit_message,
    scan_files,
    scan_git_log_messages,
    scan_git_remotes,
    scan_staged_git_files,
    scan_text_for_public_hygiene,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_LEGACY_ENGINE_CLI_RE = re.compile(r"(?<![A-Za-z0-9_])engine\.cli(?![A-Za-z0-9_])")
_EXPECTED_GENERIC_RULE_IDS = frozenset({
    "private_lan_ip",
    "gitlab_pat",
    "github_pat",
    "aws_key",
    "private_key_block",
})


def _load_lint_script() -> Any:
    path = REPO_ROOT / "scripts" / "lint_public_hygiene.py"
    spec = importlib.util.spec_from_file_location("omnibus_lint_public_hygiene_test_mod", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_synthetic_rules(path: Path, rules: list[dict[str, Any]] | dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: Any = {"schema_version": "1", "rules": rules} if isinstance(rules, list) else rules
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    return path


def _synthetic_rule_set() -> list[dict[str, Any]]:
    return [
        {
            "id": "synthetic_codename",
            "pattern": r"(?i)\bacme_secret_codename\b",
            "targets": ["path", "content", "commit_msg"],
        },
        {
            "id": "synthetic_corp_domain",
            "pattern": r"(?i)\b(?:[a-z0-9-]+\.)?corp-internal\.invalid\b",
            "targets": ["path", "content", "commit_msg"],
        },
        {
            "id": "synthetic_review_batch",
            "pattern": r"(?i)(?<![A-Za-z0-9])review_batch_99(?![A-Za-z0-9])",
            "targets": ["path", "content", "commit_msg"],
        },
    ]


def _isolated_git_env(base_tmp: Path, *, ignore_defaults: bool = True) -> dict[str, str]:
    empty_cfg = base_tmp / "empty.gitconfig"
    if not empty_cfg.exists():
        empty_cfg.write_text("", encoding="utf-8", newline="\n")
    env = dict(os.environ)
    env["GIT_CONFIG_GLOBAL"] = str(empty_cfg)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.pop(HYGIENE_RULES_ENV, None)
    env["OMNIBUS_HOME"] = str(base_tmp / "isolated-omnibus-home")
    if ignore_defaults:
        env[HYGIENE_IGNORE_DEFAULTS_ENV] = "1"
    else:
        env.pop(HYGIENE_IGNORE_DEFAULTS_ENV, None)
    return env


def _git(repo_dir: Path, args: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _init_temp_repo(base_tmp: Path, name: str = "repo", *, ignore_defaults: bool = True) -> tuple[Path, dict[str, str]]:
    repo_dir = (base_tmp.resolve()) / name
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = _isolated_git_env(base_tmp.resolve(), ignore_defaults=ignore_defaults)
    init_cp = _git(repo_dir, ["init", "-b", "main"], env=env)
    if init_cp.returncode != 0:
        init_cp = _git(repo_dir, ["init"], env=env)
    assert init_cp.returncode == 0, f"git init failed: {init_cp.stderr}"
    for key, val in (
        ("user.name", "Test Operator"),
        ("user.email", "operator@example.invalid"),
        ("commit.gpgsign", "false"),
        ("core.autocrlf", "false"),
    ):
        cfg_cp = _git(repo_dir, ["config", key, val], env=env)
        assert cfg_cp.returncode == 0, f"git config {key} failed: {cfg_cp.stderr}"
    return repo_dir, env


class TestPublicHygieneGenericAndLocalRules(unittest.TestCase):
    """Verify generic built-in rules, pluggable local-only rule loading, and Conventional Commit checks."""

    def test_scan_text_blocks_generic_secrets_and_allows_host_names(self) -> None:
        secret_gl = "glp" + "at-" + ("x" * 22)
        secret_gh_classic = "gh" + "p_" + ("a" * 24)
        secret_gh_fine = "github_p" + "at_" + ("B" * 24)
        secret_aws = "AKI" + "A" + ("Z" * 16)
        secret_pem = "-----BEGIN RSA PRIVA" + "TE KEY-----"
        secret_pass = "Sup3rS3cr3tPass"
        secret_uri = "https://" + "deploy" + ":" + secret_pass + "@example.invalid/org/repo.git"

        forbidden_cases = (
            ("docs/net.md", "Addr 19" + "2.16" + "8.1.42", "private_lan_ip", "content", 1),
            ("docs/19" + "2.16" + "8.0.10.md", "# clean", "private_lan_ip", "path", 0),
            ("docs/sec.md", f"tok={secret_gl}", "gitlab_pat", "content", 1),
            ("docs/sec.md", f"tok={secret_gh_classic}", "github_pat", "content", 1),
            ("docs/sec.md", f"tok={secret_gh_fine}", "github_pat", "content", 1),
            ("docs/sec.md", f"key={secret_aws}", "aws_key", "content", 1),
            ("docs/key.pem", f"{secret_pem}\n", "private_key_block", "content", 1),
            (".omnibus-hygiene.local.json", "{}", "forbidden_local_rules_file", "path", 0),
            ("config/custom.hygiene.local.json", "{}", "forbidden_local_rules_file", "path", 0),
        )
        for rel, body, expected_rule, expected_loc, expected_line in forbidden_cases:
            hits = scan_text_for_public_hygiene(rel, body, include_default_local_rules=False)
            self.assertTrue(
                any(h["rule"] == expected_rule and h["location"] == expected_loc and h["line"] == expected_line for h in hits),
                f"Expected ({expected_rule}, {expected_loc}, line {expected_line}) for ({rel!r}, {body!r}), got {hits!r}",
            )
            serialized = json.dumps(hits)
            for raw_secret in (secret_gl, secret_gh_classic, secret_gh_fine, secret_aws, secret_pem):
                self.assertNotIn(raw_secret, serialized)

        # Embedded URI credentials are detected when include_uri_creds=True without leaking the password.
        uri_hits = scan_text_for_public_hygiene(
            "docs/remote.txt",
            f"line1\nurl = {secret_uri}\n",
            include_uri_creds=True,
            include_default_local_rules=False,
        )
        self.assertEqual(len(uri_hits), 1)
        self.assertEqual(uri_hits[0]["rule"], "embedded_uri_credentials")
        self.assertEqual(uri_hits[0]["line"], 2)
        self.assertNotIn(secret_pass, json.dumps(uri_hits))

        # Legitimate host-integration identifiers and RFC 5737 documentation IPs must never false-positive.
        allowed_samples = (
            ("README.md", "Run `omnibus integrate claude-code` for Claude Code and Claude Desktop."),
            ("docs/GUIDE.md", "Settings live in .claude/settings.local.json alongside Cursor and VS Code."),
            ("src/sources.py", 'DENYLIST = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")'),
            ("docs/NET.md", "Example WAN documentation IP 203.0.113.10 and host app.example.invalid."),
        )
        for rel, body in allowed_samples:
            self.assertEqual(
                scan_text_for_public_hygiene(rel, body, include_default_local_rules=False),
                [],
                f"Unexpected false positive on ({rel!r}, {body!r})",
            )

    def test_pluggable_local_rules_discovery_targets_and_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-local-rules-") as tmp:
            root = Path(tmp).resolve()
            repo_dir = root / "repo"
            repo_dir.mkdir()
            fake_home = root / "home"
            home_rules = fake_home.joinpath(*LOCAL_RULES_HOME_REL)
            repo_rules = repo_dir / LOCAL_RULES_REPO_FILENAME
            env_rules = root / "env-rules.json"
            explicit_rules = root / "explicit-rules.json"

            _write_synthetic_rules(
                explicit_rules,
                [{"id": "path_only_rule", "pattern": r"review_batch_99", "targets": ["path"]}],
            )
            _write_synthetic_rules(
                env_rules,
                [{"id": "content_only_rule", "pattern": r"acme_secret_codename", "targets": ["content"]}],
            )
            _write_synthetic_rules(
                repo_rules,
                [{"id": "commit_only_rule", "pattern": r"corp-internal\.invalid", "targets": ["commit_msg"]}],
            )
            # Plain JSON list format is also supported for home-local rules.
            home_rules.parent.mkdir(parents=True, exist_ok=True)
            home_rules.write_text(
                json.dumps([{"id": "home_default_rule", "pattern": r"\bproject_canary_77\b"}]) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            clean_env = {
                HYGIENE_RULES_ENV: f"{os.pathsep}{env_rules}{os.pathsep}",
                "OMNIBUS_HOME": "",
                HYGIENE_IGNORE_DEFAULTS_ENV: "",
            }
            with mock.patch.dict(os.environ, clean_env, clear=False), mock.patch.object(Path, "home", return_value=fake_home):
                found = discover_local_hygiene_rule_files(
                    repo_root=repo_dir,
                    explicit_files=[explicit_rules],
                    include_defaults=True,
                )
                self.assertEqual(
                    found,
                    [explicit_rules.resolve(), env_rules.resolve(), repo_rules.resolve(), home_rules.resolve()],
                )
                loaded = load_local_hygiene_rules(
                    repo_root=repo_dir,
                    explicit_files=[explicit_rules],
                    include_defaults=True,
                )
                self.assertEqual(len(loaded), 4)

                # Verify target scoping across path, content, and commit_msg.
                self.assertTrue(
                    any(
                        h["rule"] == "path_only_rule" and h["location"] == "path"
                        for h in scan_text_for_public_hygiene("docs/review_batch_99.md", "clean", extra_rules=loaded)
                    )
                )
                self.assertEqual(
                    scan_text_for_public_hygiene("docs/clean.md", "mentions review_batch_99", extra_rules=loaded),
                    [],
                )
                self.assertTrue(
                    any(
                        h["rule"] == "content_only_rule" and h["location"] == "content"
                        for h in scan_text_for_public_hygiene("docs/clean.md", "use acme_secret_codename", extra_rules=loaded)
                    )
                )
                self.assertEqual(
                    scan_text_for_public_hygiene("docs/acme_secret_codename.md", "clean", extra_rules=loaded),
                    [],
                )
                self.assertEqual(
                    scan_text_for_public_hygiene("docs/clean.md", "host corp-internal.invalid", extra_rules=loaded),
                    [],
                )
                self.assertTrue(
                    any(
                        h["rule"] == "commit_only_rule" and h["location"] == "commit_msg"
                        for h in scan_commit_message("docs: point to corp-internal.invalid\n", extra_rules=loaded)
                    )
                )
                self.assertTrue(
                    any(
                        h["rule"] == "home_default_rule"
                        for h in scan_text_for_public_hygiene("docs/a.md", "tag project_canary_77", extra_rules=loaded)
                    )
                )

                # OMNIBUS_IGNORE_DEFAULT_HYGIENE_RULES=1 skips repo/home defaults while honoring explicit + env files.
                with mock.patch.dict(os.environ, {HYGIENE_IGNORE_DEFAULTS_ENV: "1"}, clear=False):
                    no_def = discover_local_hygiene_rule_files(
                        repo_root=repo_dir,
                        explicit_files=[explicit_rules],
                        include_defaults=True,
                    )
                    self.assertEqual(no_def, [explicit_rules.resolve(), env_rules.resolve()])

            # OMNIBUS_HOME overrides Path.home()/.omnibus discovery cleanly.
            alt_home = root / "alt-omnibus-home"
            alt_rules = alt_home / LOCAL_RULES_HOME_REL[1]
            _write_synthetic_rules(alt_rules, [{"id": "alt_home_rule", "pattern": r"alt_secret_token"}])
            with mock.patch.dict(
                os.environ,
                {"OMNIBUS_HOME": str(alt_home), HYGIENE_RULES_ENV: "", HYGIENE_IGNORE_DEFAULTS_ENV: ""},
                clear=False,
            ):
                found_alt = discover_local_hygiene_rule_files(include_defaults=True)
                self.assertEqual(found_alt, [alt_rules.resolve()])

            # Fail-closed validation checks: missing explicit file, invalid JSON, bad schema/id/regex/targets/cap, symlink.
            with self.assertRaises(ValueError):
                load_local_hygiene_rules(explicit_files=[root / "does-not-exist.json"], include_defaults=False)

            bad_json = root / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_local_hygiene_rules(explicit_files=[bad_json], include_defaults=False)

            for bad_idx, bad_payload in enumerate((
                {"schema_version": "99", "rules": []},
                {"schema_version": "1", "rules": "not-a-list"},
                {"schema_version": "1", "rules": [{"id": "bad id!", "pattern": "abc"}]},
                {"schema_version": "1", "rules": [{"id": "too_long", "pattern": "a" * 513}]},
                {"schema_version": "1", "rules": [{"id": "bad_re", "pattern": "[unclosed"}]},
                {"schema_version": "1", "rules": [{"id": "bad_target", "pattern": "abc", "targets": ["unknown"]}]},
                {"schema_version": "1", "rules": [{"id": f"r_{i}", "pattern": "x"} for i in range(129)]},
            )):
                bad_file = root / f"invalid-{bad_idx}.json"
                bad_file.write_text(json.dumps(bad_payload) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Expected ValueError for invalid payload #{bad_idx}"):
                    load_local_hygiene_rules(explicit_files=[bad_file], include_defaults=False)

            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ValueError):
                    discover_local_hygiene_rule_files(explicit_files=[explicit_rules], include_defaults=False)

    def test_scan_commit_message_validation_exemptions_scissor_and_local_rules(self) -> None:
        # Clean Conventional Commits and auto-generated Merge/Revert subjects pass.
        for clean_msg in (
            "feat(security): add public clean-room hygiene linter\n\nIncludes pre-commit and commit-msg hooks.\n",
            "fix!: block embedded uri credentials in remotes\n",
            "Merge branch 'main' into feat/public-hygiene\n",
            'Revert "feat: add sample fixture"\n',
        ):
            self.assertEqual(
                scan_commit_message(clean_msg, include_default_local_rules=False),
                [],
                f"Clean message rejected: {clean_msg!r}",
            )

        # Scissor line cuts verbose git-commit diff payloads and strips comment lines.
        scissor_msg = (
            "docs: document pre-commit hygiene hooks\n"
            "# Please enter the commit message for your changes.\n"
            "# ------------------------ >8 ------------------------\n"
            "diff --git a/x b/x\n"
            "+ignored leak after scissor: acme_secret_codename and 19" + "2.16" + "8.1.9\n"
        )
        with tempfile.TemporaryDirectory(prefix="omnibus-scissor-") as tmp:
            rules_path = _write_synthetic_rules(Path(tmp) / "synth.json", _synthetic_rule_set())
            self.assertEqual(
                scan_commit_message(scissor_msg, rules_files=[rules_path], include_default_local_rules=False),
                [],
            )

            # Uppercase / non-conventional subjects fail when require_conventional=True.
            for bad_subject in ("Feat: add linter\n", "feat: Add linter\n", "update docs\n", "# comments only\n"):
                hits = scan_commit_message(bad_subject, require_conventional=True, include_default_local_rules=False)
                self.assertTrue(
                    any(h["rule"] == "conventional_commit_subject" for h in hits),
                    f"Expected conventional_commit_subject failure for {bad_subject!r}, got {hits!r}",
                )
            self.assertEqual(
                scan_commit_message("update docs\n", require_conventional=False, include_default_local_rules=False),
                [],
            )

            # Built-in generic secrets, URI creds, and synthetic local rules are blocked in commit messages.
            leak_pw = "HiddenCommitPw42"
            secret_pem = "-----BEGIN PRIVA" + "TE KEY-----"
            leaky_msgs = (
                ("fix: resolve review_batch_99 findings\n", "synthetic_review_batch"),
                ("docs: update notes\n\nHost: git.corp-internal.invalid\n", "synthetic_corp_domain"),
                ("docs: add ip 19" + "2.16" + "8.1.50\n", "private_lan_ip"),
                (f"docs: paste key\n\n{secret_pem}\n", "private_key_block"),
                ("chore: update mirror\n\nhttps://" + "bot" + ":" + leak_pw + "@example.invalid/r.git\n", "embedded_uri_credentials"),
            )
            for msg, expected_rule in leaky_msgs:
                hits = scan_commit_message(msg, rules_files=[rules_path], include_default_local_rules=False)
                self.assertTrue(
                    any(h["rule"] == expected_rule for h in hits),
                    f"Expected {expected_rule} for {msg!r}, got {hits!r}",
                )
                self.assertNotIn(leak_pw, json.dumps(hits))


class TestPublicHygieneGitAndHooks(unittest.TestCase):
    """Exercise staged index scanning, forbidden local rules blocking, remote creds, git log, and live hooks."""

    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git executable is not available on PATH")

    def test_forbidden_local_rules_file_mechanically_blocked_even_with_git_add_force(self) -> None:
        for forbidden_rel in (
            ".omnibus-hygiene.local.json",
            "./.omnibus-hygiene.local.json",
            "subdir/.omnibus-hygiene.local.json",
            "custom.hygiene.local.json",
            ".omnibus/hygiene-rules.local.json",
        ):
            self.assertTrue(is_forbidden_local_rules_path(forbidden_rel), f"Expected forbidden: {forbidden_rel}")
        for allowed_rel in ("docs/hygiene.md", "src/omnibus_engine/security/public_hygiene.py", ".gitignore"):
            self.assertFalse(is_forbidden_local_rules_path(allowed_rel), f"Unexpected forbidden: {allowed_rel}")

        with tempfile.TemporaryDirectory(prefix="omnibus-forbid-local-") as tmp:
            repo_dir, env = _init_temp_repo(Path(tmp))
            (repo_dir / ".gitignore").write_text(".omnibus-hygiene.local.json\n*.hygiene.local.json\n", encoding="utf-8", newline="\n")
            _write_synthetic_rules(repo_dir / LOCAL_RULES_REPO_FILENAME, _synthetic_rule_set())
            _write_synthetic_rules(repo_dir / "config" / "custom.hygiene.local.json", _synthetic_rule_set())

            add_cp = _git(
                repo_dir,
                ["add", "-f", LOCAL_RULES_REPO_FILENAME, "config/custom.hygiene.local.json"],
                env=env,
            )
            self.assertEqual(add_cp.returncode, 0, add_cp.stderr)

            report = scan_staged_git_files(repo_dir, include_default_local_rules=False)
            self.assertFalse(report["ok"])
            blocked = {(v["rule"], v["path"], v["location"]) for v in report["violations"]}
            self.assertIn(("forbidden_local_rules_file", ".omnibus-hygiene.local.json", "path"), blocked)
            self.assertIn(("forbidden_local_rules_file", "config/custom.hygiene.local.json", "path"), blocked)

    def test_scan_staged_git_files_catches_staged_leaks_crlf_kg_and_ignores_unstaged(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hygiene-staged-") as tmp:
            base = Path(tmp)
            repo_dir, env = _init_temp_repo(base)
            rules_path = _write_synthetic_rules(base / "synth-rules.json", _synthetic_rule_set())

            # Unstaged leaky file must be ignored by staged scan.
            unstaged_bad = repo_dir / "docs" / "review_batch_99.md"
            unstaged_bad.parent.mkdir(parents=True, exist_ok=True)
            unstaged_bad.write_text("Unstaged acme_secret_codename\n", encoding="utf-8", newline="\n")
            self.assertTrue(
                scan_staged_git_files(repo_dir, rules_files=[rules_path], include_default_local_rules=False)["ok"]
            )

            # Stage leaky filename + leaky content + generic IP + CRLF + invalid KG boundary + binary blob.
            staged_path_leak = repo_dir / "docs" / "review_batch_99_notes.md"
            staged_path_leak.write_text("clean content\n", encoding="utf-8", newline="\n")

            staged_content_leak = repo_dir / "docs" / "notes.md"
            staged_content_leak.write_text("Codename acme_secret_codename at 19" + "2.16" + "8.1.99\n", encoding="utf-8", newline="\n")

            staged_crlf = repo_dir / "docs" / "crlf.txt"
            staged_crlf.write_bytes(b"first line\r\nsecond line\r\n")

            staged_kg = repo_dir / "curated-graph.json"
            staged_kg.write_text(
                json.dumps({"nodes": [{"id": "n-1", "provenance_tier": "personal"}], "edges": []}) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            staged_bin = repo_dir / "assets" / "icon.bin"
            staged_bin.parent.mkdir(parents=True, exist_ok=True)
            staged_bin.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

            add_cp = _git(
                repo_dir,
                ["add", "docs/review_batch_99_notes.md", "docs/notes.md", "docs/crlf.txt", "curated-graph.json", "assets/icon.bin"],
                env=env,
            )
            self.assertEqual(add_cp.returncode, 0, add_cp.stderr)

            # Mutate working tree copy of notes.md to clean text WITHOUT re-staging:
            # scan_staged_git_files MUST still catch the staged index blob!
            staged_content_leak.write_text("clean working tree text\n", encoding="utf-8", newline="\n")

            report = scan_staged_git_files(repo_dir, rules_files=[rules_path], include_default_local_rules=False)
            self.assertFalse(report["ok"])
            self.assertEqual(report["local_rules_loaded"], 3)
            # Never echo local rule file paths or raw patterns into JSON reports.
            self.assertNotIn("synth-rules.json", json.dumps(report))
            rules = {(v["rule"], v["path"], v["location"]) for v in report["violations"]}
            self.assertIn(("synthetic_review_batch", "docs/review_batch_99_notes.md", "path"), rules)
            self.assertIn(("synthetic_codename", "docs/notes.md", "content"), rules)
            self.assertIn(("private_lan_ip", "docs/notes.md", "content"), rules)
            self.assertIn(("crlf_line_endings", "docs/crlf.txt", "file"), rules)
            self.assertIn(("kg_boundary:no_write_down_provenance", "curated-graph.json", "$.nodes[0]"), rules)
            # Binary file must not be flagged for CRLF.
            self.assertFalse(any(v["path"] == "assets/icon.bin" for v in report["violations"]))

    def test_scan_git_remotes_catches_embedded_credentials(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hygiene-remotes-") as tmp:
            repo_dir, env = _init_temp_repo(Path(tmp))
            secret_pw = "R3moteSecret99"
            bad_url = "https://" + "ci-bot" + ":" + secret_pw + "@example.invalid/org/repo.git"

            self.assertEqual(_git(repo_dir, ["remote", "add", "origin", bad_url], env=env).returncode, 0)
            (repo_dir / ".gitmodules").write_text(
                f'[submodule "sub"]\n\tpath = sub\n\turl = {bad_url}\n',
                encoding="utf-8",
                newline="\n",
            )

            report = scan_git_remotes(repo_dir)
            self.assertFalse(report["ok"])
            paths = {v["path"] for v in report["violations"]}
            self.assertIn(".git/config", paths)
            self.assertIn(".gitmodules", paths)
            self.assertTrue(all(v["rule"] == "embedded_uri_credentials" for v in report["violations"]))
            self.assertNotIn(secret_pw, json.dumps(report))
            self.assertIn("git remote set-url", str(report.get("remediation") or ""))

            # Clean remote + remove .gitmodules -> passes.
            self.assertEqual(
                _git(repo_dir, ["remote", "set-url", "origin", "https://example.invalid/org/repo.git"], env=env).returncode,
                0,
            )
            (repo_dir / ".gitmodules").unlink()
            self.assertTrue(scan_git_remotes(repo_dir)["ok"])

    def test_scan_git_log_messages_catches_leaky_commit_and_passes_clean_range(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hygiene-log-") as tmp:
            base = Path(tmp)
            repo_dir, env = _init_temp_repo(base)
            rules_path = _write_synthetic_rules(base / "log-rules.json", _synthetic_rule_set())
            readme = repo_dir / "README.md"

            for idx, msg in enumerate((
                "chore: initial commit",
                "fix: address review_batch_99 and 19" + "2.16" + "8.1.77",
                "docs: add operator guide",
            ), start=1):
                readme.write_text(f"revision {idx}\n", encoding="utf-8", newline="\n")
                self.assertEqual(_git(repo_dir, ["add", "README.md"], env=env).returncode, 0)
                self.assertEqual(_git(repo_dir, ["commit", "-m", msg], env=env).returncode, 0)

            bad_range = scan_git_log_messages(repo_dir, "HEAD~2..HEAD", rules_files=[rules_path], include_default_local_rules=False)
            self.assertFalse(bad_range["ok"])
            self.assertEqual(bad_range["commits_checked"], 2)
            self.assertEqual(bad_range["local_rules_loaded"], 3)
            hit_rules = {v["rule"] for v in bad_range["violations"]}
            self.assertIn("synthetic_review_batch", hit_rules)
            self.assertIn("private_lan_ip", hit_rules)

            clean_range = scan_git_log_messages(repo_dir, "HEAD~1..HEAD", rules_files=[rules_path], include_default_local_rules=False)
            self.assertTrue(clean_range["ok"])
            self.assertEqual(clean_range["commits_checked"], 1)

            with self.assertRaises(ValueError):
                scan_git_log_messages(repo_dir, "--exec=echo", include_default_local_rules=False)

    def test_install_git_hooks_and_live_git_commit_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hygiene-hooks-") as tmp:
            base = Path(tmp)
            # Allow repo-local .omnibus-hygiene.local.json while isolating OMNIBUS_HOME from workstation defaults.
            repo_dir, env = _init_temp_repo(base, ignore_defaults=False)
            _write_synthetic_rules(repo_dir / LOCAL_RULES_REPO_FILENAME, _synthetic_rule_set())

            # 1. Default install creates all three LF-normalized managed POSIX shims.
            default_res = install_git_hooks(repo_dir)
            self.assertTrue(default_res["ok"])
            hooks_dir = Path(default_res["hooks_dir"])
            for hook_name, expected_flag in (
                ("pre-commit", "--staged"),
                ("commit-msg", '--commit-msg "$1"'),
                ("pre-push", "--git-remotes"),
            ):
                hook_path = hooks_dir / hook_name
                self.assertTrue(hook_path.is_file(), f"Missing hook: {hook_name}")
                raw = hook_path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"Hook {hook_name} must use strict LF")
                text = raw.decode("utf-8")
                self.assertTrue(text.startswith("#!/bin/sh\n"))
                self.assertIn("# Managed by Omnibus public-hygiene pre-commit linter", text)
                self.assertIn("PY=python3", text)
                self.assertIn(expected_flag, text)

            # 2. Point hooks at this checkout's lint_public_hygiene.py and verify live git commits are gated.
            lint_script = (REPO_ROOT / "scripts" / "lint_public_hygiene.py").resolve()
            prefix = f"{shlex.quote(Path(sys.executable).as_posix())} {shlex.quote(lint_script.as_posix())}"
            install_git_hooks(repo_dir, command_prefix=prefix)

            clean_file = repo_dir / "README.md"
            clean_file.write_text("# Clean Repo\n", encoding="utf-8", newline="\n")
            self.assertEqual(_git(repo_dir, ["add", "README.md"], env=env).returncode, 0)

            # 2a. Forbidden local-rule commit message is mechanically rejected by commit-msg hook.
            bad_msg_cp = _git(repo_dir, ["commit", "-m", "fix: resolve review_batch_99 issue"], env=env)
            self.assertNotEqual(bad_msg_cp.returncode, 0, "Expected commit-msg hook to block local-rule leak")

            # 2b. Non-conventional uppercase commit message is rejected by commit-msg hook.
            bad_conv_cp = _git(repo_dir, ["commit", "-m", "Docs: uppercase subject"], env=env)
            self.assertNotEqual(bad_conv_cp.returncode, 0, "Expected commit-msg hook to block uppercase subject")

            # 2c. Clean commit passes both pre-commit and commit-msg hooks (untracked .omnibus-hygiene.local.json is loaded, not staged).
            ok_cp = _git(repo_dir, ["commit", "-m", "docs: add clean readme"], env=env)
            self.assertEqual(ok_cp.returncode, 0, f"Clean commit unexpectedly failed: {ok_cp.stderr}")

            # 2d. Staged local-rule leak and generic LAN IP are mechanically rejected by pre-commit hook.
            leaky_file = repo_dir / "docs" / "notes.md"
            leaky_file.parent.mkdir(parents=True, exist_ok=True)
            leaky_file.write_text("Host corp-internal.invalid at 19" + "2.16" + "8.1.88\n", encoding="utf-8", newline="\n")
            self.assertEqual(_git(repo_dir, ["add", "docs/notes.md"], env=env).returncode, 0)
            bad_staged_cp = _git(repo_dir, ["commit", "-m", "docs: add architecture notes"], env=env)
            self.assertNotEqual(bad_staged_cp.returncode, 0, "Expected pre-commit hook to block leaky staged file")

            # 2e. Fix staged content and commit succeeds.
            leaky_file.write_text("Clean architecture notes.\n", encoding="utf-8", newline="\n")
            self.assertEqual(_git(repo_dir, ["add", "docs/notes.md"], env=env).returncode, 0)
            ok2_cp = _git(repo_dir, ["commit", "-m", "docs: add architecture notes"], env=env)
            self.assertEqual(ok2_cp.returncode, 0, f"Fixed commit unexpectedly failed: {ok2_cp.stderr}")

            # 2f. Attempting to force-stage .omnibus-hygiene.local.json is mechanically rejected by pre-commit hook.
            self.assertEqual(_git(repo_dir, ["add", "-f", LOCAL_RULES_REPO_FILENAME], env=env).returncode, 0)
            bad_rules_commit = _git(repo_dir, ["commit", "-m", "chore: accidentally stage local rules"], env=env)
            self.assertNotEqual(bad_rules_commit.returncode, 0, "Expected pre-commit hook to block local rules file")


class TestCliAndRepoInvariants(unittest.TestCase):
    """Verify CLI integration, pre-commit manifests, generic-only built-ins, and v2 module constraints."""

    def test_cli_hygiene_lint_with_rules_file_and_standalone_script(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hygiene-cli-") as tmp:
            tmp_dir = Path(tmp)
            rules_path = _write_synthetic_rules(tmp_dir / "private-workstation-rules.json", _synthetic_rule_set())
            clean_file = tmp_dir / "clean.md"
            clean_file.write_text("Clean public documentation.\n", encoding="utf-8", newline="\n")
            bad_msg = tmp_dir / "COMMIT_EDITMSG"
            bad_msg.write_text("fix: apply acme_secret_codename patch\n", encoding="utf-8", newline="\n")

            out_buf, err_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_ok = cli_main([
                    "mls",
                    "hygiene-lint",
                    "--repo-root",
                    str(tmp_dir),
                    "--rules-file",
                    str(rules_path),
                    "--no-default-rules",
                    "--json",
                    str(clean_file),
                ])
            self.assertEqual(rc_ok, 0, err_buf.getvalue())
            ok_payload = json.loads(out_buf.getvalue())
            self.assertTrue(ok_payload["ok"])
            self.assertEqual(ok_payload["local_rules_loaded"], 3)
            self.assertNotIn("private-workstation-rules.json", out_buf.getvalue())

            out_bad, err_bad = io.StringIO(), io.StringIO()
            with redirect_stdout(out_bad), redirect_stderr(err_bad):
                rc_bad = cli_main([
                    "mls",
                    "hygiene-lint",
                    "--commit-msg",
                    str(bad_msg),
                    "--rules-file",
                    str(rules_path),
                    "--no-default-rules",
                    "--json",
                ])
            self.assertEqual(rc_bad, 1)
            bad_payload = json.loads(out_bad.getvalue())
            self.assertFalse(bad_payload["ok"])
            self.assertEqual(bad_payload["local_rules_loaded"], 3)
            self.assertNotIn("private-workstation-rules.json", out_bad.getvalue())

            # Missing explicit --rules-file fails closed with exit code 1.
            out_miss = io.StringIO()
            with redirect_stdout(out_miss):
                rc_miss = cli_main([
                    "mls",
                    "hygiene-lint",
                    "--rules-file",
                    str(tmp_dir / "missing.json"),
                    "--no-default-rules",
                    "--json",
                    str(clean_file),
                ])
            self.assertEqual(rc_miss, 1)
            self.assertFalse(json.loads(out_miss.getvalue())["ok"])

        lint_mod = _load_lint_script()
        out_self = io.StringIO()
        with redirect_stdout(out_self):
            rc_self = lint_mod.main([
                "--repo-root",
                str(REPO_ROOT),
                "--json",
                str(REPO_ROOT / "src" / "omnibus_engine" / "security" / "public_hygiene.py"),
            ])
        self.assertEqual(rc_self, 0, out_self.getvalue())
        self.assertTrue(json.loads(out_self.getvalue())["ok"])

    def test_precommit_yaml_manifests_and_gitignore_rules(self) -> None:
        cfg_path = REPO_ROOT / ".pre-commit-config.yaml"
        hooks_path = REPO_ROOT / ".pre-commit-hooks.yaml"

        for path in (cfg_path, hooks_path):
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {path.name}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0"))
            self.assertIsNone(_LEGACY_ENGINE_CLI_RE.search(text), f"Legacy engine.cli found in {path.name}")
            self.assertNotIn("boundary-lint", text, f"Stale boundary-lint ref found in {path.name}")

        cfg_doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        self.assertIsInstance(cfg_doc, dict)
        repos = cfg_doc.get("repos") or []
        repo_urls = {r.get("repo"): r.get("rev") for r in repos if isinstance(r, dict)}
        self.assertEqual(repo_urls.get("https://github.com/pre-commit/pre-commit-hooks"), "v5.0.0")
        self.assertEqual(repo_urls.get("https://github.com/gitleaks/gitleaks"), "v8.24.2")
        local_repo = next((r for r in repos if isinstance(r, dict) and r.get("repo") == "local"), None)
        self.assertIsNotNone(local_repo)
        assert local_repo is not None
        local_hooks = {h["id"]: h for h in (local_repo.get("hooks") or [])}
        self.assertEqual(
            set(local_hooks.keys()),
            {"public-hygiene-guard", "public-commit-msg-guard", "git-remote-credential-guard"},
        )
        self.assertEqual(local_hooks["public-hygiene-guard"]["stages"], ["pre-commit"])
        self.assertEqual(local_hooks["public-commit-msg-guard"]["stages"], ["commit-msg"])
        self.assertEqual(local_hooks["git-remote-credential-guard"]["stages"], ["pre-commit", "pre-push"])

        hooks_doc = yaml.safe_load(hooks_path.read_text(encoding="utf-8"))
        self.assertIsInstance(hooks_doc, list)
        hooks_by_id = {h["id"]: h for h in hooks_doc if isinstance(h, dict)}
        for expected_id in ("public-hygiene-guard", "public-commit-msg-guard", "git-remote-credential-guard", "boundary-guard"):
            self.assertIn(expected_id, hooks_by_id)
            self.assertIn("python3 -m omnibus_engine.cli mls hygiene-lint", str(hooks_by_id[expected_id]["entry"]))

        gi_raw = (REPO_ROOT / ".gitignore").read_bytes()
        self.assertNotIn(b"\r\n", gi_raw, "CRLF detected in .gitignore")
        gi_lines = {line.strip() for line in gi_raw.decode("utf-8").splitlines()}
        self.assertIn(".omnibus-hygiene.local.json", gi_lines)
        self.assertIn("*.hygiene.local.json", gi_lines)

    def test_module_constraints_spdx_lf_loc_and_generic_only_builtins(self) -> None:
        # Built-in rule registry must expose ONLY environment-agnostic generic rules (zero negative-knowledge leaks).
        self.assertEqual({rule_id for rule_id, _pat, _targets in GENERIC_HYGIENE_PATTERNS}, _EXPECTED_GENERIC_RULE_IDS)
        self.assertEqual({rule_id for rule_id, _pat in OPSEC_PATTERNS}, _EXPECTED_GENERIC_RULE_IDS)
        self.assertFalse(hasattr(public_hygiene, "AUTHORING_AND_REVIEW_LEAK_PATTERNS"))

        v2_modules = (
            REPO_ROOT / "src" / "omnibus_engine" / "security" / "public_hygiene.py",
            REPO_ROOT / "src" / "omnibus_engine" / "security" / "__init__.py",
            REPO_ROOT / "src" / "omnibus_engine" / "cli" / "cmd_mls.py",
        )
        for path in v2_modules:
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {path}")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0"), f"Missing SPDX in {path}")
            self.assertLessEqual(len(text.splitlines()), 700, f"{path} exceeds 700 LOC cap")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    # Enforce single OS-branching site inside platform/adapter.py.
                    is_os_branch = (node.value.id == "os" and node.attr == "name") or (
                        node.value.id == "sys" and node.attr == "platform"
                    )
                    self.assertFalse(is_os_branch, f"Forbidden {node.value.id}.{node.attr} in {path}")

        # Verify zero self-false-positives across all created/modified files (including workstation local rules if present).
        audit_files = (
            *v2_modules,
            REPO_ROOT / "scripts" / "lint_public_hygiene.py",
            REPO_ROOT / "scripts" / "ci_verify.py",
            REPO_ROOT / "scripts" / "build_plugin_dist.py",
            REPO_ROOT / ".gitignore",
            REPO_ROOT / ".pre-commit-config.yaml",
            REPO_ROOT / ".pre-commit-hooks.yaml",
            Path(__file__),
        )
        res = scan_files(audit_files, repo_root=REPO_ROOT, check_lf=True, check_kg_boundaries=True)
        self.assertTrue(res["ok"], f"Self-scan reported violations: {res['violations']}")


if __name__ == "__main__":
    unittest.main()
