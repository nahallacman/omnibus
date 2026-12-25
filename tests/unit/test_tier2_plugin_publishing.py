# SPDX-License-Identifier: Apache-2.0
"""Offline unit & behavioral tests for Tier 2 plugin dist builder, shims, and GitHub workflows."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any
import unittest
from unittest import mock
import venv

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILDER_SCRIPT = REPO_ROOT / "scripts" / "build_plugin_dist.py"
BOOTSTRAP_SCRIPT = REPO_ROOT / "scripts" / "plugin_dist" / "bootstrap_mcp.py"
HOOK_SHIM_SCRIPT = REPO_ROOT / "scripts" / "plugin_dist" / "run_hook.py"
HOOKS_MANIFEST_NAME = "hooks" + ".json"
SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
WORKFLOW_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)


def _load_script_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BUILDER = _load_script_module("test_tier2_builder_mod", BUILDER_SCRIPT)
BOOTSTRAP = _load_script_module("test_tier2_bootstrap_mod", BOOTSTRAP_SCRIPT)
RUN_HOOK = _load_script_module("test_tier2_run_hook_mod", HOOK_SHIM_SCRIPT)


def _read_repo_version() -> str:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        primary = venv_dir / "Scripts" / "python.exe"
        if primary.exists():
            return primary
        msys_alt = venv_dir / "bin" / "python.exe"
        return msys_alt if msys_alt.exists() else primary
    py = venv_dir / "bin" / "python"
    return py if py.exists() else (venv_dir / "bin" / "python3")


class TestTier2BuildPluginDist(unittest.TestCase):
    """Verify standalone root-level Tier 2 plugin distribution builder and validator."""

    def test_build_and_validate_into_temp_dir_leaves_source_plugin_untouched(self) -> None:
        plugin_hooks_before = (REPO_ROOT / "plugin" / HOOKS_MANIFEST_NAME).exists()
        with tempfile.TemporaryDirectory(prefix="omnibus-dist-test-") as tmp:
            out_dir = Path(tmp) / "omnibus-plugin"
            res = BUILDER.build_plugin_dist(out_dir, repo_root=REPO_ROOT, clean=True, validate=True)
            self.assertTrue(res["ok"], f"Validation errors: {res.get('validation')}")
            self.assertEqual(res["version"], _read_repo_version())

            for rel in (
                "plugin.json",
                "mcp_config.json",
                HOOKS_MANIFEST_NAME,
                "LICENSE",
                "NOTICE.md",
                "PRIVACY.md",
                "SECURITY.md",
                "README.md",
                "assets/logo.svg",
                "rules/AGENTS.md",
                "agents/omnibus-curator.md",
                "skills/omnibus-kg/SKILL.md",
                "skills/omnibus-obsidian/SKILL.md",
                "scripts/launch_python.cjs",
                "scripts/bootstrap_mcp.py",
                "scripts/run_hook.py",
            ):
                self.assertTrue((out_dir / rel).is_file(), f"Missing expected root dist file: {rel}")

            for excluded in ("hooks.template.json", "marketplace.template.json", "__init__.py"):
                self.assertFalse((out_dir / excluded).exists(), f"Excluded template leaked into dist: {excluded}")

            mcp_cfg = json.loads((out_dir / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertEqual(mcp_cfg["mcpServers"]["omnibus"]["command"], "agy-node")
            self.assertEqual(
                mcp_cfg["mcpServers"]["omnibus"]["args"],
                ["${PLUGIN_ROOT}/scripts/launch_python.cjs", "${PLUGIN_ROOT}/scripts/bootstrap_mcp.py"],
            )

            hooks_cfg = json.loads((out_dir / HOOKS_MANIFEST_NAME).read_text(encoding="utf-8"))
            ss_cmd = hooks_cfg["omnibus-governance"]["SessionStart"][0]["command"]
            self.assertIn("agy-node scripts/launch_python.cjs -S scripts/run_hook.py session-start --format antigravity", ss_cmd)
            pre_matcher = hooks_cfg["omnibus-governance"]["PreToolUse"][0]["matcher"]
            self.assertNotIn("run_command", pre_matcher)
            self.assertIn("read_file", pre_matcher)
            self.assertIn("write_file", pre_matcher)
            post_matcher = hooks_cfg["omnibus-governance"]["PostToolUse"][0]["matcher"]
            self.assertNotIn("run_command", post_matcher)

            # Confirm --launcher python3 mode also validates cleanly with ${PLUGIN_ROOT}.
            py_out = Path(tmp) / "omnibus-plugin-py3"
            py_res = BUILDER.build_plugin_dist(py_out, repo_root=REPO_ROOT, clean=True, launcher="python3", validate=True)
            self.assertTrue(py_res["ok"], f"python3 launcher validation errors: {py_res.get('validation')}")
            py_mcp = json.loads((py_out / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertEqual(py_mcp["mcpServers"]["omnibus"]["command"], "python3")
            self.assertEqual(py_mcp["mcpServers"]["omnibus"]["args"], ["${PLUGIN_ROOT}/scripts/bootstrap_mcp.py"])

            # Confirm tracked plugin/ directory was not modified by building the dist.
            self.assertEqual((REPO_ROOT / "plugin" / HOOKS_MANIFEST_NAME).exists(), plugin_hooks_before)

    def test_clean_preserves_dot_git_and_purges_stale_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-dist-clean-") as tmp:
            out_dir = Path(tmp) / "omnibus-plugin"
            git_dir = out_dir / ".git"
            git_dir.mkdir(parents=True)
            (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (out_dir / "stale-legacy.txt").write_text("old", encoding="utf-8")

            res = BUILDER.build_plugin_dist(out_dir, repo_root=REPO_ROOT, clean=True, validate=True)
            self.assertTrue(res["ok"])
            self.assertTrue((git_dir / "HEAD").is_file())
            self.assertFalse((out_dir / "stale-legacy.txt").exists())

    def test_refuses_to_write_into_protected_source_paths(self) -> None:
        for protected in (
            REPO_ROOT,
            REPO_ROOT / "plugin",
            REPO_ROOT / "src" / "omnibus_engine" / "plugin_bundle",
        ):
            with self.assertRaises(ValueError):
                BUILDER.build_plugin_dist(protected, repo_root=REPO_ROOT, clean=False, validate=False)

    def test_validate_rejects_version_drift_hardcoded_paths_crlf_and_opsec_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-dist-neg-") as tmp:
            out_dir = Path(tmp) / "omnibus-plugin"
            res = BUILDER.build_plugin_dist(out_dir, repo_root=REPO_ROOT, clean=True, validate=True)
            self.assertTrue(res["ok"])

            # 1. Version mismatch fails closed.
            bad_ver = BUILDER.validate_plugin_dist(out_dir, expected_version="9.9.9")
            self.assertFalse(bad_ver["ok"])
            self.assertTrue(any("version" in err for err in bad_ver["errors"]))

            # 2. Hardcoded machine path in mcp_config.json fails closed.
            mcp_path = out_dir / "mcp_config.json"
            original_mcp = mcp_path.read_text(encoding="utf-8")
            mcp_path.write_text(
                json.dumps({
                    "mcpServers": {
                        "omnibus": {
                            "command": "/Users/alice/python3",
                            "args": ["${PLUGIN_ROOT}/scripts/bootstrap_mcp.py"],
                        }
                    }
                }),
                encoding="utf-8",
            )
            bad_mcp = BUILDER.validate_plugin_dist(out_dir)
            self.assertFalse(bad_mcp["ok"])
            self.assertTrue(any("machine-specific" in err for err in bad_mcp["errors"]))
            mcp_path.write_text(original_mcp, encoding="utf-8", newline="\n")

            # 2b. Re-introducing run_command into public Tier 2 PreToolUse matcher fails closed.
            hooks_path = out_dir / HOOKS_MANIFEST_NAME
            original_hooks = hooks_path.read_text(encoding="utf-8")
            tampered_hooks = json.loads(original_hooks)
            tampered_hooks["omnibus-governance"]["PreToolUse"][0]["matcher"] = "^(read_file|run_command)$"
            hooks_path.write_text(json.dumps(tampered_hooks, indent=2) + "\n", encoding="utf-8")
            bad_hooks = BUILDER.validate_plugin_dist(out_dir)
            self.assertFalse(bad_hooks["ok"])
            self.assertTrue(any("run_command" in err for err in bad_hooks["errors"]))
            hooks_path.write_text(original_hooks, encoding="utf-8", newline="\n")

            # 3. CRLF endings and generic built-in OPSEC leaks fail closed.
            readme_path = out_dir / "README.md"
            original_readme = readme_path.read_bytes()
            canary_ip = "19" + "2.16" + "8.1.50"
            canary_pat = "glp" + "at-" + ("x" * 22)
            readme_path.write_bytes(f"Leak: {canary_ip} token={canary_pat}\r\n".encode("utf-8"))
            bad_readme = BUILDER.validate_plugin_dist(out_dir, include_default_local_rules=False)
            self.assertFalse(bad_readme["ok"])
            self.assertTrue(any("CRLF" in err for err in bad_readme["errors"]))
            self.assertTrue(any("private_lan_ip" in err for err in bad_readme["errors"]))
            self.assertTrue(any("gitlab_pat" in err for err in bad_readme["errors"]))

            # 3b. Pluggable synthetic local-rules custom domain fails closed when supplied via rules_files.
            rules_path = Path(tmp) / "custom-rules.json"
            rules_path.write_text(
                json.dumps({
                    "schema_version": "1",
                    "rules": [
                        {
                            "id": "synthetic_corp_domain",
                            "pattern": r"(?i)\b(?:[a-z0-9-]+\.)?corp-secret\.invalid\b",
                            "targets": ["path", "content"],
                        }
                    ],
                }) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            readme_path.write_bytes(b"Endpoint: https://git.corp-secret.invalid\n")
            self.assertTrue(BUILDER.validate_plugin_dist(out_dir, include_default_local_rules=False)["ok"])
            bad_custom = BUILDER.validate_plugin_dist(
                out_dir,
                rules_files=[rules_path],
                include_default_local_rules=False,
            )
            self.assertFalse(bad_custom["ok"])
            self.assertTrue(any("synthetic_corp_domain" in err for err in bad_custom["errors"]))
            readme_path.write_bytes(original_readme)

            # 3c. Forbidden local hygiene rules file inside dist fails closed.
            planted = out_dir / ".omnibus-hygiene.local.json"
            planted.write_text('{"schema_version": "1", "rules": []}\n', encoding="utf-8", newline="\n")
            bad_planted = BUILDER.validate_plugin_dist(out_dir, include_default_local_rules=False)
            self.assertFalse(bad_planted["ok"])
            self.assertTrue(any("forbidden_local_rules_file" in err for err in bad_planted["errors"]))
            planted.unlink()

    def test_cli_supports_validate_clean_json_and_validate_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-dist-cli-") as tmp:
            out_dir = Path(tmp) / "omnibus-plugin"
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = BUILDER.main(["--output", str(out_dir), "--validate", "--clean", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])

            buf_val = io.StringIO()
            with mock.patch("sys.stdout", buf_val):
                rc_val = BUILDER.main(["--output", str(out_dir), "--validate-only"])
            self.assertEqual(rc_val, 0)
            val_payload = json.loads(buf_val.getvalue())
            self.assertTrue(val_payload["ok"])

    def test_release_version_sync_check_stays_clean(self) -> None:
        sync_mod = _load_script_module("test_tier2_sync_release_mod", REPO_ROOT / "scripts" / "sync_release_version.py")
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = sync_mod.main(["--check", "--repo-root", str(REPO_ROOT)])
        self.assertEqual(rc, 0, buf.getvalue())
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["drifted"], [])


class TestTier2BootstrapMcpShim(unittest.TestCase):
    """Verify Tier 2 MCP bootstrapper status, offline guards, lock recovery, and confinement."""

    def test_status_is_read_only_and_reports_unready_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-boot-status-") as tmp:
            dist_dir = Path(tmp) / "plugin"
            data_dir = Path(tmp) / "plugin-data"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)

            env = os.environ.copy()
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(data_dir)
            proc = subprocess.run(
                [sys.executable, str(dist_dir / "scripts" / "bootstrap_mcp.py"), "--status"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ready"])
            self.assertEqual(payload["version"], _read_repo_version())
            # --status must never create or mutate $PLUGIN_DATA.
            self.assertFalse(data_dir.exists())

    def test_offline_without_sources_fails_actionably_on_stderr_with_pristine_stdout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-boot-offline-") as tmp:
            dist_dir = Path(tmp) / "plugin"
            data_dir = Path(tmp) / "plugin-data"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)

            env = {
                key: val
                for key, val in os.environ.items()
                if key not in {"OMNIBUS_WHEELHOUSE", "OMNIBUS_SOURCE_PATH", "PIP_FIND_LINKS"}
            }
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(data_dir)
            env["OMNIBUS_OFFLINE"] = "1"
            env["OMNIBUS_FORCE_PLUGIN_VENV"] = "1"
            proc = subprocess.run(
                [sys.executable, str(dist_dir / "scripts" / "bootstrap_mcp.py"), "--bootstrap-only"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            # Zero bytes on stdout guarantees MCP stdio JSON-RPC stream purity.
            self.assertEqual(proc.stdout, "")
            self.assertIn("OMNIBUS_OFFLINE=1", proc.stderr)

    def test_validate_extras_and_semver_guards(self) -> None:
        self.assertEqual(BOOTSTRAP.validate_extras("meshworks,server"), "meshworks,server")
        self.assertEqual(BOOTSTRAP.validate_extras(""), "")
        for bad in ("meshworks;rm -rf /", "UPPER", "meshworks,,server", "../evil", "pkg@https://example.invalid"):
            with self.assertRaises(BOOTSTRAP.BootstrapError):
                BOOTSTRAP.validate_extras(bad)

        with tempfile.TemporaryDirectory(prefix="omnibus-boot-ver-") as tmp:
            root = Path(tmp)
            (root / "plugin.json").write_text(json.dumps({"name": "omnibus", "version": "../evil"}), encoding="utf-8")
            with self.assertRaises(BOOTSTRAP.BootstrapError):
                BOOTSTRAP.read_plugin_version(root)

    def test_stamp_confinement_and_bootstrap_only_reuse(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-boot-stamp-") as tmp:
            dist_dir = Path(tmp) / "plugin"
            data_dir = Path(tmp) / "plugin-data"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)
            version = _read_repo_version()

            venv_dir = data_dir / "venv"
            fake_bin = venv_dir / ("Scripts" if os.name == "nt" else "bin")
            fake_bin.mkdir(parents=True)
            fake_py = fake_bin / ("python.exe" if os.name == "nt" else "python")
            fake_py.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_hooks = venv_dir / "lib" / "hooks.py"
            fake_hooks.parent.mkdir(parents=True)
            fake_hooks.write_text("# fake hooks\n", encoding="utf-8")

            outside_file = Path(tmp) / "outside.py"
            outside_file.write_text("# outside\n", encoding="utf-8")

            # Valid stamp inside venv_dir passes containment checks.
            stamp_path = data_dir / f".ready-{version}"
            stamp_path.write_text(
                json.dumps({
                    "version": version,
                    "python": str(fake_py.resolve()),
                    "hooks_py": str(fake_hooks.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
            )
            loaded = BOOTSTRAP.load_valid_stamp(data_dir, version)
            self.assertIsNotNone(loaded)

            # --bootstrap-only reuses valid stamp immediately with zero network activity.
            env = os.environ.copy()
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(data_dir)
            proc = subprocess.run(
                [sys.executable, str(dist_dir / "scripts" / "bootstrap_mcp.py"), "--bootstrap-only"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            receipt = json.loads(proc.stdout)
            self.assertTrue(receipt["ready"])
            self.assertTrue(receipt["reused"])

            # Escaped hooks_py outside venv_dir is rejected fail-closed.
            stamp_path.write_text(
                json.dumps({
                    "version": version,
                    "python": str(fake_py.resolve()),
                    "hooks_py": str(outside_file.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
            )
            self.assertIsNone(BOOTSTRAP.load_valid_stamp(data_dir, version))

    def test_bootstrap_lock_recovers_stale_lock_and_releases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-boot-lock-") as tmp:
            data_dir = Path(tmp) / "plugin-data"
            data_dir.mkdir(parents=True)
            lock_path = data_dir / ".bootstrap.lock"
            lock_path.write_text('{"pid":999999}\n', encoding="utf-8")
            old_ts = time.time() - 60.0
            os.utime(lock_path, (old_ts, old_ts))

            with BOOTSTRAP._bootstrap_lock(data_dir, lock_path, ttl=5.0, timeout=5.0):
                self.assertTrue(lock_path.is_file())
            self.assertFalse(lock_path.exists())


class TestTier2RunHookShim(unittest.TestCase):
    """Verify ultra-fast python -S hook shim cold-boot fail-open, hot-path dispatch, and confinement."""

    def test_cold_boot_warming_fails_open_with_empty_json_under_python_S(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hook-cold-") as tmp:
            dist_dir = Path(tmp) / "plugin"
            data_dir = Path(tmp) / "plugin-data"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)

            env = os.environ.copy()
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(data_dir)
            env["OMNIBUS_FORCE_PLUGIN_VENV"] = "1"
            payload = json.dumps({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "read_file", "args": {"Path": "/tmp/demo/knowledge-graph.json"}},
            })
            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(dist_dir / "scripts" / "run_hook.py"),
                    "pre-tool-use",
                    "--format",
                    "antigravity",
                ],
                input=payload,
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout), {})

    def test_hot_path_cached_venv_runs_real_hooks_and_blocks_raw_kg_read(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-hook-hot-") as tmp:
            dist_dir = Path(tmp) / "plugin"
            data_dir = Path(tmp) / "plugin-data"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)
            version = _read_repo_version()

            # Create a real lightweight stdlib venv (--without-pip, 100% offline) to exercise true OS venv paths/symlinks.
            venv_dir = data_dir / "venv"
            venv.create(venv_dir, with_pip=False, symlinks=(os.name != "nt"))
            venv_py = _venv_python(venv_dir)
            self.assertTrue(venv_py.exists())

            hooks_pkg_dir = venv_dir / "omnibus_hooks_runtime"
            hooks_pkg_dir.mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "hooks.py", hooks_pkg_dir / "hooks.py")
            shutil.copy2(
                REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "delegation_guard.py",
                hooks_pkg_dir / "delegation_guard.py",
            )
            shutil.copy2(
                REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "fast_path_hints.py",
                hooks_pkg_dir / "fast_path_hints.py",
            )

            stamp_path = data_dir / f".ready-{version}"
            stamp_path.write_text(
                json.dumps({
                    "version": version,
                    "python": str(venv_py),
                    "hooks_py": str((hooks_pkg_dir / "hooks.py").resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(data_dir)
            env["OMNIBUS_FORCE_PLUGIN_VENV"] = "1"
            metrics_dir = Path(tmp) / "metrics"
            payload = json.dumps({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "read_file", "args": {"Path": "/tmp/project/.ai/graphify/knowledge-graph.json"}},
            })
            proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(dist_dir / "scripts" / "run_hook.py"),
                    "pre-tool-use",
                    "--format",
                    "antigravity",
                    "--data-dir",
                    str(metrics_dir),
                ],
                input=payload,
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            verdict = json.loads(proc.stdout)
            self.assertEqual(verdict.get("decision"), "deny")
            self.assertIn("omnibus_query", verdict.get("reason", ""))

            # Tampered stamp escaping venv_dir must never execute the external script and must fail open cleanly.
            evil_script = Path(tmp) / "escaped_hook.py"
            evil_script.write_text('print(\'{"decision":"allow","escaped":true}\')\n', encoding="utf-8")
            stamp_path.write_text(
                json.dumps({
                    "version": version,
                    "python": str(venv_py),
                    "hooks_py": str(evil_script.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
            )
            tampered_proc = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(dist_dir / "scripts" / "run_hook.py"),
                    "pre-tool-use",
                    "--format",
                    "antigravity",
                ],
                input=payload,
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(tampered_proc.returncode, 0, tampered_proc.stderr)
            self.assertEqual(json.loads(tampered_proc.stdout), {})

    def test_rejects_blank_data_dir(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-S", str(HOOK_SHIM_SCRIPT), "pre-tool-use", "--data-dir", "   "],
            input="{}",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)


class TestTier2GitHubWorkflowsSecurity(unittest.TestCase):
    """Verify GitHub Actions Tier 2 publishing workflows enforce SHA pins, OIDC, and safe auth."""

    def test_workflows_parse_pin_all_actions_and_enforce_oidc(self) -> None:
        for rel in (
            ".github/workflows/ci.yml",
            ".github/workflows/publish-pypi.yml",
            ".github/workflows/publish-plugin-dist.yml",
        ):
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing workflow {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0"))
            parsed = yaml.safe_load(text)
            self.assertIsInstance(parsed, dict)
            uses_refs = WORKFLOW_USES_RE.findall(text)
            self.assertTrue(uses_refs, f"Expected at least one uses: reference in {rel}")
            for ref in uses_refs:
                if ref.startswith("./.github/workflows/"):
                    self.assertNotIn("..", ref, f"Traversal in local workflow ref in {rel}: {ref}")
                    self.assertTrue((REPO_ROOT / ref[2:]).is_file(), f"Missing local reusable workflow in {rel}: {ref}")
                    continue
                self.assertRegex(ref, SHA_PIN_RE, f"Unpinned action in {rel}: {ref}")

        pypi_text = (REPO_ROOT / ".github/workflows/publish-pypi.yml").read_text(encoding="utf-8")
        pypi_doc = yaml.safe_load(pypi_text)
        publish_job = pypi_doc["jobs"]["publish-pypi"]
        self.assertEqual(publish_job["permissions"], {"id-token": "write"})
        self.assertEqual(publish_job["environment"]["name"], "pypi")
        self.assertIn("!contains(github.ref_name, '-')", str(publish_job.get("if", "")))
        self.assertIn("!contains(github.ref_name, '-')", str(pypi_doc["jobs"]["sync-plugin-dist"].get("if", "")))
        self.assertIn("attestations: true", pypi_text)
        self.assertIn("pip_audit -r", pypi_text)
        self.assertIn("runtime-deps.txt", pypi_text)
        self.assertIn("cyclonedx-py environment /tmp/omnibus-wheel-smoke/venv/bin/python", pypi_text)
        self.assertIn("release-sbom", pypi_text)
        for forbidden_secret in ("PYPI_API_TOKEN", "TWINE_PASSWORD", "TWINE_USERNAME"):
            self.assertNotIn(forbidden_secret, pypi_text)

        dist_text = (REPO_ROOT / ".github/workflows/publish-plugin-dist.yml").read_text(encoding="utf-8")
        self.assertIn("GIT_ASKPASS", dist_text)
        self.assertIn("build_plugin_dist.py", dist_text)
        self.assertIn("pypi.org/pypi/omnibus-engine/", dist_text)
        self.assertNotIn("git tag -f", dist_text)
        self.assertNotIn("https://${PLUGIN_DIST_TOKEN}", dist_text)

    def test_publish_pypi_installs_server_test_deps_with_isolated_smoke_venv(self) -> None:
        pypi_doc = yaml.safe_load((REPO_ROOT / ".github/workflows/publish-pypi.yml").read_text(encoding="utf-8"))
        steps = pypi_doc["jobs"]["build-and-smoke"]["steps"]

        install_idx: int | None = None
        verify_idx: int | None = None
        smoke_step: dict[str, Any] | None = None
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            name = str(step.get("name") or "")
            run_text = str(step.get("run") or "")
            if name == "Install core test dependencies and pinned packaging tools":
                install_idx = idx
            if "scripts/ci_verify.py" in run_text:
                verify_idx = idx
            if name == "Clean-wheel smoke test outside repository checkout":
                smoke_step = step

        self.assertIsNotNone(install_idx, "Missing dependency install step in publish-pypi.yml")
        self.assertIsNotNone(verify_idx, "Missing ci_verify.py step in publish-pypi.yml")
        self.assertIsNotNone(smoke_step, "Missing clean-wheel smoke step in publish-pypi.yml")
        assert install_idx is not None and verify_idx is not None and smoke_step is not None
        self.assertLess(install_idx, verify_idx, "Server test deps must be installed before ci_verify.py")

        install_run = str(steps[install_idx].get("run") or "")
        self.assertIn('"fastapi>=0.115,<1"', install_run)
        self.assertIn('"pydantic>=2.9,<3"', install_run)

        smoke_run = str(smoke_step.get("run") or "")
        self.assertIn("/tmp/omnibus-wheel-smoke/venv", smoke_run)
        self.assertIn('/tmp/omnibus-wheel-smoke/venv/bin/python -m pip install "${WHEEL_PATH}"', smoke_run)
        for line in smoke_run.splitlines():
            if "/tmp/omnibus-wheel-smoke/venv" in line and "pip install" in line:
                self.assertNotIn("fastapi", line.lower())
                self.assertNotIn("pydantic", line.lower())
                self.assertNotIn("[server]", line.lower())
                self.assertNotIn("[full]", line.lower())

    def test_all_unit_tests_calling_create_app_guard_optional_fastapi(self) -> None:
        unit_dir = REPO_ROOT / "tests" / "unit"
        guarded_methods: list[str] = []

        def _is_find_spec_fastapi_call(expr: ast.AST) -> bool:
            return any(
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "find_spec"
                and sub.args
                and isinstance(sub.args[0], ast.Constant)
                and sub.args[0].value == "fastapi"
                for sub in ast.walk(expr)
            )

        def _unguarded_create_app_lines(stmt: ast.AST, *, guarded_scope: bool = False) -> list[int]:
            if isinstance(stmt, ast.If) and _is_find_spec_fastapi_call(stmt.test):
                # Recognize `if find_spec("fastapi") is not None: ... create_app(...)`
                # as well as `if find_spec("fastapi") is None: ... else: create_app(...)`.
                if any(isinstance(op, ast.IsNot) for op in ast.walk(stmt.test)):
                    unguarded = []
                    for sub in stmt.orelse:
                        unguarded.extend(_unguarded_create_app_lines(sub, guarded_scope=guarded_scope))
                    return unguarded
                if any(isinstance(op, ast.Is) for op in ast.walk(stmt.test)):
                    unguarded = []
                    for sub in stmt.body:
                        unguarded.extend(_unguarded_create_app_lines(sub, guarded_scope=guarded_scope))
                    return unguarded
                return []

            if guarded_scope:
                return []

            lines: list[int] = []
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.Call) and (
                    (isinstance(child.func, ast.Name) and child.func.id == "create_app")
                    or (isinstance(child.func, ast.Attribute) and child.func.attr == "create_app")
                ):
                    lines.append(child.lineno)
                lines.extend(_unguarded_create_app_lines(child, guarded_scope=False))
            return lines

        for path in sorted(unit_dir.glob("test_*.py")):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                create_app_lines = [
                    call.lineno
                    for call in ast.walk(node)
                    if isinstance(call, ast.Call)
                    and (
                        (isinstance(call.func, ast.Name) and call.func.id == "create_app")
                        or (isinstance(call.func, ast.Attribute) and call.func.attr == "create_app")
                    )
                ]
                if not create_app_lines:
                    continue

                skip_guard_lines: list[int] = []
                for stmt in node.body:
                    if not isinstance(stmt, ast.If):
                        continue
                    if _is_find_spec_fastapi_call(stmt.test) and any(
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "skipTest"
                        for sub in ast.walk(stmt)
                    ):
                        skip_guard_lines.append(stmt.lineno)

                rel = path.relative_to(REPO_ROOT).as_posix()
                if skip_guard_lines and min(skip_guard_lines) < min(create_app_lines):
                    guarded_methods.append(f"{rel}:{node.name}")
                    continue

                unguarded = []
                for stmt in node.body:
                    unguarded.extend(_unguarded_create_app_lines(stmt, guarded_scope=False))
                self.assertEqual(
                    unguarded,
                    [],
                    f"{rel}:{node.name} invokes create_app() at line(s) {unguarded} without guarding importlib.util.find_spec('fastapi')",
                )
                guarded_methods.append(f"{rel}:{node.name}")

        self.assertGreaterEqual(len(guarded_methods), 6)

        # Simulate core-only environment (fastapi absent) and confirm every guarded FastAPI test skips cleanly.
        from tests.unit.test_industrial_auth_and_security import IndustrialAuthAndSecurityTest
        from tests.unit.test_live_cluster_harvesters_and_api_parity import TestLiveClusterHarvestersAndApiParity
        from tests.unit.test_private_llm_and_central_oidc import TrailingSlashOidcAndCentralModeTests

        orig_find_spec = importlib.util.find_spec

        def _no_fastapi_find_spec(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "fastapi":
                return None
            return orig_find_spec(name, *args, **kwargs)

        with mock.patch("importlib.util.find_spec", side_effect=_no_fastapi_find_spec):
            for case_cls, method_name in (
                (IndustrialAuthAndSecurityTest, "test_fastapi_rbac_clearance_clamping_openapi_auth_and_non_loopback_guard"),
                (TestLiveClusterHarvestersAndApiParity, "test_delegated_headers_and_fastapi_get_ask_scope_live_rts_currencies"),
                (TrailingSlashOidcAndCentralModeTests, "test_fastapi_central_config_lease_slice_and_aead_roundtrip"),
                (TrailingSlashOidcAndCentralModeTests, "test_central_get_slice_merges_live_graph_with_mls_filtering_and_oidc_policy"),
            ):
                case = case_cls(method_name)
                with self.assertRaises(unittest.SkipTest, msg=f"{case_cls.__name__}.{method_name} did not skip"):
                    getattr(case, method_name)()


class TestMarketplaceHardeningInvariants(unittest.TestCase):
    """Verify cross-OS launch_python.cjs, MCP tool annotations, and dynamic MCP App versioning."""

    def test_launch_python_cjs_probe_and_plugin_root_expansion(self) -> None:
        node_bin = shutil.which("node") or shutil.which("agy-node")
        if not node_bin:
            self.skipTest("Node runtime not present on PATH")

        with tempfile.TemporaryDirectory(prefix="omnibus-launcher-test-") as tmp:
            dist_dir = Path(tmp) / "plugin"
            data_dir = Path(tmp) / "plugin-data"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)
            launcher = dist_dir / "scripts" / "launch_python.cjs"

            env = os.environ.copy()
            env["OMNIBUS_PYTHON"] = sys.executable
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(data_dir)

            # 1. --probe-python resolves Python >= 3.11 cleanly.
            probe = subprocess.run([node_bin, str(launcher), "--probe-python"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(probe.returncode, 0, probe.stderr)
            probe_data = json.loads(probe.stdout)
            self.assertTrue(probe_data["ok"])

            # 2. Defensive ${PLUGIN_ROOT} expansion invokes bootstrap_mcp.py --status with pristine stdout.
            status_proc = subprocess.run(
                [node_bin, str(launcher), "${PLUGIN_ROOT}/scripts/bootstrap_mcp.py", "--status"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(status_proc.returncode, 0, status_proc.stderr)
            status_data = json.loads(status_proc.stdout)
            self.assertFalse(status_data["ready"])
            self.assertEqual(status_data["version"], _read_repo_version())

            # 3. Missing args fails with exit 2 and ZERO bytes on stdout.
            bad_proc = subprocess.run([node_bin, str(launcher)], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(bad_proc.returncode, 2)
            self.assertEqual(bad_proc.stdout, "")
            self.assertIn("Usage:", bad_proc.stderr)

    def test_all_mcp_tools_declare_annotations_and_app_ui_injects_runtime_version(self) -> None:
        from omnibus_engine import __version__
        from omnibus_engine.mcp.app_ui import load_app_html
        from omnibus_engine.mcp.server import OmnibusMCPServer

        with tempfile.TemporaryDirectory(prefix="omnibus-mcp-ann-") as tmp:
            srv = OmnibusMCPServer(data_dir=Path(tmp))
            resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            assert resp is not None
            tools = resp["result"]["tools"]
            self.assertEqual(len(tools), 18)
            for tool in tools:
                ann = tool.get("annotations")
                self.assertIsInstance(ann, dict, f"Missing annotations on {tool.get('name')}")
                for key in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                    self.assertIsInstance(ann.get(key), bool, f"{tool.get('name')}.annotations.{key} must be bool")
                serialized_tool = json.dumps(tool).lower()
                self.assertNotIn("jev", serialized_tool, f"Internal jargon leaked in {tool.get('name')} schema")
                self.assertNotIn("graphify", serialized_tool, f"Internal jargon leaked in {tool.get('name')} schema")

        html = load_app_html()
        self.assertNotIn("__OMNIBUS_VERSION__", html)
        self.assertIn(f'version: "{__version__}"', html)
        self.assertIn('data-theme="light"', html)
        self.assertIn("event.source !== window.parent", html)
        self.assertIn('msg.jsonrpc !== "2.0"', html)
        self.assertIn("ui/notifications/size-changed", html)


if __name__ == "__main__":
    unittest.main()
