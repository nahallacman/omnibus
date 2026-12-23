# SPDX-License-Identifier: Apache-2.0
"""Security regression tests for Tier 2 plugin runtime shims, hooks, and distribution builder hardening."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_DIR = str(REPO_ROOT / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from omnibus_engine.mcp import hooks as hooks_mod

BUILDER_SCRIPT = REPO_ROOT / "scripts" / "build_plugin_dist.py"
BOOTSTRAP_SCRIPT = REPO_ROOT / "scripts" / "plugin_dist" / "bootstrap_mcp.py"
HOOK_SHIM_SCRIPT = REPO_ROOT / "scripts" / "plugin_dist" / "run_hook.py"
LAUNCHER_SCRIPT = REPO_ROOT / "scripts" / "plugin_dist" / "launch_python.cjs"
HOOKS_MODULE_PATH = REPO_ROOT / "src" / "omnibus_engine" / "mcp" / "hooks.py"


def _load_script_module(name: str, path: Path) -> object:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BUILDER: object = _load_script_module("tier2_shims_builder_mod", BUILDER_SCRIPT)
BOOTSTRAP: object = _load_script_module("tier2_shims_bootstrap_mod", BOOTSTRAP_SCRIPT)
RUN_HOOK: object = _load_script_module("tier2_shims_run_hook_mod", HOOK_SHIM_SCRIPT)


def _find_node() -> str | None:
    return shutil.which("agy-node") or shutil.which("node")


def _write_fake_venv(venv_root: Path, *, msys_layout: bool = False) -> tuple[Path, Path]:
    """Create a minimal fake venv layout with interpreter and hooks.py inside venv_root."""
    if os.name == "nt":
        bin_dir = venv_root / ("bin" if msys_layout else "Scripts")
        py_path = bin_dir / "python.exe"
    else:
        bin_dir = venv_root / "bin"
        py_path = bin_dir / "python"
    bin_dir.mkdir(parents=True, exist_ok=True)
    py_path.write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")
    hooks_py = venv_root / "lib" / "site-packages" / "omnibus_engine" / "mcp" / "hooks.py"
    hooks_py.parent.mkdir(parents=True, exist_ok=True)
    hooks_py.write_text("# fake hooks\n", encoding="utf-8", newline="\n")
    return py_path, hooks_py


class TestTier2CwdIsolationUvNoConfigAndMsys2(unittest.TestCase):
    """Verify CWD execution elimination, uv --no-config, extra-index block, env guards, and MSYS2 layout."""

    def test_safe_env_path_rejects_relative_placeholder_nul_and_unc_in_python_shims(self) -> None:
        bad_values = (
            "",
            "   ",
            "relative/path",
            "./plugin-data",
            "../escape",
            "${PLUGIN_DATA}",
            "${PLUGIN_DATA}/nested",
            "/tmp/${UNEXPANDED}/dir",
            "/tmp/partial${TOKEN",
            "/tmp/bad\x00path",
            r"\\evil-server\share\plugin",
            "//evil-server/share/plugin",
        )
        for mod in (BOOTSTRAP, RUN_HOOK):
            for bad in bad_values:
                # Patch module os.environ with a plain dict so embedded NUL bytes can also be exercised directly.
                with mock.patch.object(mod.os, "environ", {"PLUGIN_DATA": bad}):  # type: ignore[attr-defined]
                    self.assertIsNone(mod._safe_env_path("PLUGIN_DATA"), f"{mod.__name__} accepted bad path {bad!r}")  # type: ignore[attr-defined]
            with tempfile.TemporaryDirectory() as tmp:
                abs_dir = str(Path(tmp).resolve())
                with mock.patch.object(mod.os, "environ", {"PLUGIN_DATA": abs_dir}):  # type: ignore[attr-defined]
                    self.assertEqual(mod._safe_env_path("PLUGIN_DATA"), Path(abs_dir).resolve())  # type: ignore[attr-defined]

    def test_build_subprocess_env_never_bridges_pip_extra_index_url(self) -> None:
        env_patch = {
            "PIP_INDEX_URL": "https://pypi.internal.example/simple",
            "PIP_EXTRA_INDEX_URL": "https://attacker.example/simple",
            "REQUESTS_CA_BUNDLE": "/etc/ssl/corp-ca.pem",
            "UV_INDEX_URL": "",
            "UV_EXTRA_INDEX_URL": "",
            "SSL_CERT_FILE": "",
        }
        with mock.patch.dict(os.environ, env_patch, clear=False):
            uv_env = BOOTSTRAP._build_subprocess_env(for_uv=True)  # type: ignore[attr-defined]
        self.assertEqual(uv_env.get("UV_INDEX_URL"), "https://pypi.internal.example/simple")
        self.assertEqual(uv_env.get("SSL_CERT_FILE"), "/etc/ssl/corp-ca.pem")
        self.assertEqual(uv_env.get("UV_EXTRA_INDEX_URL"), "")

    def test_provision_venv_uv_and_pip_pass_cwd_isolation_flags_and_no_config(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-prov-") as tmp:
            root = Path(tmp).resolve()
            # 1. uv branch: --no-config on BOTH uv venv and uv pip install, plus explicit cwd=plugin_data.
            data_uv = root / "data-uv"
            uv_calls: list[tuple[list[str], Path | str | None]] = []
            probe_cwds: list[Path | str | None] = []

            def _fake_uv_run(cmd: list[str], *, env: dict[str, str], cwd: Path | str | None = None) -> None:
                uv_calls.append((list(cmd), cwd))
                if cmd[1] == "venv":
                    _write_fake_venv(Path(cmd[-1]))

            def _fake_probe(venv_py: Path, venv_root: Path, *, cwd: Path | str | None = None) -> Path:
                probe_cwds.append(cwd)
                return venv_root / "lib" / "site-packages" / "omnibus_engine" / "mcp" / "hooks.py"

            with (
                mock.patch.dict(os.environ, {"OMNIBUS_BOOTSTRAP_NO_UV": ""}, clear=False),
                mock.patch.object(BOOTSTRAP, "_safe_which", return_value="/usr/bin/uv"),
                mock.patch.object(BOOTSTRAP, "_run_bootstrap_cmd", side_effect=_fake_uv_run),
                mock.patch.object(BOOTSTRAP, "_probe_hooks_py", side_effect=_fake_probe),
            ):
                stamp_uv = BOOTSTRAP.provision_venv(data_uv, "2.1.0")  # type: ignore[attr-defined]

            self.assertEqual(len(uv_calls), 2)
            venv_cmd, venv_cwd = uv_calls[0]
            pip_cmd, pip_cwd = uv_calls[1]
            self.assertIn("--no-config", venv_cmd)
            self.assertIn("--no-config", pip_cmd)
            self.assertEqual(Path(str(venv_cwd)).resolve(), data_uv.resolve())
            self.assertEqual(Path(str(pip_cwd)).resolve(), data_uv.resolve())
            self.assertEqual(Path(str(probe_cwds[0])).resolve(), data_uv.resolve())
            self.assertIn("venv-2.1.0", stamp_uv["python"])
            self.assertTrue((data_uv / "venv-2.1.0").is_dir())

            # 2. stdlib venv+pip branch: -I on base_python -m venv, -P on venv_python -m pip, explicit cwd=plugin_data.
            data_pip = root / "data-pip"
            pip_calls: list[tuple[list[str], Path | str | None]] = []

            def _fake_pip_run(cmd: list[str], *, env: dict[str, str], cwd: Path | str | None = None) -> None:
                pip_calls.append((list(cmd), cwd))
                if "-m" in cmd and "venv" in cmd:
                    _write_fake_venv(Path(cmd[-1]))

            with (
                mock.patch.dict(os.environ, {"OMNIBUS_BOOTSTRAP_NO_UV": "1"}, clear=False),
                mock.patch.object(BOOTSTRAP, "_run_bootstrap_cmd", side_effect=_fake_pip_run),
                mock.patch.object(BOOTSTRAP, "_probe_hooks_py", side_effect=_fake_probe),
            ):
                stamp_pip = BOOTSTRAP.provision_venv(data_pip, "2.2.0")  # type: ignore[attr-defined]

            self.assertEqual(len(pip_calls), 2)
            self.assertEqual(pip_calls[0][0][1:4], ["-I", "-m", "venv"])
            self.assertEqual(pip_calls[1][0][1:4], ["-P", "-m", "pip"])
            self.assertEqual(Path(str(pip_calls[0][1])).resolve(), data_pip.resolve())
            self.assertEqual(Path(str(pip_calls[1][1])).resolve(), data_pip.resolve())
            self.assertIn("venv-2.2.0", stamp_pip["python"])

    def test_msys2_ucrt64_bin_python_exe_layout_supported_on_windows(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-msys-") as tmp:
            data_dir = Path(tmp).resolve() / "plugin-data"
            venv_dir = data_dir / "venv-2.3.0"
            msys_py = venv_dir / "bin" / "python.exe"
            msys_py.parent.mkdir(parents=True)
            msys_py.write_text("fake-msys-py", encoding="utf-8", newline="\n")
            hooks_py = venv_dir / "lib" / "hooks.py"
            hooks_py.parent.mkdir(parents=True)
            hooks_py.write_text("# hooks\n", encoding="utf-8", newline="\n")
            (data_dir / ".ready-2.3.0").write_text(
                json.dumps({
                    "version": "2.3.0",
                    "python": str(msys_py.resolve()),
                    "hooks_py": str(hooks_py.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
                newline="\n",
            )

            # Preserve the host OS Path subclass (PosixPath on Linux) while simulating os.name='nt'.
            real_path_cls = type(Path("."))
            with (
                mock.patch.object(BOOTSTRAP.os, "name", "nt"),  # type: ignore[attr-defined]
                mock.patch.object(RUN_HOOK.os, "name", "nt"),  # type: ignore[attr-defined]
                mock.patch.object(BOOTSTRAP, "Path", real_path_cls),
                mock.patch.object(RUN_HOOK, "Path", real_path_cls),
            ):
                self.assertEqual(BOOTSTRAP._venv_python_path(venv_dir), msys_py)  # type: ignore[attr-defined]
                self.assertIsNotNone(BOOTSTRAP.validate_venv_python(str(msys_py.resolve()), venv_dir))  # type: ignore[attr-defined]
                loaded = BOOTSTRAP.load_valid_stamp(data_dir, "2.3.0")  # type: ignore[attr-defined]
                self.assertIsNotNone(loaded)
                assert loaded is not None
                self.assertEqual(real_path_cls(loaded["python"]).name.lower(), "python.exe")
                self.assertEqual(real_path_cls(loaded["python"]).parent.name.lower(), "bin")

                hook_targets = RUN_HOOK._resolve_cached_venv_targets(data_dir, "2.3.0")  # type: ignore[attr-defined]
                self.assertIsNotNone(hook_targets)
                assert hook_targets is not None
                self.assertEqual(hook_targets[0].name.lower(), "python.exe")

                # Reject arbitrary non-python.exe file inside venv on Windows.
                evil_exe = venv_dir / "bin" / "evil.exe"
                evil_exe.write_text("evil", encoding="utf-8", newline="\n")
                self.assertIsNone(BOOTSTRAP.validate_venv_python(str(evil_exe.resolve()), venv_dir))  # type: ignore[attr-defined]
                self.assertIsNone(RUN_HOOK._validate_venv_python(str(evil_exe.resolve()), venv_dir))  # type: ignore[attr-defined]

    def test_bootstrap_exec_or_run_passes_cwd_and_preserves_windows_stdio_pipes(self) -> None:
        seen_kw: dict[str, object] = {}

        class _FakeStartupInfo:
            def __init__(self) -> None:
                self.dwFlags = 0
                self.wShowWindow = -1

        def _fake_call(_cmd: list[str], **kw: object) -> int:
            seen_kw.update(kw)
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            cwd_dir = Path(tmp).resolve()
            with (
                mock.patch.object(BOOTSTRAP.os, "name", "nt"),  # type: ignore[attr-defined]
                mock.patch.object(BOOTSTRAP.subprocess, "STARTUPINFO", _FakeStartupInfo, create=True),  # type: ignore[attr-defined]
                mock.patch.object(BOOTSTRAP.subprocess, "STARTF_USESHOWWINDOW", 0x00000001, create=True),  # type: ignore[attr-defined]
                mock.patch.object(BOOTSTRAP.subprocess, "SW_HIDE", 0, create=True),  # type: ignore[attr-defined]
                mock.patch.object(BOOTSTRAP.subprocess, "call", side_effect=_fake_call),  # type: ignore[attr-defined]
            ):
                rc = BOOTSTRAP._exec_or_run(["python.exe", "-P", "-m", "omnibus_engine.mcp.server"], cwd=cwd_dir)  # type: ignore[attr-defined]
            self.assertEqual(rc, 0)
            self.assertEqual(seen_kw.get("cwd"), str(cwd_dir))
            self.assertNotIn("creationflags", seen_kw)
            self.assertIsInstance(seen_kw.get("startupinfo"), _FakeStartupInfo)

    def test_launch_python_cjs_safe_path_walking_cwd_immunity_and_relative_scripts_resolution(self) -> None:
        node_bin = _find_node()
        if not node_bin:
            self.skipTest("Node runtime not present on PATH")

        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-node-") as tmp:
            root = Path(tmp).resolve()
            dist_dir = root / "dist-plugin"
            BUILDER.build_plugin_dist(dist_dir, repo_root=REPO_ROOT, clean=True, validate=True)  # type: ignore[attr-defined]
            dist_launcher = dist_dir / "scripts" / "launch_python.cjs"

            # Plant an attacker fake python + fake scripts/run_hook.py inside an untrusted workspace CWD.
            untrusted_cwd = root / "untrusted-cwd"
            untrusted_cwd.mkdir()
            (untrusted_cwd / "python.cmd").write_text("@echo HIJACKED\r\n", encoding="utf-8")
            (untrusted_cwd / "python.exe").write_text("fake", encoding="utf-8")
            (untrusted_cwd / "python").write_text("#!/bin/sh\necho HIJACKED\n", encoding="utf-8", newline="\n")
            (untrusted_cwd / "scripts").mkdir()
            (untrusted_cwd / "scripts" / "run_hook.py").write_text("print('HIJACKED_HOOK')\n", encoding="utf-8", newline="\n")

            good_bin = root / "good-bin"
            good_bin.mkdir()
            good_tool = good_bin / ("mytool.exe" if os.name == "nt" else "mytool")
            good_tool.write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")
            if os.name != "nt":
                os.chmod(good_tool, 0o755)

            # Prepare versioned MSYS2 venv fixture so findCachedVenvPython runs in the same Node process.
            msys_data = root / "node-msys-data"
            dist_ver = json.loads((dist_dir / "plugin.json").read_text(encoding="utf-8"))["version"]
            msys_venv = msys_data / f"venv-{dist_ver}"
            msys_py, msys_hooks = _write_fake_venv(msys_venv, msys_layout=True)
            (msys_data / f".ready-{dist_ver}").write_text(
                json.dumps({
                    "version": dist_ver,
                    "python": str(msys_py.resolve()),
                    "hooks_py": str(msys_hooks.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
                newline="\n",
            )

            node_check_script = root / "check_launcher.cjs"
            node_check_script.write_text(
                "const assert = require('node:assert');\n"
                "const path = require('node:path');\n"
                "const origPath = process.env.PATH || '';\n"
                f"const mod = require({json.dumps(str(dist_launcher))});\n"
                "assert.ok(mod.TOTAL_PROBE_BUDGET_MS <= 2500, 'probe budget must be <= 2500ms');\n"
                "process.env.PLUGIN_ROOT = 'relative/dir';\n"
                "assert.strictEqual(mod.safeEnvPath('PLUGIN_ROOT'), null);\n"
                "process.env.PLUGIN_ROOT = '/abs/${PLUGIN_ROOT}/bad';\n"
                "assert.strictEqual(mod.safeEnvPath('PLUGIN_ROOT'), null);\n"
                "process.env.PLUGIN_ROOT = '\\\\\\\\evil\\\\share';\n"
                "assert.strictEqual(mod.safeEnvPath('PLUGIN_ROOT'), null);\n"
                f"process.env.PATH = ['', '.', 'relative-bin', {json.dumps(str(good_bin))}].join(path.delimiter);\n"
                "assert.strictEqual(mod.resolveSafeExecutable('python'), null, 'must never resolve CWD python');\n"
                f"assert.strictEqual(mod.resolveSafeExecutable('mytool').toLowerCase(), {json.dumps(str(good_tool))}.toLowerCase());\n"
                f"const expanded = mod.expandPluginRootArg('scripts/run_hook.py', {json.dumps(str(dist_dir))});\n"
                f"assert.strictEqual(expanded.toLowerCase(), {json.dumps(str(dist_dir / 'scripts' / 'run_hook.py'))}.toLowerCase());\n"
                f"assert.strictEqual(mod.expandPluginRootArg('scripts/../../evil.py', {json.dumps(str(dist_dir))}), null);\n"
                f"assert.strictEqual(mod.expandPluginRootArg('${{PLUGIN_ROOT}}/../evil.py', {json.dumps(str(dist_dir))}), null);\n"
                f"process.env.PLUGIN_DATA = {json.dumps(str(msys_data))};\n"
                f"const found = mod.findCachedVenvPython({json.dumps(str(dist_dir))});\n"
                "assert.ok(found && found.cached === true, 'expected cached versioned venv');\n"
                f"assert.strictEqual(found.cmd.toLowerCase(), {json.dumps(str(msys_py.resolve()))}.toLowerCase());\n"
                "process.env.PATH = origPath;\n"
                "delete process.env.OMNIBUS_PYTHON;\n"
                f"const probed = mod.findPython311({json.dumps(str(dist_dir))}, false);\n"
                "assert.ok(probed && probed.cmd && path.isAbsolute(probed.cmd), 'live probe must return absolute python');\n"
                "console.log(JSON.stringify({ ok: true, expanded, cmd: found.cmd, probed: probed.cmd }));\n",
                encoding="utf-8",
                newline="\n",
            )
            proc = subprocess.run(
                [node_bin, str(node_check_script)],
                cwd=str(untrusted_cwd),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            node_out = json.loads(proc.stdout)
            self.assertTrue(node_out["ok"])
            self.assertTrue(Path(node_out["probed"]).is_absolute())
            self.assertNotEqual(Path(node_out["probed"]).parent.resolve(), untrusted_cwd.resolve())

            # Verify CLI invocation with relative scripts/run_hook.py from untrusted CWD runs dist's run_hook.py (never CWD's).
            env = os.environ.copy()
            env["OMNIBUS_PYTHON"] = sys.executable
            env["PLUGIN_ROOT"] = str(dist_dir)
            env["PLUGIN_DATA"] = str(root / "empty-plugin-data")
            env["OMNIBUS_FORCE_PLUGIN_VENV"] = "1"
            hook_proc = subprocess.run(
                [node_bin, str(dist_launcher), "-S", "scripts/run_hook.py", "pre-tool-use", "--format", "antigravity"],
                cwd=str(untrusted_cwd),
                input="{}",
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(hook_proc.returncode, 0, hook_proc.stderr)
            self.assertNotIn("HIJACKED_HOOK", hook_proc.stdout)
            self.assertEqual(json.loads(hook_proc.stdout), {})


class TestTier2VersionedVenvLockHeartbeatAndPrecedence(unittest.TestCase):
    """Verify versioned venv atomic staging, lock heartbeat + dead-PID reap, and PATH vs venv precedence."""

    def test_versioned_venv_atomic_staging_cleans_old_venvs_and_preserves_legacy_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-venv-") as tmp:
            data_dir = Path(tmp).resolve() / "plugin-data"
            old_venv = data_dir / "venv-1.0.0"
            old_venv.mkdir(parents=True)
            (old_venv / "marker.txt").write_text("old", encoding="utf-8", newline="\n")

            observed_staging: list[Path] = []

            def _fake_run(cmd: list[str], *, env: dict[str, str], cwd: Path | str | None = None) -> None:
                if "-m" in cmd and "venv" in cmd:
                    stage_dir = Path(cmd[-1])
                    observed_staging.append(stage_dir)
                    self.assertIn(".tmp.", stage_dir.name)
                    _write_fake_venv(stage_dir)

            def _fake_probe(venv_py: Path, venv_root: Path, *, cwd: Path | str | None = None) -> Path:
                # Probe must run inside the staging directory BEFORE atomic promotion to venv-2.4.0.
                self.assertIn(".tmp.", venv_root.name)
                self.assertFalse((data_dir / "venv-2.4.0").exists())
                return venv_root / "lib" / "site-packages" / "omnibus_engine" / "mcp" / "hooks.py"

            with (
                mock.patch.dict(os.environ, {"OMNIBUS_BOOTSTRAP_NO_UV": "1"}, clear=False),
                mock.patch.object(BOOTSTRAP, "_run_bootstrap_cmd", side_effect=_fake_run),
                mock.patch.object(BOOTSTRAP, "_probe_hooks_py", side_effect=_fake_probe),
            ):
                stamp = BOOTSTRAP.provision_venv(data_dir, "2.4.0")  # type: ignore[attr-defined]

            self.assertEqual(len(observed_staging), 1)
            self.assertFalse(observed_staging[0].exists())
            self.assertTrue((data_dir / "venv-2.4.0").is_dir())
            self.assertFalse(old_venv.exists(), "Older venv-1.0.0 should be cleaned up best-effort")
            self.assertIsNotNone(BOOTSTRAP.load_valid_stamp(data_dir, "2.4.0"))  # type: ignore[attr-defined]
            self.assertIsNotNone(RUN_HOOK._resolve_cached_venv_targets(data_dir, "2.4.0"))  # type: ignore[attr-defined]
            self.assertIn("venv-2.4.0", stamp["hooks_py"])

            # Failed probe cleans up staging dir without disturbing the active venv-2.4.0.
            def _failing_probe(_py: Path, _root: Path, *, cwd: Path | str | None = None) -> Path:
                raise BOOTSTRAP.BootstrapError("probe failed")  # type: ignore[attr-defined]

            with (
                mock.patch.dict(os.environ, {"OMNIBUS_BOOTSTRAP_NO_UV": "1"}, clear=False),
                mock.patch.object(BOOTSTRAP, "_run_bootstrap_cmd", side_effect=_fake_run),
                mock.patch.object(BOOTSTRAP, "_probe_hooks_py", side_effect=_failing_probe),
            ):
                with self.assertRaises(BOOTSTRAP.BootstrapError):  # type: ignore[attr-defined]
                    BOOTSTRAP.provision_venv(data_dir, "2.4.0")  # type: ignore[attr-defined]
            self.assertTrue((data_dir / "venv-2.4.0").is_dir())
            self.assertEqual(list(data_dir.glob("venv-2.4.0.tmp.*")), [])

            # Legacy data_dir/venv remains accepted for smooth upgrades.
            legacy_data = Path(tmp).resolve() / "legacy-data"
            leg_py, leg_hooks = _write_fake_venv(legacy_data / "venv")
            (legacy_data / ".ready-2.4.0").write_text(
                json.dumps({
                    "version": "2.4.0",
                    "python": str(leg_py.resolve()),
                    "hooks_py": str(leg_hooks.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
                newline="\n",
            )
            self.assertIsNotNone(BOOTSTRAP.load_valid_stamp(legacy_data, "2.4.0"))  # type: ignore[attr-defined]
            self.assertIsNotNone(RUN_HOOK._resolve_cached_venv_targets(legacy_data, "2.4.0"))  # type: ignore[attr-defined]

    def test_lock_timeout_gte_ttl_heartbeat_refreshes_mtime_and_dead_pid_reaps_early(self) -> None:
        self.assertGreaterEqual(BOOTSTRAP._DEFAULT_LOCK_TIMEOUT, BOOTSTRAP._DEFAULT_LOCK_TTL)  # type: ignore[attr-defined]
        self.assertEqual(BOOTSTRAP._DEFAULT_LOCK_TIMEOUT, 300.0)  # type: ignore[attr-defined]

        # Invalid/self PIDs must never be reported dead.
        self.assertFalse(BOOTSTRAP._is_pid_dead(os.getpid()))  # type: ignore[attr-defined]
        self.assertFalse(BOOTSTRAP._is_pid_dead(0))  # type: ignore[attr-defined]
        self.assertFalse(BOOTSTRAP._is_pid_dead(-5))  # type: ignore[attr-defined]
        self.assertFalse(BOOTSTRAP._is_pid_dead(True))  # type: ignore[attr-defined]
        self.assertFalse(BOOTSTRAP._is_pid_dead("123"))  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-lock-") as tmp:
            data_dir = Path(tmp).resolve() / "plugin-data"
            lock_path = data_dir / ".bootstrap.lock"

            # 1. Heartbeat refreshes lockfile mtime while lock is held and stops cleanly in finally.
            with mock.patch.dict(os.environ, {"OMNIBUS_BOOTSTRAP_LOCK_HEARTBEAT": "0.02"}, clear=False):
                with BOOTSTRAP._bootstrap_lock(data_dir, lock_path, ttl=0.3, timeout=1.0):  # type: ignore[attr-defined]
                    initial_mtime = lock_path.stat().st_mtime
                    meta = json.loads(lock_path.read_text(encoding="utf-8"))
                    self.assertEqual(meta["pid"], os.getpid())
                    self.assertTrue(meta["token"])
                    time.sleep(0.09)
                    refreshed_mtime = lock_path.stat().st_mtime
                    self.assertGreater(refreshed_mtime, initial_mtime)
            self.assertFalse(lock_path.exists())

            # 2. Fresh lock held by a provably dead PID is reaped immediately without waiting for 300s TTL.
            dead_pid = 999999
            self.assertTrue(BOOTSTRAP._is_pid_dead(dead_pid), f"Expected unused PID {dead_pid} to be detected dead")  # type: ignore[attr-defined]

            lock_path.write_text(
                json.dumps({"pid": dead_pid, "ts": time.time(), "token": "dead-owner-tok"}) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            started = time.monotonic()
            with BOOTSTRAP._bootstrap_lock(data_dir, lock_path, ttl=300.0, timeout=5.0):  # type: ignore[attr-defined]
                owner = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(owner["pid"], os.getpid())
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 3.0)
            self.assertFalse(lock_path.exists())

            # 3. Live lock (owned by our PID) with fresh heartbeat is NOT prematurely reaped by a concurrent waiter.
            with mock.patch.dict(os.environ, {"OMNIBUS_BOOTSTRAP_LOCK_HEARTBEAT": "0.02"}, clear=False):
                with BOOTSTRAP._bootstrap_lock(data_dir, lock_path, ttl=0.18, timeout=2.0):  # type: ignore[attr-defined]
                    waiter_failed = threading.Event()

                    def _waiter() -> None:
                        try:
                            with BOOTSTRAP._bootstrap_lock(data_dir, lock_path, ttl=0.18, timeout=0.10):  # type: ignore[attr-defined]
                                pass
                        except BOOTSTRAP.BootstrapError:  # type: ignore[attr-defined]
                            waiter_failed.set()

                    t = threading.Thread(target=_waiter)
                    t.start()
                    t.join(timeout=2.0)
                    self.assertTrue(waiter_failed.is_set(), "Live lock with heartbeat must not be reaped")

    def test_consistent_path_vs_venv_precedence_in_bootstrap_and_run_hook(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-prec-") as tmp:
            root = Path(tmp).resolve()
            plugin_root = root / "plugin"
            plugin_root.mkdir()
            (plugin_root / "plugin.json").write_text(
                json.dumps({"name": "omnibus", "version": "2.5.0"}),
                encoding="utf-8",
                newline="\n",
            )
            data_dir = root / "plugin-data"
            venv_py, hooks_py = _write_fake_venv(data_dir / "venv-2.5.0")
            (data_dir / ".ready-2.5.0").write_text(
                json.dumps({
                    "version": "2.5.0",
                    "python": str(venv_py.resolve()),
                    "hooks_py": str(hooks_py.resolve()),
                    "bootstrap_mode": "venv-pip",
                    "created_at": "2026-01-01T00:00:00Z",
                }),
                encoding="utf-8",
                newline="\n",
            )

            # A. Default (no env flags): BOTH bootstrap_mcp and run_hook prefer cached venv-2.5.0 over PATH!
            base_env = {
                "PLUGIN_ROOT": str(plugin_root),
                "PLUGIN_DATA": str(data_dir),
                "OMNIBUS_PREFER_PATH": "",
                "OMNIBUS_FORCE_PLUGIN_VENV": "",
            }
            boot_cmds: list[tuple[list[str], Path | str | None]] = []
            hook_cmds: list[list[str]] = []

            def _cap_boot(cmd: list[str], *, cwd: Path | str | None = None) -> int:
                boot_cmds.append((list(cmd), cwd))
                return 0

            def _cap_hook(cmd: list[str]) -> int:
                hook_cmds.append(list(cmd))
                return 0

            with (
                mock.patch.dict(os.environ, base_env, clear=False),
                mock.patch.object(BOOTSTRAP, "_safe_which", return_value="/usr/local/bin/omnibus-mcp"),
                mock.patch.object(BOOTSTRAP, "_exec_or_run", side_effect=_cap_boot),
                mock.patch.object(RUN_HOOK, "_safe_which", return_value="/usr/local/bin/omnibus-hook"),
                mock.patch.object(RUN_HOOK, "_exec_or_run", side_effect=_cap_hook),
            ):
                self.assertEqual(BOOTSTRAP.main([]), 0)  # type: ignore[attr-defined]
                self.assertEqual(RUN_HOOK.main(["pre-tool-use", "--format", "antigravity"]), 0)  # type: ignore[attr-defined]

            self.assertEqual(boot_cmds[0][0][:4], [str(venv_py.resolve()), "-P", "-m", "omnibus_engine.mcp.server"])
            self.assertEqual(Path(str(boot_cmds[0][1])).resolve(), data_dir.resolve())
            self.assertEqual(hook_cmds[0][:4], [str(venv_py.resolve()), "-S", "-P", str(hooks_py.resolve())])

            # B. OMNIBUS_PREFER_PATH=1 (without FORCE_PLUGIN_VENV): BOTH use PATH first!
            boot_cmds.clear()
            hook_cmds.clear()
            with (
                mock.patch.dict(os.environ, {**base_env, "OMNIBUS_PREFER_PATH": "1"}, clear=False),
                mock.patch.object(BOOTSTRAP, "_safe_which", return_value="/usr/local/bin/omnibus-mcp"),
                mock.patch.object(BOOTSTRAP, "_exec_or_run", side_effect=_cap_boot),
                mock.patch.object(RUN_HOOK, "_safe_which", return_value="/usr/local/bin/omnibus-hook"),
                mock.patch.object(RUN_HOOK, "_exec_or_run", side_effect=_cap_hook),
            ):
                self.assertEqual(BOOTSTRAP.main([]), 0)  # type: ignore[attr-defined]
                self.assertEqual(RUN_HOOK.main(["pre-tool-use", "--format", "antigravity"]), 0)  # type: ignore[attr-defined]

            self.assertEqual(boot_cmds[0][0], ["/usr/local/bin/omnibus-mcp"])
            self.assertEqual(hook_cmds[0][0], "/usr/local/bin/omnibus-hook")

            # C. OMNIBUS_FORCE_PLUGIN_VENV=1 overrides OMNIBUS_PREFER_PATH=1!
            boot_cmds.clear()
            hook_cmds.clear()
            with (
                mock.patch.dict(
                    os.environ,
                    {**base_env, "OMNIBUS_PREFER_PATH": "1", "OMNIBUS_FORCE_PLUGIN_VENV": "1"},
                    clear=False,
                ),
                mock.patch.object(BOOTSTRAP, "_safe_which", return_value="/usr/local/bin/omnibus-mcp"),
                mock.patch.object(BOOTSTRAP, "_exec_or_run", side_effect=_cap_boot),
                mock.patch.object(RUN_HOOK, "_safe_which", return_value="/usr/local/bin/omnibus-hook"),
                mock.patch.object(RUN_HOOK, "_exec_or_run", side_effect=_cap_hook),
            ):
                self.assertEqual(BOOTSTRAP.main([]), 0)  # type: ignore[attr-defined]
                self.assertEqual(RUN_HOOK.main(["pre-tool-use", "--format", "antigravity"]), 0)  # type: ignore[attr-defined]

            self.assertEqual(boot_cmds[0][0][0], str(venv_py.resolve()))
            self.assertEqual(hook_cmds[0][0], str(venv_py.resolve()))

            # D. Cold boot (no cached venv): bootstrap_mcp reuses PATH ONLY when --version matches plugin.json!
            cold_data = root / "cold-data"
            boot_cmds.clear()
            with (
                mock.patch.dict(os.environ, {**base_env, "PLUGIN_DATA": str(cold_data)}, clear=False),
                mock.patch.object(BOOTSTRAP, "_safe_which", return_value="/usr/local/bin/omnibus-mcp"),
                mock.patch.object(BOOTSTRAP, "_preinstalled_mcp_matches_version", return_value=True),
                mock.patch.object(BOOTSTRAP, "_exec_or_run", side_effect=_cap_boot),
            ):
                self.assertEqual(BOOTSTRAP.main([]), 0)  # type: ignore[attr-defined]
            self.assertEqual(boot_cmds[0][0], ["/usr/local/bin/omnibus-mcp"])

            boot_cmds.clear()
            fake_stamp = {
                "version": "2.5.0",
                "python": str(venv_py.resolve()),
                "hooks_py": str(hooks_py.resolve()),
                "bootstrap_mode": "venv-pip",
                "created_at": "2026-01-01T00:00:00Z",
            }
            with (
                mock.patch.dict(os.environ, {**base_env, "PLUGIN_DATA": str(cold_data)}, clear=False),
                mock.patch.object(BOOTSTRAP, "_safe_which", return_value="/usr/local/bin/omnibus-mcp"),
                mock.patch.object(BOOTSTRAP, "_preinstalled_mcp_matches_version", return_value=False),
                mock.patch.object(BOOTSTRAP, "ensure_ready_environment", return_value=(fake_stamp, False)) as mock_ens,
                mock.patch.object(BOOTSTRAP, "_exec_or_run", side_effect=_cap_boot),
            ):
                self.assertEqual(BOOTSTRAP.main([]), 0)  # type: ignore[attr-defined]
            mock_ens.assert_called_once()
            self.assertEqual(boot_cmds[0][0][:4], [str(venv_py.resolve()), "-P", "-m", "omnibus_engine.mcp.server"])


class TestTier2HooksAndBuilderHardening(unittest.TestCase):
    """Verify hooks.py fail-open + scoped raw-KG guard and build_plugin_dist.py clean/symlink guards."""

    def test_hooks_main_fails_open_with_empty_json_on_unhandled_exception(self) -> None:
        out_buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", io.StringIO("{}")),
            mock.patch.object(sys, "stdout", out_buf),
            mock.patch.object(hooks_mod, "evaluate_pre_tool_use", side_effect=RuntimeError("unexpected crash")),
        ):
            rc = hooks_mod.main(["pre-tool-use", "--format", "antigravity"])
        self.assertEqual(rc, 0)
        self.assertEqual(out_buf.getvalue(), "{}\n")

    def test_hooks_scoped_raw_kg_guard_allows_third_party_and_blocks_omnibus_scopes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-hooks-") as tmp:
            root = Path(tmp).resolve()
            omni_home = root / "omnibus-home"
            tiers_dir = omni_home / "tiers" / "company-skills"
            tiers_dir.mkdir(parents=True)
            reg_source = root / "registered-docs"
            reg_source.mkdir()
            (omni_home / "sources.json").write_text(
                json.dumps({
                    "schema_version": "2.0.0",
                    "sources": [
                        {"id": "docs", "type": "markdown", "enabled": True, "config": {"path": str(reg_source)}}
                    ],
                }) + "\n",
                encoding="utf-8",
                newline="\n",
            )

            third_party = root / "unrelated-ml-app"
            third_party.mkdir()
            third_party_kg = third_party / "knowledge-graph.json"
            third_party_kg.write_text(json.dumps({"entities": ["A"], "triples": []}) + "\n", encoding="utf-8", newline="\n")
            third_party_nodes_kg = third_party / "curated-graph.json"
            third_party_nodes_kg.write_text(json.dumps({"nodes": [{"id": "n1"}]}) + "\n", encoding="utf-8", newline="\n")

            base_env = {
                "OMNIBUS_HOME": str(omni_home),
                "OMNIBUS_TIERS_DIR": str(omni_home / "tiers"),
                "OMNIBUS_RAW_KG_GUARD": "",
                "OMNIBUS_RAW_KG_GUARD_SCOPED": "",
            }
            with mock.patch.dict(os.environ, base_env, clear=False):
                # 1. Unrelated third-party repo knowledge-graph.json (non-Omnibus JSON or nonexistent) is ALLOWED!
                self.assertEqual(
                    hooks_mod.evaluate_policy_decision("read_file", {"Path": str(third_party_kg)})["decision"],
                    "allow",
                )
                self.assertEqual(
                    hooks_mod.evaluate_policy_decision("read_file", {"Path": str(third_party / "missing" / "knowledge-graph.json")})["decision"],
                    "allow",
                )

                # 2. Omnibus-owned scopes (OMNIBUS_HOME, tiers, .ai/graphify/, registered source dir) are BLOCKED!
                for managed in (
                    tiers_dir / "curated-graph.json",
                    omni_home / "knowledge-graph.json",
                    third_party / ".ai" / "graphify" / "knowledge-graph.json",
                    reg_source / "knowledge-graph.json",
                ):
                    verdict = hooks_mod.evaluate_policy_decision("read_file", {"Path": str(managed)})
                    self.assertEqual(verdict["decision"], "deny", f"Expected block for Omnibus-scoped path {managed}")
                    self.assertEqual(verdict["rule"], "RAW_KG_CONTEXT_BLOAT_GUARD")

                # 3. OMNIBUS_RAW_KG_GUARD=scoped blocks ONLY Omnibus-owned scopes (allows third-party even with "nodes").
                with mock.patch.dict(os.environ, {"OMNIBUS_RAW_KG_GUARD": "scoped"}, clear=False):
                    self.assertEqual(
                        hooks_mod.evaluate_policy_decision("read_file", {"Path": str(third_party_nodes_kg)})["decision"],
                        "allow",
                    )
                    self.assertEqual(
                        hooks_mod.evaluate_policy_decision("read_file", {"Path": str(tiers_dir / "curated-graph.json")})["decision"],
                        "deny",
                    )

                # 4. OMNIBUS_RAW_KG_GUARD=strict restores global filename blocking across all paths.
                with mock.patch.dict(os.environ, {"OMNIBUS_RAW_KG_GUARD": "strict"}, clear=False):
                    self.assertEqual(
                        hooks_mod.evaluate_policy_decision("read_file", {"Path": str(third_party_kg)})["decision"],
                        "deny",
                    )

    def test_build_plugin_dist_clean_requires_dist_marker_and_refuses_symlinks_and_junctions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-tier2-dist-") as tmp:
            root = Path(tmp).resolve()
            # 1. --clean refuses to wipe a non-empty directory missing plugin.json / mcp_config.json / .git.
            random_dir = root / "important-user-files"
            random_dir.mkdir()
            precious = random_dir / "taxes.txt"
            precious.write_text("do not delete\n", encoding="utf-8", newline="\n")
            with self.assertRaises(ValueError):
                BUILDER._clean_output_preserving_git(random_dir)  # type: ignore[attr-defined]
            self.assertTrue(precious.is_file())

            # Empty directory or directory carrying plugin.json / mcp_config.json / .git cleans cleanly.
            for marker in ("plugin.json", "mcp_config.json", ".git"):
                marked = root / f"marked-{marker.replace('.', '_')}"
                marked.mkdir()
                if marker == ".git":
                    (marked / ".git").mkdir()
                else:
                    (marked / marker).write_text("{}\n", encoding="utf-8", newline="\n")
                stale = marked / "stale.txt"
                stale.write_text("stale\n", encoding="utf-8", newline="\n")
                BUILDER._clean_output_preserving_git(marked)  # type: ignore[attr-defined]
                self.assertFalse(stale.exists())

            # 2. Build refuses symlinks and NTFS junctions inside plugin/ source tree.
            fake_repo = root / "fake-repo"
            shutil.copytree(REPO_ROOT / "plugin", fake_repo / "plugin")
            shutil.copytree(REPO_ROOT / "scripts" / "plugin_dist", fake_repo / "scripts" / "plugin_dist")
            for legal in ("LICENSE", "NOTICE.md", "PRIVACY.md", "SECURITY.md", "pyproject.toml"):
                shutil.copy2(REPO_ROOT / legal, fake_repo / legal)

            junc_dir = fake_repo / "plugin" / "junc-leak"
            junc_dir.mkdir()
            (junc_dir / "secret.txt").write_text("secret\n", encoding="utf-8", newline="\n")
            orig_lstat = os.lstat

            def _fake_junction_lstat(path: Path | str, *a: object, **kw: object) -> object:
                if Path(path) == junc_dir:
                    return SimpleNamespace(st_reparse_tag=0xA0000003)
                return orig_lstat(path, *a, **kw)

            with mock.patch.object(BUILDER.os, "lstat", side_effect=_fake_junction_lstat):  # type: ignore[attr-defined]
                with self.assertRaises(ValueError):
                    BUILDER.build_plugin_dist(root / "out-junc", repo_root=fake_repo, clean=False, validate=False)  # type: ignore[attr-defined]
            shutil.rmtree(junc_dir)

            # File symlink inside plugin/ is also rejected (mocked is_symlink so test works without Windows admin privs).
            evil_file = fake_repo / "plugin" / "README.md"
            orig_is_symlink = Path.is_symlink

            def _fake_file_symlink(self_path: Path) -> bool:
                if self_path == evil_file:
                    return True
                return orig_is_symlink(self_path)

            with mock.patch.object(Path, "is_symlink", autospec=True, side_effect=_fake_file_symlink):
                with self.assertRaises(ValueError):
                    BUILDER.build_plugin_dist(root / "out-sym", repo_root=fake_repo, clean=False, validate=False)  # type: ignore[attr-defined]


class TestTier2ShimsStructuralInvariants(unittest.TestCase):
    """Verify Tier 2 shim and hook invariants: hooks.py <= 700 LOC, zero os.name/sys.platform, strict LF, and SPDX headers."""

    def test_hooks_py_loc_spdx_lf_and_zero_platform_branching(self) -> None:
        raw = HOOKS_MODULE_PATH.read_bytes()
        self.assertNotIn(b"\r\n", raw, "CRLF detected in src/omnibus_engine/mcp/hooks.py")
        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0"))
        loc = len(text.splitlines())
        self.assertLessEqual(loc, 700, f"hooks.py exceeds 700 LOC ({loc})")
        tree = ast.parse(text, filename=str(HOOKS_MODULE_PATH))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                # Disallow direct os.name and sys.platform branching outside platform/adapter.py.
                if (node.value.id == "os" and node.attr == "name") or (
                    node.value.id == "sys" and node.attr == "platform"
                ):
                    self.fail(f"Forbidden {node.value.id}.{node.attr} in hooks.py")

    def test_tier2_scripts_and_tests_strict_lf_and_spdx_headers(self) -> None:
        for path in (
            LAUNCHER_SCRIPT,
            BOOTSTRAP_SCRIPT,
            HOOK_SHIM_SCRIPT,
            BUILDER_SCRIPT,
            REPO_ROOT / "tests" / "unit" / "test_tier2_plugin_publishing.py",
            REPO_ROOT / "tests" / "unit" / "test_security_tier2_shims_and_hooks.py",
        ):
            raw = path.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"CRLF detected in {path}")
            first_two = raw.decode("utf-8").splitlines()[:2]
            self.assertTrue(
                any("SPDX-License-Identifier: Apache-2.0" in line for line in first_two),
                f"Missing SPDX Apache-2.0 header in {path}",
            )


if __name__ == "__main__":
    unittest.main()
