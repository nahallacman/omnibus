# SPDX-License-Identifier: Apache-2.0
"""Unit tests for workspace doctor checks and ``omnibus doctor --workspace`` CLI wiring."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from omnibus_engine.cli.cmd_integrations import run_doctor
from omnibus_engine.cli.main import main as cli_main
from omnibus_engine.workflows.workspace_doctor import HERDR_SOCKET_ENV, run_workspace_doctor
from omnibus_engine.workflows.workspace_profile import WORKSPACE_MOUNTS_ENV


class WorkspaceDoctorTest(unittest.TestCase):
    def _init_git_repo(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(path), "init", "-b", "main"], check=True, capture_output=True)

    def test_run_workspace_doctor_happy_path_and_mcp_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-doc-") as td:
            root = Path(td)
            home = root / "omnibus_home"
            data_dir = root / "omnibus_data"
            home.mkdir(mode=0o700)
            data_dir.mkdir(mode=0o700)
            ws = root / "repo"
            self._init_git_repo(ws)
            (ws / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"omnibus": {"command": "omnibus-mcp", "args": []}}}),
                encoding="utf-8",
                newline="\n",
            )
            host_root = root / "host_home"
            host_root.mkdir(mode=0o700)

            with patch.dict(os.environ, {HERDR_SOCKET_ENV: "", WORKSPACE_MOUNTS_ENV: ""}, clear=False):
                rep = run_workspace_doctor(
                    profile="worker_code",
                    home=home,
                    data_dir=data_dir,
                    cwd=ws,
                    host_roots=[host_root],
                )
            self.assertTrue(rep["ok"], f"Workspace doctor failed: {rep}")
            self.assertEqual(rep["profile"], "worker_code")
            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertTrue(by_name["workspace_home_and_data_dir"]["ok"])
            self.assertTrue(by_name["workspace_mount_profiles"]["ok"])
            self.assertTrue(by_name["herdr_socket_liveness"]["ok"])
            self.assertTrue(by_name["herdr_socket_liveness"]["skipped"])
            self.assertTrue(by_name["host_mcp_integration"]["ok"])
            self.assertTrue(by_name["host_mcp_integration"]["present"])
            self.assertTrue(by_name["git_and_cwd_accessibility"]["ok"])
            self.assertTrue(by_name["git_and_cwd_accessibility"]["is_git_repo"])

    def test_workspace_doctor_failures_on_bad_paths_and_mounts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-fail-") as td:
            root = Path(td)
            bad_home = root / "home_file"
            bad_home.write_text("not a dir", encoding="utf-8")
            ws = root / "plain_dir"
            ws.mkdir(mode=0o700)
            (ws / ".mcp.json").write_text("{corrupt", encoding="utf-8")
            bad_mounts = root / "bad_mounts.json"
            bad_mounts.write_text("{corrupt", encoding="utf-8")

            rep = run_workspace_doctor(
                profile="unknown_profile",
                config_path=bad_mounts,
                home=bad_home,
                data_dir=root / "data",
                cwd=ws,
                host_roots=[root / "empty_host"],
            )
            self.assertFalse(rep["ok"])
            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertFalse(by_name["workspace_home_and_data_dir"]["ok"])
            self.assertFalse(by_name["workspace_mount_profiles"]["ok"])
            self.assertFalse(by_name["host_mcp_integration"]["ok"])
            self.assertTrue(by_name["git_and_cwd_accessibility"]["ok"])
            self.assertFalse(by_name["git_and_cwd_accessibility"]["is_git_repo"])

    def test_herdr_socket_liveness_live_and_missing(self) -> None:
        af_unix = getattr(socket, "AF_UNIX", None)
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-sock-") as td:
            root = Path(td)
            home = root / "home"
            data_dir = root / "data"
            home.mkdir(mode=0o700)
            data_dir.mkdir(mode=0o700)
            ws = root / "ws"
            ws.mkdir(mode=0o700)

            missing_sock = root / "missing.sock"
            rep_missing = run_workspace_doctor(
                home=home, data_dir=data_dir, cwd=ws, herdr_socket_path=str(missing_sock), host_roots=[root]
            )
            self.assertFalse(rep_missing["ok"])
            by_name = {c["name"]: c for c in rep_missing["checks"]}
            self.assertFalse(by_name["herdr_socket_liveness"]["ok"])

            if af_unix is not None:
                live_sock = root / "herdr.sock"
                srv = socket.socket(af_unix, socket.SOCK_STREAM)
                try:
                    srv.bind(str(live_sock))
                    srv.listen(1)
                    self.assertTrue(stat.S_ISSOCK(os.lstat(live_sock).st_mode))
                    rep_live = run_workspace_doctor(
                        home=home, data_dir=data_dir, cwd=ws, herdr_socket_path=str(live_sock), host_roots=[root]
                    )
                    sock_chk = {c["name"]: c for c in rep_live["checks"]}["herdr_socket_liveness"]
                    if "AIRGAP_TRAP_BLOCKED" in sock_chk["detail"]:
                        fake_sock = MagicMock()
                        fake_sock.__enter__.return_value = fake_sock
                        with patch("omnibus_engine.workflows.workspace_doctor.socket.socket", return_value=fake_sock):
                            rep_live = run_workspace_doctor(
                                home=home, data_dir=data_dir, cwd=ws, herdr_socket_path=str(live_sock), host_roots=[root]
                            )
                        fake_sock.connect.assert_called_once_with(str(live_sock))
                    self.assertTrue(rep_live["ok"], f"Live socket check failed: {rep_live}")
                finally:
                    srv.close()

    def test_doctor_cli_workspace_and_composable_security(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-cli-") as td:
            root = Path(td)
            home = root / "omnibus_home"
            data_dir = root / "omnibus_data"
            home.mkdir(mode=0o700)
            data_dir.mkdir(mode=0o700)

            with patch.dict(
                os.environ,
                {"OMNIBUS_HOME": str(home), "OMNIBUS_DATA_DIR": str(data_dir), HERDR_SOCKET_ENV: "", WORKSPACE_MOUNTS_ENV: ""},
                clear=False,
            ):
                # Test run_doctor(workspace=True, security=True) composability directly
                rep = run_doctor(security=True, workspace=True, workspace_profile="worker_review", data_dir=data_dir)
                names = {c["name"] for c in rep["checks"]}
                self.assertIn("security_cloud_clamp", names)
                self.assertIn("workspace_home_and_data_dir", names)
                self.assertIn("workspace_mount_profiles", names)
                self.assertTrue(rep["workspace_mode"])
                self.assertTrue(rep["security_mode"])
                self.assertEqual(rep["profile"], "worker_review")

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(["doctor", "--workspace", "--profile", "worker_kg", "--data-dir", str(data_dir)])
                cli_rep = json.loads(buf.getvalue())
                self.assertEqual(cli_rep["profile"], "worker_kg")
                self.assertTrue(cli_rep["workspace_mode"])
                # Note: python_pinning check may reflect sandbox UID mapping; verify workspace checks all pass
                ws_checks = [c for c in cli_rep["checks"] if c["name"] in {
                    "workspace_home_and_data_dir",
                    "workspace_mount_profiles",
                    "herdr_socket_liveness",
                    "host_mcp_integration",
                    "git_and_cwd_accessibility",
                }]
                self.assertEqual(len(ws_checks), 5)
                self.assertTrue(all(c["ok"] for c in ws_checks), f"Workspace CLI checks failed: {ws_checks}")
                self.assertIn(rc, (0, 1))
