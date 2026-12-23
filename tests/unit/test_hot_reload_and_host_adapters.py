# SPDX-License-Identifier: Apache-2.0
"""Unit tests for stdio MCP hot-reload supervision, editable drift checks, and host reload adapters."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import omnibus_engine
from omnibus_engine.cli.cmd_integrations import register_integration_commands
from omnibus_engine.mcp.dev_reload import (
    StdioReloadSupervisor,
    check_editable_install_drift,
    reload_host_integration,
)
from omnibus_engine.mcp.server import OmnibusMCPServer


class _CapturingJsonlWriter:
    """Thread-safe binary JSONL writer that lets tests wait cleanly for worker responses."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._buf = bytearray()
        self.messages: list[dict[str, object]] = []

    def write(self, data: bytes) -> int:
        with self._cond:
            self._buf.extend(data)
            while b"\n" in self._buf:
                idx = self._buf.index(b"\n")
                line = bytes(self._buf[:idx]).strip()
                del self._buf[: idx + 1]
                if line:
                    self.messages.append(json.loads(line.decode("utf-8")))
            self._cond.notify_all()
        return len(data)

    def flush(self) -> None:
        return None

    def wait_for_count(self, expected: int, timeout: float = 5.0) -> list[dict[str, object]]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.messages) < expected:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._cond.wait(timeout=remaining)
            return list(self.messages)


class HotReloadAndHostAdaptersTest(unittest.TestCase):
    def test_server_initialize_advertises_list_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = OmnibusMCPServer(data_dir=tmp)
            resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert resp is not None
            caps = resp["result"]["capabilities"]
            self.assertEqual(caps["tools"], {"listChanged": True})
            self.assertEqual(caps["resources"], {"listChanged": True})

    def test_check_editable_install_drift_cases(self) -> None:
        active_src = Path(omnibus_engine.__file__).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Non-repo directory.
            non_repo = check_editable_install_drift(tmp_path)
            self.assertFalse(non_repo["checked"])
            self.assertFalse(non_repo["drifted"])
            self.assertEqual(non_repo["warning"], "")

            # Drifted repo directory containing its own src/omnibus_engine/__init__.py.
            fake_init = tmp_path / "src" / "omnibus_engine" / "__init__.py"
            fake_init.parent.mkdir(parents=True)
            fake_init.write_text("# stub\n", encoding="utf-8", newline="\n")
            drifted = check_editable_install_drift(tmp_path)
            self.assertTrue(drifted["checked"])
            self.assertTrue(drifted["drifted"])
            self.assertTrue(len(drifted["warning"]) > 0)
            self.assertEqual(Path(drifted["active_source"]).resolve(), active_src)

        # Aligned repo root derived from active package location.
        aligned_root = active_src.parents[2]
        aligned = check_editable_install_drift(aligned_root)
        self.assertTrue(aligned["checked"])
        self.assertFalse(aligned["drifted"])
        self.assertEqual(aligned["warning"], "")

    def test_reload_host_integration_manual_fallbacks_zero_network(self) -> None:
        non_ag_hosts = ("claude-code", "codex", "cursor", "vscode", "mcp-json")
        with patch("urllib.request.build_opener") as mock_opener:
            for host in non_ag_hosts:
                res = reload_host_integration(host)
                self.assertTrue(res["ok"])
                self.assertFalse(res["reloaded"])
                self.assertEqual(res["status"], "manual_fallback")
                self.assertEqual(res["host"], host)
                self.assertIn("omnibus mcp --watch", res["hint"])

            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("ANTIGRAVITY_LS_ADDRESS", None)
                os.environ.pop("ANTIGRAVITY_CSRF_TOKEN", None)
                ag_res = reload_host_integration("antigravity")
                self.assertTrue(ag_res["ok"])
                self.assertFalse(ag_res["reloaded"])
                self.assertEqual(ag_res["status"], "manual_fallback")
                self.assertEqual(ag_res["host"], "antigravity")

            mock_opener.assert_not_called()

    def test_reload_host_integration_blocks_non_loopback_ssrf(self) -> None:
        bad_addrs = (
            "example.com:42123",
            "169.254.169.254:80",
            "10.0.0.5:42123",
            "user:pass@127.0.0.1:42123",
            "https://127.0.0.1:42123",
            "127.0.0.1:42123/extra",
        )
        with patch("urllib.request.build_opener") as mock_opener:
            for addr in bad_addrs:
                with patch.dict(
                    os.environ,
                    {"ANTIGRAVITY_LS_ADDRESS": addr, "ANTIGRAVITY_CSRF_TOKEN": "tok-test"},
                    clear=False,
                ):
                    res = reload_host_integration("antigravity")
                    self.assertFalse(res["ok"], f"Expected SSRF block for {addr}")
                    self.assertFalse(res["reloaded"])
                    self.assertEqual(res["status"], "blocked_non_loopback")
            mock_opener.assert_not_called()

    def test_reload_host_integration_antigravity_loopback_rpc(self) -> None:
        captured: dict[str, object] = {}

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                captured["path"] = self.path
                captured["csrf"] = self.headers.get("x-codeium-csrf-token")
                captured["body"] = json.loads(raw_body.decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return None

        httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.handle_request, daemon=True)
        thread.start()
        try:
            with patch.dict(
                os.environ,
                {
                    "ANTIGRAVITY_LS_ADDRESS": f"127.0.0.1:{port}",
                    "ANTIGRAVITY_CSRF_TOKEN": "csrf-unit-test-token",
                },
                clear=False,
            ):
                res = reload_host_integration("antigravity", server_name="omnibus_omnibus", timeout=3.0)
            thread.join(timeout=3.0)
        finally:
            httpd.server_close()

        self.assertTrue(res["ok"])
        self.assertTrue(res["reloaded"])
        self.assertEqual(res["status"], "reloaded")
        self.assertEqual(res["host"], "antigravity")
        self.assertEqual(res["server_name"], "omnibus_omnibus")
        self.assertEqual(captured["path"], "/exa.language_server_pb.LanguageServerService/RefreshMcpServers")
        self.assertEqual(captured["csrf"], "csrf-unit-test-token")
        self.assertEqual(captured["body"], {"serverName": "omnibus_omnibus"})

    def test_stdio_reload_supervisor_restarts_replays_and_notifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            watch_dir = tmp_path / "watch"
            watch_dir.mkdir()
            watched_py = watch_dir / "sample_tool.py"
            watched_py.write_text("VALUE = 1\n", encoding="utf-8", newline="\n")

            event_log = tmp_path / "worker_events.jsonl"
            worker_script = tmp_path / "mock_worker.py"
            worker_script.write_text(
                "import json, os, sys\n"
                "log_path = sys.argv[1]\n"
                "for line in sys.stdin:\n"
                "    line = line.strip()\n"
                "    if not line:\n"
                "        continue\n"
                "    msg = json.loads(line)\n"
                "    with open(log_path, 'a', encoding='utf-8', newline='\\n') as fh:\n"
                "        fh.write(json.dumps({'pid': os.getpid(), 'method': msg.get('method')}) + '\\n')\n"
                "    method = msg.get('method')\n"
                "    if method == 'initialize':\n"
                "        resp = {'jsonrpc': '2.0', 'id': msg.get('id'), 'result': {'pid': os.getpid(), 'kind': 'init'}}\n"
                "        sys.stdout.write(json.dumps(resp) + '\\n')\n"
                "        sys.stdout.flush()\n"
                "    elif method == 'ping':\n"
                "        resp = {'jsonrpc': '2.0', 'id': msg.get('id'), 'result': {'pid': os.getpid(), 'kind': 'ping'}}\n"
                "        sys.stdout.write(json.dumps(resp) + '\\n')\n"
                "        sys.stdout.flush()\n",
                encoding="utf-8",
                newline="\n",
            )

            out_writer = _CapturingJsonlWriter()
            supervisor = StdioReloadSupervisor(
                command=[sys.executable, "-u", str(worker_script), str(event_log)],
                watch_dirs=[watch_dir],
                client_in=io.BytesIO(),
                client_out=out_writer,  # type: ignore[arg-type]
            )
            try:
                supervisor.start()
                supervisor.forward_client_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                supervisor.forward_client_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                supervisor.forward_client_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})

                msgs = out_writer.wait_for_count(2, timeout=5.0)
                self.assertEqual(len(msgs), 2)
                first_pid = msgs[0]["result"]["pid"]  # type: ignore[index]
                self.assertEqual(msgs[1]["result"]["pid"], first_pid)  # type: ignore[index]

                # Bump mtime deterministically and trigger reload check.
                old_stat = watched_py.stat()
                watched_py.write_text("VALUE = 2\n", encoding="utf-8", newline="\n")
                os.utime(watched_py, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns + 2_000_000_000))

                self.assertTrue(supervisor.check_for_changes_and_reload())
                self.assertEqual(supervisor.reload_count, 1)

                # Second check without changes must be a no-op.
                self.assertFalse(supervisor.check_for_changes_and_reload())

                msgs = out_writer.wait_for_count(4, timeout=5.0)
                self.assertEqual(
                    [m.get("method") for m in msgs[2:4]],
                    ["notifications/tools/list_changed", "notifications/resources/list_changed"],
                )

                supervisor.forward_client_message({"jsonrpc": "2.0", "id": 3, "method": "ping"})
                msgs = out_writer.wait_for_count(5, timeout=5.0)
                self.assertEqual(len(msgs), 5)
                self.assertEqual(msgs[4]["id"], 3)
                second_pid = msgs[4]["result"]["pid"]  # type: ignore[index]
                self.assertNotEqual(second_pid, first_pid)

                # Confirm cached handshake was replayed to the new worker without leaking a duplicate init reply.
                events = [json.loads(line) for line in event_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                new_worker_methods = [e["method"] for e in events if e["pid"] == second_pid]
                self.assertEqual(new_worker_methods[:3], ["initialize", "notifications/initialized", "ping"])
            finally:
                supervisor.close()

    def test_cli_parser_exposes_watch_and_reload_flags(self) -> None:
        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="cmd", required=True)
        register_integration_commands(sub)

        mcp_args = parser.parse_args(["mcp", "--watch", "--watch-interval", "0.5"])
        self.assertTrue(mcp_args.watch)
        self.assertAlmostEqual(mcp_args.watch_interval, 0.5)

        int_args = parser.parse_args(["integrate", "antigravity", "--reload"])
        self.assertEqual(int_args.host, "antigravity")
        self.assertTrue(int_args.reload)


if __name__ == "__main__":
    unittest.main()
