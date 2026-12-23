# SPDX-License-Identifier: Apache-2.0
"""Harness-agnostic stdio MCP reload supervisor, drift check, and host reload adapters."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import threading
from typing import Any, BinaryIO, Sequence
import urllib.error
from urllib.parse import urlparse
import urllib.request

from omnibus_engine.mcp.framing import MCPProtocolError, _read_message, _write_message

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_MANUAL_FALLBACK_HOSTS: frozenset[str] = frozenset({"claude-code", "codex", "cursor", "vscode", "mcp-json"})
_FALLBACK_HINT = "Use 'omnibus mcp --watch' for harness-agnostic hot reload or reconnect MCP in host settings."
_REFRESH_MCP_PATH = "/exa.language_server_pb.LanguageServerService/RefreshMcpServers"
_MAX_REPLAY_SKIP_MESSAGES = 32


def _default_watch_dirs() -> list[Path]:
    pkg_dir = Path(__file__).resolve().parents[1]
    return [pkg_dir / "mcp", pkg_dir / "workflows"]


def _snapshot_python_mtimes(watch_dirs: Sequence[Path]) -> dict[Path, int]:
    """Return a mapping of resolved .py file paths to st_mtime_ns across watch_dirs."""
    snapshot: dict[Path, int] = {}
    for base in (Path(d) for d in watch_dirs if Path(d).is_dir()):
        for py_file in base.rglob("*.py"):
            if "__pycache__" not in py_file.parts:
                try:
                    snapshot[py_file.resolve()] = py_file.stat().st_mtime_ns
                except OSError:
                    pass
    return snapshot


def _close_quietly(stream: Any) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


def _parse_loopback_addr(raw_addr: str) -> tuple[str | None, str | None]:
    """Validate and normalize a bare loopback HTTP host:port address, blocking SSRF targets."""
    cleaned = raw_addr.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return None, "invalid_address"
    parsed = urlparse(cleaned if "://" in cleaned else f"http://{cleaned}")
    # Allow only bare loopback http://host:port (no userinfo, path, query, or fragment).
    if (
        parsed.scheme.lower() != "http" or parsed.username is not None or parsed.password is not None
        or "@" in parsed.netloc or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
    ):
        return None, "invalid_address"
    host = (parsed.hostname or "").strip().lower()
    if host not in _LOOPBACK_HOSTS:
        return None, host or "empty"
    try:
        port = parsed.port
    except ValueError:
        return None, "invalid_port"
    if port is None or not (1 <= port <= 65535):
        return None, "invalid_port"
    return (f"[{host}]:{port}" if ":" in host else f"{host}:{port}"), None


class StdioReloadSupervisor:
    """Supervise a stdio MCP subprocess, restarting on .py changes and replaying MCP handshake."""

    def __init__(
        self, *, data_dir: Path | str | None = None, command: Sequence[str] | None = None,
        watch_dirs: Sequence[Path | str] | None = None, poll_interval: float = 1.0,
        client_in: BinaryIO | None = None, client_out: BinaryIO | None = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else None
        default_cmd = [sys.executable, "-m", "omnibus_engine.mcp.server"]
        if self.data_dir is not None:
            default_cmd.extend(["--data-dir", str(self.data_dir)])
        self.command = list(command) if command is not None else default_cmd
        self.watch_dirs = [Path(d) for d in (watch_dirs if watch_dirs is not None else _default_watch_dirs())]
        self.poll_interval = max(0.05, float(poll_interval))
        self.client_in: BinaryIO = client_in if client_in is not None else sys.stdin.buffer
        self.client_out: BinaryIO = client_out if client_out is not None else sys.stdout.buffer
        self._out_lock, self._proc_lock, self._stop_event = threading.Lock(), threading.Lock(), threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._generation, self._client_framing, self.reload_count = 0, "jsonl", 0
        self._cached_init: dict[str, Any] | None = None
        self._cached_initialized: dict[str, Any] | None = None
        self._cached_init_id: Any = None
        self._mtimes: dict[Path, int] = {}

    def _emit_to_client(self, payload: dict[str, Any], framing: str | None = None) -> bool:
        with self._out_lock:
            try:
                _write_message(self.client_out, payload, framing or self._client_framing)
                return True
            except (OSError, ValueError):
                self._stop_event.set()
                return False

    def _terminate_proc(self, proc: subprocess.Popen[bytes] | None) -> None:
        if proc is None:
            return
        _close_quietly(proc.stdin)
        if proc.poll() is None:
            for action in (proc.terminate, proc.kill):
                try:
                    action()
                    proc.wait(timeout=2.0)
                    break
                except subprocess.TimeoutExpired:
                    continue
                except OSError:
                    break
        _close_quietly(proc.stdout)

    def _reader_loop(self, proc: subprocess.Popen[bytes], gen: int) -> None:
        while proc.stdout is not None and not self._stop_event.is_set() and gen == self._generation:
            try:
                msg, _ = _read_message(proc.stdout)
            except (MCPProtocolError, OSError, ValueError):
                break
            if msg is None or gen != self._generation or not self._emit_to_client(msg):
                break

    def _spawn_worker_locked(self, *, replay_handshake: bool) -> subprocess.Popen[bytes]:
        self._generation += 1
        gen = self._generation
        proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        if replay_handshake and self._cached_init is not None and proc.stdin is not None and proc.stdout is not None:
            # Replay initialize synchronously before starting the reader thread to swallow its duplicate reply.
            _write_message(proc.stdin, self._cached_init, "jsonl")
            for _ in range(_MAX_REPLAY_SKIP_MESSAGES):
                reply, _ = _read_message(proc.stdout)
                if reply is None:
                    break
                if reply.get("id") == self._cached_init_id and ("result" in reply or "error" in reply):
                    break
                self._emit_to_client(reply)
            if self._cached_initialized is not None:
                _write_message(proc.stdin, self._cached_initialized, "jsonl")
        self._proc = proc
        thread = threading.Thread(target=self._reader_loop, args=(proc, gen), daemon=True)
        self._reader_thread = thread
        thread.start()
        return proc

    def _detach_and_stop_locked(self) -> tuple[subprocess.Popen[bytes] | None, threading.Thread | None]:
        old_proc, old_reader = self._proc, self._reader_thread
        self._generation, self._proc, self._reader_thread = self._generation + 1, None, None
        return old_proc, old_reader

    def start(self) -> None:
        """Snapshot watched Python files and launch the initial MCP worker subprocess."""
        with self._proc_lock:
            if self._proc is None or self._proc.poll() is not None:
                self._mtimes = _snapshot_python_mtimes(self.watch_dirs)
                self._spawn_worker_locked(replay_handshake=False)

    def _join_reader(self, reader: threading.Thread | None) -> None:
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=1.0)

    def _reload_worker(self) -> None:
        with self._proc_lock:
            old_proc, old_reader = self._detach_and_stop_locked()
            self._terminate_proc(old_proc)
            self._join_reader(old_reader)
            self._spawn_worker_locked(replay_handshake=True)
            self.reload_count += 1
        # Emit standard MCP list_changed notifications after the restarted worker has initialized.
        self._emit_to_client({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        self._emit_to_client({"jsonrpc": "2.0", "method": "notifications/resources/list_changed"})

    def check_for_changes_and_reload(self) -> bool:
        """Check watched directories for .py changes; restart worker and notify client when changed."""
        current = _snapshot_python_mtimes(self.watch_dirs)
        if current == self._mtimes:
            return False
        self._mtimes = current
        self._reload_worker()
        return True

    def forward_client_message(self, msg: dict[str, Any], framing: str = "jsonl") -> None:
        """Cache MCP handshake frames and forward a client JSON-RPC message to the active worker."""
        self._client_framing = framing
        method = msg.get("method")
        if method == "initialize":
            self._cached_init, self._cached_init_id = json.loads(json.dumps(msg)), msg.get("id")
        elif method == "notifications/initialized":
            self._cached_initialized = json.loads(json.dumps(msg))
        with self._proc_lock:
            if self._proc is None or self._proc.poll() is not None:
                self._spawn_worker_locked(replay_handshake=method != "initialize")
            if self._proc is not None and self._proc.stdin is not None:
                _write_message(self._proc.stdin, msg, "jsonl")

    def _watch_loop(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            try:
                self.check_for_changes_and_reload()
            except (OSError, MCPProtocolError, ValueError):
                continue

    def close(self) -> None:
        """Stop the watcher loop and terminate the active worker subprocess cleanly."""
        self._stop_event.set()
        with self._proc_lock:
            old_proc, old_reader = self._detach_and_stop_locked()
        self._terminate_proc(old_proc)
        self._join_reader(old_reader)

    def run(self) -> int:
        """Run the supervising stdio proxy loop until client EOF or interrupt."""
        self.start()
        watcher = threading.Thread(target=self._watch_loop, daemon=True)
        watcher.start()
        try:
            while not self._stop_event.is_set():
                try:
                    msg, framing = _read_message(self.client_in)
                except MCPProtocolError as exc:
                    self._emit_to_client({"jsonrpc": "2.0", "id": None, "error": {"code": exc.code, "message": str(exc)}}, exc.framing)
                    if exc.fatal:
                        break
                    continue
                if msg is None:
                    break
                self.forward_client_message(msg, framing=framing)
        except KeyboardInterrupt:
            pass
        finally:
            self.close()
            watcher.join(timeout=1.0)
        return 0


def serve_stdio_watching(*, data_dir: Path | str | None = None, watch_dirs: Sequence[Path | str] | None = None, poll_interval: float = 1.0) -> int:
    """Launch the stdio MCP server behind a hot-reloading supervisor."""
    return StdioReloadSupervisor(data_dir=data_dir, watch_dirs=watch_dirs, poll_interval=poll_interval).run()


def _read_active_package_path() -> str:
    import omnibus_engine
    raw = getattr(omnibus_engine, "__file__", "") or ""
    return str(Path(raw).resolve()) if raw else ""


def check_editable_install_drift(repo_root: Path | None = None) -> dict[str, Any]:
    """Check whether imported omnibus_engine diverges from repo_root/src/omnibus_engine."""
    active_source = _read_active_package_path()
    expected_path = (Path(repo_root) if repo_root is not None else Path.cwd()) / "src" / "omnibus_engine" / "__init__.py"
    if not expected_path.is_file():
        return {"checked": False, "drifted": False, "active_source": active_source, "repo_source": "", "warning": ""}
    repo_source = str(expected_path.resolve())
    drifted = not active_source or Path(active_source) != Path(repo_source)
    warning = f"Editable install drift detected: active package is '{active_source}' but repository source is '{repo_source}'. Run 'pip install -e .' or use 'omnibus mcp --watch'." if drifted else ""
    return {"checked": True, "drifted": drifted, "active_source": active_source, "repo_source": repo_source, "warning": warning}


def reload_host_integration(host: str, *, server_name: str = "omnibus_omnibus", timeout: float = 5.0) -> dict[str, Any]:
    """Trigger a thin host-specific MCP reload RPC when supported, or return a zero-network fallback."""
    norm = str(host or "").strip().lower()
    if norm in _MANUAL_FALLBACK_HOSTS:
        return {"ok": True, "reloaded": False, "status": "manual_fallback", "host": norm, "hint": _FALLBACK_HINT}
    if norm != "antigravity":
        raise ValueError(f"Unsupported host '{host}'.")

    addr, csrf = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip(), os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if not addr or not csrf:
        return {"ok": True, "reloaded": False, "status": "manual_fallback", "host": "antigravity", "hint": "Set ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN to enable live reload, or run 'omnibus mcp --watch'."}
    netloc, err = _parse_loopback_addr(addr)
    if netloc is None:
        return {"ok": False, "reloaded": False, "status": "blocked_non_loopback", "host": "antigravity", "error": f"Refused non-loopback or invalid ANTIGRAVITY_LS_ADDRESS target ({err})."}
    req = urllib.request.Request(
        f"http://{netloc}{_REFRESH_MCP_PATH}", data=json.dumps({"serverName": server_name}).encode("utf-8"),
        method="POST", headers={"Content-Type": "application/json", "x-codeium-csrf-token": csrf},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            _ = resp.read()
    except urllib.error.HTTPError as exc:
        return {"ok": False, "reloaded": False, "status": "http_error", "host": "antigravity", "http_status": exc.code, "error": f"HTTP {exc.code}: {exc.reason}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "reloaded": False, "status": "connection_error", "host": "antigravity", "error": str(exc)}
    return {"ok": True, "reloaded": True, "status": "reloaded", "host": "antigravity", "server_name": server_name}
