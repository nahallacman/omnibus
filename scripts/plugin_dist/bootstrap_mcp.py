#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tier 2 latency-aware MCP runtime bootstrapper with version-pinned venv isolation."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

_PACKAGE_NAME = "omnibus-engine"
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_VERSION_TOKEN_RE = re.compile(r"\b(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b")
_EXTRAS_RE = re.compile(r"^[a-z0-9_,-]+$")
_POSIX_PY_NAME_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$")
_TRUTHY_ENV = frozenset({"1", "true", "yes"})
_DEFAULT_LOCK_TTL = 300.0
_DEFAULT_LOCK_TIMEOUT = _DEFAULT_LOCK_TTL
_LOCK_HEARTBEAT_INTERVAL = 15.0
_HOOKS_PROBE_CODE = "import omnibus_engine.mcp.hooks as h; print(h.__file__)"
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_WIN_STILL_ACTIVE = 259
_WIN_ERROR_INVALID_PARAMETER = 87


class BootstrapError(RuntimeError):
    """Actionable bootstrap failure carrying an explicit process exit code."""

    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def _log(message: str) -> None:
    """Emit diagnostics strictly to stderr so MCP JSON-RPC stdout stays pristine."""
    sys.stderr.write(f"[omnibus-bootstrap] {message}\n")
    sys.stderr.flush()


def _is_env_truthy(name: str) -> bool:
    """Return True when an environment variable is explicitly set to 1/true/yes."""
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV


def _env_positive_float(name: str, default: float) -> float:
    """Parse a positive finite float environment override, falling back to default."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    # Reject NaN, infinity, and non-positive intervals so lock timing remains bounded.
    if not math.isfinite(value) or value <= 0.0:
        return default
    return value


def _safe_env_path(name: str) -> Path | None:
    """Read an absolute local environment path, rejecting empty values, NUL bytes, UNC paths, relative paths, and ${ tokens."""
    raw = os.environ.get(name, "").strip()
    # Reject blanks, NUL bytes, any ${ template placeholder substring, and UNC network paths.
    if not raw or "\x00" in raw or "${" in raw or raw.startswith("\\\\") or raw.startswith("//"):
        return None
    try:
        expanded = Path(raw).expanduser()
        if not expanded.is_absolute():
            return None
        return expanded.resolve()
    except (OSError, ValueError):
        return None


def resolve_plugin_root() -> Path:
    """Resolve the Antigravity plugin root from PLUGIN_ROOT or script ancestry."""
    env_root = _safe_env_path("PLUGIN_ROOT")
    if env_root is not None:
        return env_root
    return Path(__file__).resolve().parents[1]


def resolve_plugin_data() -> Path:
    """Resolve the persistent plugin data directory from PLUGIN_DATA or ~/.omnibus."""
    env_data = _safe_env_path("PLUGIN_DATA")
    if env_data is not None:
        return env_data
    return (Path.home() / ".omnibus" / "plugin-data" / "omnibus").resolve()


def read_plugin_version(plugin_root: Path) -> str:
    """Read and strictly SemVer-validate the pinned version from plugin.json."""
    manifest_path = plugin_root / "plugin.json"
    if not manifest_path.is_file():
        raise BootstrapError(f"Missing plugin manifest: {manifest_path}", exit_code=2)
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BootstrapError(f"Failed to parse plugin manifest {manifest_path}: {exc}", exit_code=2) from exc
    if not isinstance(data, dict):
        raise BootstrapError(f"Plugin manifest root must be a JSON object: {manifest_path}", exit_code=2)
    version = data.get("version")
    # Enforce strict SemVer so ready-stamp names and package pins stay injection-safe.
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise BootstrapError(f"Invalid SemVer 'version' in {manifest_path}: {version!r}", exit_code=2)
    return version


def validate_extras(raw_extras: str) -> str:
    """Validate optional pip extras strictly against lowercase identifier characters."""
    cleaned = raw_extras.strip()
    if not cleaned:
        return ""
    segments = cleaned.split(",")
    # Reject shell metacharacters, URLs, whitespace, path separators, or empty comma tokens.
    if not _EXTRAS_RE.fullmatch(cleaned) or any(not seg for seg in segments):
        raise BootstrapError(
            f"Invalid OMNIBUS_INSTALL_EXTRAS value {raw_extras!r}; expected comma-separated lowercase names matching ^[a-z0-9_,-]+$.",
            exit_code=2,
        )
    return cleaned


def _is_junction_or_symlink(path: Path) -> bool:
    """Return True when path is a symlink or a Windows NTFS directory junction."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(os.path, "isjunction", None)
        if callable(is_junction) and is_junction(str(path)):
            return True
        if os.name == "nt":
            st = os.lstat(path)
            if getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT:
                return True
    except OSError:
        return False
    return False


def _resolve_confined_venv_dir(plugin_data: Path, dir_name: str) -> Path | None:
    """Resolve plugin_data/<dir_name> only when non-symlink/junction and strictly confined inside plugin_data."""
    # Reject empty names, NUL bytes, path separators, and parent traversal tokens.
    if not dir_name or "\x00" in dir_name or "/" in dir_name or "\\" in dir_name or dir_name in (".", ".."):
        return None
    venv_dir = plugin_data / dir_name
    if _is_junction_or_symlink(venv_dir):
        return None
    try:
        base_resolved = plugin_data.resolve()
        venv_resolved = venv_dir.resolve()
    except (OSError, ValueError):
        return None
    # Require venv_resolved to remain strictly confined beneath plugin_data.resolve().
    if venv_resolved == base_resolved or not venv_resolved.is_relative_to(base_resolved):
        return None
    return venv_resolved


def _resolve_confined_venv_root(plugin_data: Path, version: str | None = None) -> Path | None:
    """Resolve versioned plugin_data/venv-<version> or legacy plugin_data/venv strictly inside plugin_data."""
    dir_name = f"venv-{version}" if version else "venv"
    return _resolve_confined_venv_dir(plugin_data, dir_name)


def _candidate_confined_venv_roots(plugin_data: Path, version: str) -> list[Path]:
    """Return existing confined venv roots in priority order (versioned venv-<version> first, then legacy venv)."""
    roots: list[Path] = []
    for dir_name in (f"venv-{version}", "venv"):
        resolved = _resolve_confined_venv_dir(plugin_data, dir_name)
        if resolved is not None and resolved.is_dir():
            roots.append(resolved)
    return roots


def _safe_which(cmd: str) -> str | None:
    """Resolve an executable strictly from absolute PATH directories (never CWD or relative entries)."""
    name = str(cmd or "").strip()
    # Reject empty command names, NUL bytes, or path-separator strings.
    if not name or "\x00" in name or "/" in name or "\\" in name:
        return None
    raw_path = os.environ.get("PATH", "")
    if not raw_path:
        return None
    if os.name == "nt":
        pathext_raw = os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD"
        exts = [ext.strip() for ext in pathext_raw.split(os.pathsep) if ext.strip()]
        lower_name = name.lower()
        if any(lower_name.endswith(ext.lower()) for ext in exts):
            candidate_names = [name]
        else:
            candidate_names = [f"{name}{ext.lower()}" for ext in exts]
    else:
        candidate_names = [name]

    for entry in raw_path.split(os.pathsep):
        cleaned = entry.strip().strip('"')
        # Skip blanks, '.', UNC shares, and any relative or drive-relative PATH entries to prevent CWD hijacking.
        if not cleaned or "\x00" in cleaned or cleaned == "." or cleaned.startswith("\\\\") or cleaned.startswith("//"):
            continue
        try:
            base_dir = Path(cleaned)
            if not base_dir.is_absolute() or not base_dir.is_dir():
                continue
        except (OSError, ValueError):
            continue
        for cand_name in candidate_names:
            cand = base_dir / cand_name
            try:
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
            except (OSError, ValueError):
                continue
    return None


def _venv_python_path(venv_root: Path) -> Path:
    """Locate the platform-appropriate Python executable path inside venv_root (incl. Windows MSYS2/UCRT64)."""
    if os.name == "nt":
        primary = venv_root / "Scripts" / "python.exe"
        if primary.exists():
            return primary
        # Support Windows MSYS2/UCRT64 virtualenvs that place python.exe under bin/.
        msys_alt = venv_root / "bin" / "python.exe"
        return msys_alt if msys_alt.exists() else primary
    primary = venv_root / "bin" / "python"
    if primary.exists():
        return primary
    alt = venv_root / "bin" / "python3"
    return alt if alt.exists() else primary


def _parse_pyvenv_cfg(venv_root: Path) -> tuple[Path | None, Path | None]:
    """Read 'home' and 'executable' metadata from a non-symlink pyvenv.cfg inside venv_root."""
    cfg_path = venv_root / "pyvenv.cfg"
    try:
        # Ensure pyvenv.cfg is a regular, non-symlink file contained strictly inside venv_root.
        if not cfg_path.is_file() or cfg_path.is_symlink() or not cfg_path.resolve().is_relative_to(venv_root):
            return None, None
        text = cfg_path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None, None
    home_dir: Path | None = None
    exe_path: Path | None = None
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key_clean = key.strip().lower()
        val_clean = value.strip()
        if not val_clean or "\x00" in val_clean:
            continue
        if key_clean == "home":
            home_dir = Path(val_clean)
        elif key_clean == "executable":
            exe_path = Path(val_clean)
    return home_dir, exe_path


def _is_trusted_posix_venv_symlink(candidate: Path, venv_root: Path) -> bool:
    """Allow standard POSIX venv interpreter symlinks anchored by pyvenv.cfg while blocking escapes."""
    bin_dir = (venv_root / "bin").resolve()
    # Restrict POSIX symlink allowance to standard python names directly inside venv/bin.
    if candidate.parent.resolve() != bin_dir or not _POSIX_PY_NAME_RE.fullmatch(candidate.name):
        return False
    home_dir, exe_path = _parse_pyvenv_cfg(venv_root)
    if home_dir is None and exe_path is None:
        return False
    try:
        resolved_final = candidate.resolve()
    except OSError:
        return False
    if exe_path is not None:
        try:
            if resolved_final == exe_path.resolve():
                return True
        except OSError:
            pass
    if home_dir is None:
        return False
    try:
        home_resolved = home_dir.resolve()
    except OSError:
        return False
    # Direct match requires the resolved target in home_resolved to have a standard python basename.
    if resolved_final.parent == home_resolved and _POSIX_PY_NAME_RE.fullmatch(resolved_final.name):
        return True
    # Follow chained symlinks inside venv/bin (e.g. python -> python3 -> <home>/python3.11) safely.
    current = candidate
    for _ in range(8):
        if not current.is_symlink():
            break
        try:
            raw_link = Path(os.readlink(current))
            next_path = raw_link if raw_link.is_absolute() else (current.parent / raw_link)
            next_parent = next_path.parent.resolve()
        except OSError:
            return False
        if next_parent == home_resolved:
            try:
                # Require both the link entry and resolved final binary in home_resolved to match python names.
                return (
                    next_path.resolve() == resolved_final
                    and bool(_POSIX_PY_NAME_RE.fullmatch(next_path.name))
                    and bool(_POSIX_PY_NAME_RE.fullmatch(resolved_final.name))
                )
            except OSError:
                return False
        if not next_parent.is_relative_to(venv_root):
            return False
        current = next_path
    return False


def validate_venv_python(raw_python: Any, venv_dir: Path) -> Path | None:
    """Validate that a stamp's python path is a confined Scripts/bin interpreter inside venv_dir."""
    # Reject non-string entries, blanks, and NUL bytes before inspecting the filesystem.
    if not isinstance(raw_python, str) or not raw_python.strip() or "\x00" in raw_python:
        return None
    if _is_junction_or_symlink(venv_dir):
        return None
    # Enforce parent confinement for standard plugin venv directory names (venv or venv-<version>).
    if (venv_dir.name == "venv" or venv_dir.name.startswith("venv-")) and _resolve_confined_venv_dir(
        venv_dir.parent, venv_dir.name
    ) is None:
        return None
    candidate = Path(raw_python.strip())
    # Require an absolute path without parent traversal segments before inspecting the filesystem.
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    try:
        venv_root = venv_dir.resolve()
        parent_resolved = candidate.parent.resolve()
        if not parent_resolved.is_relative_to(venv_root):
            return None
        if not candidate.is_file():
            return None
        if os.name == "nt":
            # Support both standard Windows Scripts/python.exe and MSYS2/UCRT64 bin/python.exe layouts.
            allowed_parents = [
                sub.resolve() for sub in (venv_root / "Scripts", venv_root / "bin") if sub.is_dir()
            ]
            if parent_resolved not in allowed_parents or candidate.name.lower() != "python.exe":
                return None
        else:
            bin_dir = venv_root / "bin"
            # Require POSIX venv interpreters to reside directly inside bin/ with a standard python name.
            if not bin_dir.is_dir() or parent_resolved != bin_dir.resolve() or not _POSIX_PY_NAME_RE.fullmatch(candidate.name):
                return None
        resolved_target = candidate.resolve()
    except (OSError, ValueError):
        return None
    if resolved_target.is_relative_to(venv_root):
        return parent_resolved / candidate.name
    # On POSIX, venv/bin/python legitimately symlinks to the base interpreter declared in pyvenv.cfg.
    if os.name != "nt" and candidate.is_symlink() and _is_trusted_posix_venv_symlink(candidate, venv_root):
        return parent_resolved / candidate.name
    return None


def validate_hooks_py(raw_hooks: Any, venv_dir: Path) -> Path | None:
    """Validate that a stamp's hooks_py path resolves strictly inside venv_dir and exists."""
    # Reject non-string entries, blanks, and NUL-injected strings before filesystem checks.
    if not isinstance(raw_hooks, str) or not raw_hooks.strip() or "\x00" in raw_hooks:
        return None
    if _is_junction_or_symlink(venv_dir):
        return None
    # Enforce parent confinement for standard plugin venv directory names (venv or venv-<version>).
    if (venv_dir.name == "venv" or venv_dir.name.startswith("venv-")) and _resolve_confined_venv_dir(
        venv_dir.parent, venv_dir.name
    ) is None:
        return None
    candidate = Path(raw_hooks.strip())
    # Require an absolute path without parent traversal segments before resolving.
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    try:
        venv_root = venv_dir.resolve()
        resolved = candidate.resolve()
        # Enforce strict containment so hooks_py cannot escape venv_dir via symlinks or traversal.
        if not resolved.is_relative_to(venv_root) or not resolved.is_file():
            return None
    except (OSError, ValueError):
        return None
    return resolved


def load_valid_stamp(plugin_data: Path, version: str) -> dict[str, Any] | None:
    """Load and validate an existing .ready-<version> sentinel against venv-<version> or legacy venv."""
    stamp_path = plugin_data / f".ready-{version}"
    if not stamp_path.is_file():
        return None
    try:
        data = json.loads(stamp_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != version:
        return None
    for venv_root in _candidate_confined_venv_roots(plugin_data, version):
        venv_python = validate_venv_python(data.get("python"), venv_root)
        hooks_py = validate_hooks_py(data.get("hooks_py"), venv_root)
        # Require both venv_python and hooks_py to resolve validly inside the same confined venv_root.
        if venv_python is not None and hooks_py is not None:
            return {
                "version": version,
                "python": str(venv_python),
                "hooks_py": str(hooks_py),
                "bootstrap_mode": str(data.get("bootstrap_mode") or "unknown"),
                "created_at": str(data.get("created_at") or ""),
            }
    return None


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    """Atomically write UTF-8 LF JSON via temp file + fsync + os.replace with Windows retry."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.tmp.{os.getpid()}.{time.time_ns()}"
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(3):
            try:
                os.replace(tmp_path, target)
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.005)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _cleanup_stale_stamps(plugin_data: Path, keep_name: str) -> None:
    """Best-effort cleanup of superseded .ready-* sentinel files after an upgrade."""
    try:
        for entry in plugin_data.iterdir():
            # Remove only older version stamps while preserving the active stamp and unrelated files.
            if entry.is_file() and entry.name.startswith(".ready-") and entry.name != keep_name:
                entry.unlink(missing_ok=True)
    except OSError:
        pass


def _cleanup_stale_venvs(plugin_data: Path, keep_name: str) -> None:
    """Best-effort cleanup of older versioned venv-* directories when not locked by live processes."""
    try:
        for entry in plugin_data.iterdir():
            # Skip active versioned venv, non-venv-* entries, symlinks, and NTFS junctions.
            if (
                not entry.name.startswith("venv-")
                or entry.name == keep_name
                or _is_junction_or_symlink(entry)
                or not entry.is_dir()
            ):
                continue
            try:
                shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                pass
    except OSError:
        pass


def _read_lock_metadata(lock_path: Path) -> dict[str, Any] | None:
    """Read JSON metadata from a non-symlink regular lockfile, returning None on error."""
    try:
        st = os.lstat(lock_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        data = json.loads(lock_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _extract_token_from_meta(meta: dict[str, Any] | None) -> str | None:
    """Extract a non-empty string lock token from parsed lock metadata."""
    if not isinstance(meta, dict):
        return None
    token = meta.get("token")
    return token if isinstance(token, str) and token else None


def _read_lock_token(lock_path: Path) -> str | None:
    """Read the unique owner token from a non-symlink regular lockfile, or None."""
    return _extract_token_from_meta(_read_lock_metadata(lock_path))


def _is_pid_dead(pid: Any) -> bool:
    """Return True only when pid is provably no longer running (falls back to False when uncertain)."""
    # Reject booleans, non-integers, non-positive PIDs, and our own process ID.
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return False
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        except OSError:
            return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.GetExitCodeProcess.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        handle = kernel32.OpenProcess(_WIN_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        if not handle:
            return ctypes.get_last_error() == _WIN_ERROR_INVALID_PARAMETER
        try:
            exit_code = ctypes.c_uint32(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value != _WIN_STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def _reap_stale_lock(lock_path: Path, *, expected_token: str | None, ttl: float) -> bool:
    """Serialize stale-lock reaping with an atomic sidecar lock and re-check (token, age > ttl or dead PID)."""
    reap_lock = lock_path.parent / ".bootstrap.reap.lock"
    reap_token = secrets.token_hex(16)
    try:
        rfd = os.open(str(reap_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        try:
            rst = os.lstat(reap_lock)
            reap_ttl = min(max(ttl, 5.0), 30.0)
            # Clear orphaned or symlinked sidecar reap locks so a crashed reaper cannot wedge bootstrap.
            if stat.S_ISLNK(rst.st_mode) or (time.time() - rst.st_mtime) > reap_ttl:
                reap_lock.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    except OSError:
        return False

    try:
        try:
            payload = (
                json.dumps({"pid": os.getpid(), "ts": time.time(), "token": reap_token}, separators=(",", ":"))
                + "\n"
            )
            os.write(rfd, payload.encode("utf-8"))
        finally:
            os.close(rfd)

        try:
            st = os.lstat(lock_path)
        except FileNotFoundError:
            return True
        if stat.S_ISLNK(st.st_mode) or _is_junction_or_symlink(lock_path):
            lock_path.unlink(missing_ok=True)
            return True
        age = time.time() - st.st_mtime
        meta = _read_lock_metadata(lock_path)
        current_token = _extract_token_from_meta(meta)
        current_pid = meta.get("pid") if isinstance(meta, dict) else None
        pid_dead = _is_pid_dead(current_pid)
        # Re-verify staleness (expired TTL or provably dead owner PID) and owner token under the reap lock.
        if (age > ttl or pid_dead) and current_token == expected_token:
            reason = f"dead PID {current_pid}" if pid_dead else f"{age:.1f}s > {ttl:.0f}s"
            _log(f"Recovering stale bootstrap lock ({reason}): {lock_path}")
            lock_path.unlink(missing_ok=True)
            return True
        return False
    except OSError:
        return False
    finally:
        try:
            if _read_lock_token(reap_lock) == reap_token:
                reap_lock.unlink(missing_ok=True)
        except OSError:
            pass


@contextmanager
def _bootstrap_lock(plugin_data: Path, lock_path: Path, *, ttl: float, timeout: float) -> Iterator[None]:
    """Acquire an atomic cross-platform lockfile with heartbeat refresh, dead-PID recovery, and bounded wait."""
    plugin_data.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    acquired = False
    token = secrets.token_hex(16)
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                stat_result = os.lstat(lock_path)
            except FileNotFoundError:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise BootstrapError(
                        f"Timed out after {timeout:.0f}s waiting for bootstrap lock: {lock_path}",
                        exit_code=1,
                    )
                time.sleep(min(0.05, max(0.01, remaining)))
                continue
            except OSError as exc:
                raise BootstrapError(f"Unable to inspect bootstrap lock {lock_path}: {exc}") from exc

            if stat.S_ISLNK(stat_result.st_mode) or _is_junction_or_symlink(lock_path):
                _log(f"Removing symlinked bootstrap lock: {lock_path}")
                try:
                    lock_path.unlink(missing_ok=True)
                except OSError:
                    pass
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise BootstrapError(
                        f"Timed out after {timeout:.0f}s waiting for bootstrap lock: {lock_path}",
                        exit_code=1,
                    )
                time.sleep(min(0.05, max(0.01, remaining)))
                continue

            age = time.time() - stat_result.st_mtime
            meta = _read_lock_metadata(lock_path)
            observed_token = _extract_token_from_meta(meta)
            observed_pid = meta.get("pid") if isinstance(meta, dict) else None
            if age > ttl or _is_pid_dead(observed_pid):
                if _reap_stale_lock(lock_path, expected_token=observed_token, ttl=ttl) and time.monotonic() < deadline:
                    continue
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise BootstrapError(
                    f"Timed out after {timeout:.0f}s waiting for bootstrap lock: {lock_path}",
                    exit_code=1,
                )
            time.sleep(min(0.25, max(0.05, remaining)))
            continue

        try:
            lock_payload = (
                json.dumps({"pid": os.getpid(), "ts": time.time(), "token": token}, separators=(",", ":"))
                + "\n"
            )
            os.write(fd, lock_payload.encode("utf-8"))
        finally:
            os.close(fd)
        acquired = True
        break

    stop_heartbeat = threading.Event()
    configured_hb = _env_positive_float("OMNIBUS_BOOTSTRAP_LOCK_HEARTBEAT", _LOCK_HEARTBEAT_INTERVAL)
    heartbeat_interval = min(configured_hb, max(0.05, ttl / 3.0))

    def _heartbeat_loop() -> None:
        while not stop_heartbeat.wait(heartbeat_interval):
            try:
                if _read_lock_token(lock_path) != token:
                    break
                os.utime(lock_path, None)
            except OSError:
                break

    heartbeat_thread = threading.Thread(
        target=_heartbeat_loop,
        name="omnibus-bootstrap-lock-heartbeat",
        daemon=True,
    )
    heartbeat_thread.start()

    try:
        yield
    finally:
        stop_heartbeat.set()
        heartbeat_thread.join(timeout=1.0)
        if acquired:
            try:
                # Only unlink the lockfile if it still carries our unique token.
                if _read_lock_token(lock_path) == token:
                    lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def _parse_find_links(raw: str) -> list[str]:
    """Parse PIP_FIND_LINKS while preserving Windows directory paths containing spaces."""
    cleaned = raw.strip()
    if not cleaned:
        return []
    try:
        direct_path = Path(cleaned).expanduser()
        if direct_path.exists():
            return [str(direct_path.resolve())]
    except (OSError, ValueError):
        pass
    try:
        tokens = shlex.split(cleaned, posix=(os.name != "nt"))
    except ValueError:
        tokens = cleaned.split()
    return [tok.strip("\"'") for tok in tokens if tok.strip("\"'")]


def _collect_install_config(version: str) -> dict[str, Any]:
    """Resolve and validate offline flags, local wheelhouse/source paths, and optional extras."""
    offline = _is_env_truthy("OMNIBUS_OFFLINE")
    source_raw = os.environ.get("OMNIBUS_SOURCE_PATH", "").strip()
    wheelhouse_raw = os.environ.get("OMNIBUS_WHEELHOUSE", "").strip()
    pip_find_links_raw = os.environ.get("PIP_FIND_LINKS", "").strip()

    # Fail fast with actionable guidance in offline mode when no local package source is configured.
    if offline and not source_raw and not wheelhouse_raw and not pip_find_links_raw:
        raise BootstrapError(
            "Offline mode (OMNIBUS_OFFLINE=1) requires PIP_FIND_LINKS, "
            "OMNIBUS_WHEELHOUSE, OMNIBUS_SOURCE_PATH, or a preinstalled omnibus-mcp on PATH.",
            exit_code=2,
        )

    extras = validate_extras(os.environ.get("OMNIBUS_INSTALL_EXTRAS", ""))

    source_path: Path | None = None
    if source_raw:
        if "\x00" in source_raw:
            raise BootstrapError("OMNIBUS_SOURCE_PATH must not contain NUL bytes.", exit_code=2)
        candidate = Path(source_raw).expanduser().resolve()
        if not candidate.exists():
            raise BootstrapError(f"OMNIBUS_SOURCE_PATH does not exist: {source_raw}", exit_code=2)
        source_path = candidate

    find_links: list[str] = []
    if wheelhouse_raw:
        if "\x00" in wheelhouse_raw:
            raise BootstrapError("OMNIBUS_WHEELHOUSE must not contain NUL bytes.", exit_code=2)
        wheelhouse_dir = Path(wheelhouse_raw).expanduser().resolve()
        if not wheelhouse_dir.is_dir():
            raise BootstrapError(f"OMNIBUS_WHEELHOUSE directory does not exist: {wheelhouse_raw}", exit_code=2)
        find_links.append(str(wheelhouse_dir))

    if pip_find_links_raw:
        for entry in _parse_find_links(pip_find_links_raw):
            if entry not in find_links:
                find_links.append(entry)

    if source_path is not None:
        install_target = f"{source_path}[{extras}]" if extras else str(source_path)
    else:
        install_target = f"{_PACKAGE_NAME}[{extras}]=={version}" if extras else f"{_PACKAGE_NAME}=={version}"

    return {
        "offline": offline,
        "install_target": install_target,
        "find_links": find_links,
    }


def _build_subprocess_env(*, for_uv: bool) -> dict[str, str]:
    """Prepare child environment preserving corporate primary index, proxy, and CA bundle settings."""
    env = os.environ.copy()
    if for_uv:
        pip_index = env.get("PIP_INDEX_URL", "").strip()
        # Bridge primary PIP_INDEX_URL only; intentionally never bridge PIP_EXTRA_INDEX_URL to avoid index substitution.
        if pip_index and not env.get("UV_INDEX_URL", "").strip():
            env["UV_INDEX_URL"] = pip_index
        requests_ca = env.get("REQUESTS_CA_BUNDLE", "").strip()
        if requests_ca and not env.get("SSL_CERT_FILE", "").strip():
            env["SSL_CERT_FILE"] = requests_ca
    return env


def _run_bootstrap_cmd(cmd: list[str], *, env: dict[str, str], cwd: Path | str | None = None) -> None:
    """Execute a bootstrap subprocess with stdout redirected to stderr, explicit cwd, and stdin detached."""
    run_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if cwd is not None:
        run_kwargs["cwd"] = str(cwd)
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=sys.stderr,
            stderr=sys.stderr,
            env=env,
            check=False,
            **run_kwargs,
        )
    except OSError as exc:
        raise BootstrapError(f"Failed to execute bootstrap command {cmd[0]!r}: {exc}") from exc
    if proc.returncode != 0:
        raise BootstrapError(f"Bootstrap command failed (exit {proc.returncode}): {' '.join(cmd)}")


def _probe_hooks_py(venv_python: Path, venv_root: Path, *, cwd: Path | str | None = None) -> Path:
    """Locate omnibus_engine/mcp/hooks.py inside the freshly provisioned venv and validate containment."""
    run_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    eff_cwd = cwd if cwd is not None else venv_root.parent
    run_kwargs["cwd"] = str(eff_cwd)
    try:
        proc = subprocess.run(
            [str(venv_python), "-E", "-P", "-c", _HOOKS_PROBE_CODE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            check=False,
            **run_kwargs,
        )
    except OSError as exc:
        raise BootstrapError(f"Failed to probe hooks.py using {venv_python}: {exc}") from exc
    if proc.returncode != 0:
        raise BootstrapError(f"Failed to import omnibus_engine.mcp.hooks in venv (exit {proc.returncode}).")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        raise BootstrapError("Venv hooks.py probe produced empty output.")
    hooks_py = validate_hooks_py(lines[-1], venv_root)
    if hooks_py is None:
        raise BootstrapError(f"Probed hooks.py resolved outside venv directory {venv_root}: {lines[-1]!r}")
    return hooks_py


def _resolve_base_interpreter(confined_dir: Path) -> str:
    """Return a Python interpreter outside confined_dir so provisioning/cleanup cannot self-brick."""
    try:
        exe_path = Path(sys.executable)
        exe_resolved = exe_path.resolve()
        exe_parent_resolved = exe_path.parent.resolve()
    except (OSError, ValueError) as exc:
        raise BootstrapError(f"Unable to resolve Python executable {sys.executable!r}: {exc}", exit_code=2) from exc
    if exe_resolved.is_relative_to(confined_dir) or exe_parent_resolved.is_relative_to(confined_dir):
        base_exe = str(getattr(sys, "_base_executable", "") or sys.executable)
        try:
            base_resolved = Path(base_exe).resolve()
        except (OSError, ValueError) as exc:
            raise BootstrapError(f"Unable to resolve base Python interpreter {base_exe!r}: {exc}", exit_code=2) from exc
        if base_resolved.is_relative_to(confined_dir):
            raise BootstrapError(
                f"Refusing to provision inside {confined_dir} while base interpreter still resolves inside it: {base_resolved}",
                exit_code=2,
            )
        return base_exe
    return sys.executable


def _replace_dir_with_retry(src: Path, dst: Path) -> None:
    """Rename a directory atomically with brief retry for transient Windows AV/indexer locks."""
    for attempt in range(3):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == 2:
                raise
            time.sleep(0.01)


def _atomic_swap_directory(staging_dir: Path, target_dir: Path) -> None:
    """Atomically promote staging_dir to target_dir, safely moving any pre-existing target_dir aside first."""
    backup_dir: Path | None = None
    if target_dir.exists():
        if _is_junction_or_symlink(target_dir):
            raise BootstrapError(f"Refusing to replace symlink or junction venv target: {target_dir}", exit_code=2)
        backup_dir = target_dir.parent / f"{target_dir.name}.old.{os.getpid()}.{time.time_ns()}"
        _replace_dir_with_retry(target_dir, backup_dir)
    try:
        _replace_dir_with_retry(staging_dir, target_dir)
    except Exception:
        # Roll back pre-existing venv backup if atomic promotion fails before target_dir is replaced.
        if backup_dir is not None and backup_dir.exists() and not target_dir.exists():
            try:
                _replace_dir_with_retry(backup_dir, target_dir)
            except OSError:
                pass
        raise
    if backup_dir is not None and backup_dir.exists():
        shutil.rmtree(backup_dir, ignore_errors=True)


def provision_venv(plugin_data: Path, version: str) -> dict[str, Any]:
    """Stage version-pinned venv-<version>.tmp.<pid>, verify hooks.py, atomically swap to venv-<version>, and stamp."""
    cfg = _collect_install_config(version)
    plugin_data.mkdir(parents=True, exist_ok=True)
    target_name = f"venv-{version}"
    target_venv = _resolve_confined_venv_dir(plugin_data, target_name)
    if target_venv is None:
        raise BootstrapError(
            f"Refusing to provision {plugin_data / target_name}: path is a symlink/junction or escapes {plugin_data}.",
            exit_code=2,
        )
    staging_name = f"venv-{version}.tmp.{os.getpid()}"
    staging_venv = _resolve_confined_venv_dir(plugin_data, staging_name)
    if staging_venv is None:
        raise BootstrapError(
            f"Refusing to stage {plugin_data / staging_name}: path is a symlink/junction or escapes {plugin_data}.",
            exit_code=2,
        )
    if staging_venv.exists():
        if _is_junction_or_symlink(staging_venv):
            raise BootstrapError(f"Refusing to remove symlink/junction staging path: {staging_venv}", exit_code=2)
        shutil.rmtree(staging_venv)

    base_python = _resolve_base_interpreter(plugin_data.resolve())
    uv_bin = None if _is_env_truthy("OMNIBUS_BOOTSTRAP_NO_UV") else _safe_which("uv")

    try:
        if uv_bin:
            bootstrap_mode = "uv"
            env = _build_subprocess_env(for_uv=True)
            venv_cmd = [uv_bin, "venv", "--no-config", "--python", base_python, str(staging_venv)]
            _log(f"Provisioning plugin venv for v{version} via uv: {target_venv}")
            _run_bootstrap_cmd(venv_cmd, env=env, cwd=plugin_data)
            staged_python = _venv_python_path(staging_venv)
            if validate_venv_python(str(staged_python), staging_venv) is None:
                raise BootstrapError(f"Provisioned uv venv interpreter missing or invalid: {staged_python}")
            install_cmd = [uv_bin, "pip", "install", "--no-config", "--python", str(staged_python)]
            if cfg["offline"]:
                install_cmd.extend(["--offline", "--no-index"])
            for link in cfg["find_links"]:
                install_cmd.extend(["--find-links", link])
            install_cmd.append(cfg["install_target"])
            _run_bootstrap_cmd(install_cmd, env=env, cwd=plugin_data)
        else:
            bootstrap_mode = "venv-pip"
            env = _build_subprocess_env(for_uv=False)
            venv_cmd = [base_python, "-I", "-m", "venv", str(staging_venv)]
            _log(f"Provisioning plugin venv for v{version} via stdlib venv+pip: {target_venv}")
            _run_bootstrap_cmd(venv_cmd, env=env, cwd=plugin_data)
            staged_python = _venv_python_path(staging_venv)
            if validate_venv_python(str(staged_python), staging_venv) is None:
                raise BootstrapError(f"Provisioned venv interpreter missing or invalid: {staged_python}")
            install_cmd = [str(staged_python), "-P", "-m", "pip", "install", "--disable-pip-version-check"]
            if cfg["offline"]:
                install_cmd.append("--no-index")
            for link in cfg["find_links"]:
                install_cmd.extend(["--find-links", link])
            install_cmd.append(cfg["install_target"])
            _run_bootstrap_cmd(install_cmd, env=env, cwd=plugin_data)

        staged_hooks = _probe_hooks_py(staged_python, staging_venv, cwd=plugin_data)
        rel_py = staged_python.relative_to(staging_venv)
        rel_hooks = staged_hooks.relative_to(staging_venv)
        _atomic_swap_directory(staging_venv, target_venv)

        final_python = validate_venv_python(str(target_venv / rel_py), target_venv)
        final_hooks = validate_hooks_py(str(target_venv / rel_hooks), target_venv)
        if final_python is None or final_hooks is None:
            raise BootstrapError(f"Swapped plugin venv failed post-swap containment validation: {target_venv}")
    except Exception:
        if staging_venv.exists() and not _is_junction_or_symlink(staging_venv):
            shutil.rmtree(staging_venv, ignore_errors=True)
        raise

    stamp: dict[str, Any] = {
        "version": version,
        "python": str(final_python),
        "hooks_py": str(final_hooks),
        "bootstrap_mode": bootstrap_mode,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    stamp_path = plugin_data / f".ready-{version}"
    _atomic_write_json(stamp_path, stamp)
    _cleanup_stale_stamps(plugin_data, stamp_path.name)
    _cleanup_stale_venvs(plugin_data, target_venv.name)
    _log(f"Plugin venv ready for v{version} ({bootstrap_mode}).")
    return stamp


def ensure_ready_environment(plugin_root: Path, plugin_data: Path) -> tuple[dict[str, Any], bool]:
    """Ensure the pinned plugin venv and ready stamp exist, using lock-safe double-checked creation."""
    version = read_plugin_version(plugin_root)
    existing = load_valid_stamp(plugin_data, version)
    if existing is not None:
        return existing, True

    lock_ttl = _env_positive_float("OMNIBUS_BOOTSTRAP_LOCK_TTL", _DEFAULT_LOCK_TTL)
    lock_timeout = _env_positive_float("OMNIBUS_BOOTSTRAP_LOCK_TIMEOUT", _DEFAULT_LOCK_TIMEOUT)
    lock_path = plugin_data / ".bootstrap.lock"
    with _bootstrap_lock(plugin_data, lock_path, ttl=lock_ttl, timeout=lock_timeout):
        # Re-check after acquiring lock in case a concurrent window completed provisioning.
        refreshed = load_valid_stamp(plugin_data, version)
        if refreshed is not None:
            return refreshed, True
        stamp = provision_venv(plugin_data, version)
        return stamp, False


def _preinstalled_mcp_matches_version(mcp_bin: str, expected_version: str, *, cwd: Path) -> bool:
    """Verify a preinstalled omnibus-mcp on PATH reports an exact SemVer match for expected_version."""
    run_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [mcp_bin, "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            cwd=str(cwd),
            check=False,
            **run_kwargs,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False
    found = _VERSION_TOKEN_RE.findall(proc.stdout or "")
    return bool(found) and found[-1] == expected_version


def build_status(plugin_root: Path, plugin_data: Path) -> dict[str, Any]:
    """Inspect current readiness without mutating files or directories on disk."""
    error_msg: str | None = None
    version: str | None = None
    try:
        version = read_plugin_version(plugin_root)
    except BootstrapError as exc:
        error_msg = str(exc)

    stamp = load_valid_stamp(plugin_data, version) if version is not None else None
    ready_stamp = str(plugin_data / f".ready-{version}") if version is not None else None
    status: dict[str, Any] = {
        "version": version,
        "plugin_root": str(plugin_root),
        "plugin_data": str(plugin_data),
        "ready": stamp is not None,
        "venv_python": stamp["python"] if stamp is not None else None,
        "hooks_py": stamp["hooks_py"] if stamp is not None else None,
        "preinstalled_mcp": _safe_which("omnibus-mcp"),
        "bootstrap_mode": stamp["bootstrap_mode"] if stamp is not None else None,
        "ready_stamp": ready_stamp,
    }
    if error_msg is not None:
        status["error"] = error_msg
    return status


def _exec_or_run(cmd: list[str], *, cwd: Path | str | None = None) -> int:
    """Replace process with execv on POSIX or forward stdio synchronously on Windows."""
    # Prefer in-place process replacement on POSIX; Windows uses subprocess.call to keep stdio pipes intact.
    if os.name != "nt" and hasattr(os, "execv"):
        try:
            if cwd is not None:
                os.chdir(str(cwd))
            os.execv(cmd[0], cmd)
        except OSError as exc:
            raise BootstrapError(f"Failed to exec MCP server {cmd[0]!r}: {exc}") from exc
    call_kwargs: dict[str, Any] = {}
    if cwd is not None:
        call_kwargs["cwd"] = str(cwd)
    # Use STARTF_USESHOWWINDOW/SW_HIDE (never CREATE_NO_WINDOW) so inherited MCP stdio pipes stay attached on Windows.
    if os.name == "nt" and hasattr(subprocess, "STARTUPINFO"):
        si = subprocess.STARTUPINFO()
        si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
        si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        call_kwargs["startupinfo"] = si
    try:
        return int(subprocess.call(cmd, **call_kwargs))
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        raise BootstrapError(f"Failed to launch MCP server {cmd[0]!r}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for Tier 2 MCP bootstrap, readiness status, and stdio server launch."""
    parser = argparse.ArgumentParser(
        prog="bootstrap_mcp.py",
        description="Omnibus Tier 2 self-contained MCP runtime bootstrapper.",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--bootstrap-only",
        action="store_true",
        help="Ensure $PLUGIN_DATA/venv-<version> and .ready-<version> are provisioned, print JSON receipt, and exit.",
    )
    mode_group.add_argument(
        "--status",
        action="store_true",
        help="Print JSON readiness status without mutating files or launching the server.",
    )
    args, extra_args = parser.parse_known_args(argv)
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]

    plugin_root = resolve_plugin_root()
    plugin_data = resolve_plugin_data()

    if args.status:
        sys.stdout.write(json.dumps(build_status(plugin_root, plugin_data), indent=2) + "\n")
        sys.stdout.flush()
        return 0

    try:
        if args.bootstrap_only:
            stamp, reused = ensure_ready_environment(plugin_root, plugin_data)
            receipt = {
                "version": stamp["version"],
                "plugin_root": str(plugin_root),
                "plugin_data": str(plugin_data),
                "ready": True,
                "ready_stamp": str(plugin_data / f".ready-{stamp['version']}"),
                "python": stamp["python"],
                "venv_python": stamp["python"],
                "hooks_py": stamp["hooks_py"],
                "bootstrap_mode": stamp["bootstrap_mode"],
                "created_at": stamp["created_at"],
                "reused": reused,
            }
            sys.stdout.write(json.dumps(receipt, indent=2) + "\n")
            sys.stdout.flush()
            return 0

        force_venv = _is_env_truthy("OMNIBUS_FORCE_PLUGIN_VENV")
        prefer_path = _is_env_truthy("OMNIBUS_PREFER_PATH")
        plugin_data.mkdir(parents=True, exist_ok=True)

        # Explicit opt-in: reuse preinstalled omnibus-mcp on PATH first unless isolated plugin venv is forced.
        if prefer_path and not force_venv:
            preinstalled_mcp = _safe_which("omnibus-mcp")
            if preinstalled_mcp:
                return _exec_or_run([preinstalled_mcp, *extra_args], cwd=plugin_data)

        version = read_plugin_version(plugin_root)
        # Primary default: prefer the cached version-pinned plugin venv first.
        existing = load_valid_stamp(plugin_data, version)
        if existing is not None:
            return _exec_or_run(
                [existing["python"], "-P", "-m", "omnibus_engine.mcp.server", *extra_args],
                cwd=plugin_data,
            )

        # Fallback when cached venv does not yet exist: reuse PATH omnibus-mcp only if its version matches plugin.json.
        if not force_venv:
            preinstalled_mcp = _safe_which("omnibus-mcp")
            if preinstalled_mcp and _preinstalled_mcp_matches_version(preinstalled_mcp, version, cwd=plugin_data):
                return _exec_or_run([preinstalled_mcp, *extra_args], cwd=plugin_data)

        stamp, _ = ensure_ready_environment(plugin_root, plugin_data)
        return _exec_or_run(
            [stamp["python"], "-P", "-m", "omnibus_engine.mcp.server", *extra_args],
            cwd=plugin_data,
        )
    except BootstrapError as exc:
        _log(str(exc))
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
