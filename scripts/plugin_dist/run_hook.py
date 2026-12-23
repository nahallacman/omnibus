#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Ultra-fast Tier 2 lifecycle hook shim (pure stdlib, python -S compatible)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

_ALLOWED_EVENTS = ("session-start", "pre-invocation", "pre-tool-use", "post-tool-use", "stop")
_ALLOWED_FORMATS = ("antigravity", "claude-code", "generic", "json")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_POSIX_PY_NAME_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$")
_TRUTHY_ENV = frozenset({"1", "true", "yes"})
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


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


def _is_env_truthy(name: str) -> bool:
    """Return True when an environment variable is explicitly set to 1/true/yes."""
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV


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
    """Resolve the plugin root from PLUGIN_ROOT or script ancestry."""
    env_root = _safe_env_path("PLUGIN_ROOT")
    if env_root is not None:
        return env_root
    return Path(__file__).resolve().parents[1]


def resolve_plugin_data() -> Path:
    """Resolve persistent plugin data storage from PLUGIN_DATA or ~/.omnibus."""
    env_data = _safe_env_path("PLUGIN_DATA")
    if env_data is not None:
        return env_data
    return (Path.home() / ".omnibus" / "plugin-data" / "omnibus").resolve()


def _read_plugin_version(plugin_root: Path) -> str | None:
    """Read and SemVer-validate the pinned version from plugin.json, returning None on error."""
    manifest_path = plugin_root / "plugin.json"
    try:
        if not manifest_path.is_file():
            return None
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    # Reject non-string or non-SemVer versions so stamp paths stay strictly bounded.
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        return None
    return version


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


def _validate_venv_python(raw_python: Any, venv_root: Path) -> Path | None:
    """Verify the cached venv Python is a confined Scripts/bin interpreter inside venv_root."""
    # Reject non-strings, blanks, and NUL bytes before inspecting the filesystem.
    if not isinstance(raw_python, str) or not raw_python.strip() or "\x00" in raw_python:
        return None
    if _is_junction_or_symlink(venv_root):
        return None
    candidate = Path(raw_python.strip())
    # Require an absolute path with no parent traversal segments before resolution.
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    try:
        venv_resolved = venv_root.resolve()
        parent_resolved = candidate.parent.resolve()
        if not parent_resolved.is_relative_to(venv_resolved):
            return None
        if not candidate.is_file():
            return None
        if os.name == "nt":
            # Support both standard Windows Scripts/python.exe and MSYS2/UCRT64 bin/python.exe layouts.
            allowed_parents = [
                sub.resolve() for sub in (venv_resolved / "Scripts", venv_resolved / "bin") if sub.is_dir()
            ]
            if parent_resolved not in allowed_parents or candidate.name.lower() != "python.exe":
                return None
        else:
            bin_dir = venv_resolved / "bin"
            # Require POSIX venv interpreters to reside directly inside bin/ with a standard python name.
            if not bin_dir.is_dir() or parent_resolved != bin_dir.resolve() or not _POSIX_PY_NAME_RE.fullmatch(candidate.name):
                return None
        resolved_target = candidate.resolve()
    except (OSError, ValueError):
        return None
    if resolved_target.is_relative_to(venv_resolved):
        return parent_resolved / candidate.name
    # On POSIX, venv/bin/python legitimately symlinks to the base interpreter declared in pyvenv.cfg.
    if os.name != "nt" and candidate.is_symlink() and _is_trusted_posix_venv_symlink(candidate, venv_resolved):
        return parent_resolved / candidate.name
    return None


def _validate_hooks_py(raw_hooks: Any, venv_root: Path) -> Path | None:
    """Verify hooks_py resolves strictly inside venv_root and exists as a regular file."""
    # Reject non-strings, blanks, and NUL bytes before inspecting the filesystem.
    if not isinstance(raw_hooks, str) or not raw_hooks.strip() or "\x00" in raw_hooks:
        return None
    if _is_junction_or_symlink(venv_root):
        return None
    candidate = Path(raw_hooks.strip())
    # Require an absolute path with no parent traversal segments before resolving.
    if not candidate.is_absolute() or ".." in candidate.parts:
        return None
    try:
        venv_resolved = venv_root.resolve()
        resolved = candidate.resolve()
        # Enforce strict venv_root containment to block path traversal and symlink escapes.
        if not resolved.is_relative_to(venv_resolved) or not resolved.is_file():
            return None
    except (OSError, ValueError):
        return None
    return resolved


def _resolve_cached_venv_targets(plugin_data: Path, expected_version: str) -> tuple[Path, Path] | None:
    """Read .ready-<version> and return validated (venv_python, hooks_py) paths from venv-<version> or legacy venv."""
    stamp_path = plugin_data / f".ready-{expected_version}"
    try:
        if not stamp_path.is_file():
            return None
        data = json.loads(stamp_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != expected_version:
        return None
    for venv_root in _candidate_confined_venv_roots(plugin_data, expected_version):
        venv_python = _validate_venv_python(data.get("python"), venv_root)
        hooks_py = _validate_hooks_py(data.get("hooks_py"), venv_root)
        # Both interpreter and hooks.py must pass strict containment checks inside the same venv root.
        if venv_python is not None and hooks_py is not None:
            return venv_python, hooks_py
    return None


def _forward_format(fmt: str) -> str:
    """Translate the shim's allowlisted 'json' alias to hooks.py's 'generic' wire format."""
    return "generic" if fmt == "json" else fmt


def _exec_or_run(cmd: list[str]) -> int | None:
    """Invoke target hook runner preserving stdin/stdout/stderr verbatim; return None on OSError."""
    # Use in-place execv on POSIX for zero wrapper overhead; use subprocess.run on Windows.
    if os.name != "nt" and hasattr(os, "execv"):
        try:
            os.execv(cmd[0], cmd)
        except OSError:
            return None
    run_kwargs: dict[str, Any] = {}
    # Use STARTF_USESHOWWINDOW/SW_HIDE (never CREATE_NO_WINDOW) so inherited stdio pipes stay attached on Windows.
    if os.name == "nt" and hasattr(subprocess, "STARTUPINFO"):
        si = subprocess.STARTUPINFO()
        si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
        si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
        run_kwargs["startupinfo"] = si
    try:
        completed = subprocess.run(cmd, check=False, **run_kwargs)
    except OSError:
        return None
    return int(completed.returncode)


def _fail_open() -> int:
    """Emit strict Antigravity protojson empty response while first-run MCP bootstrap warms up."""
    sys.stdout.write("{}\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for hot-path Tier 2 hook dispatch."""
    parser = argparse.ArgumentParser(
        prog="run_hook.py",
        description="Omnibus Tier 2 fast-path lifecycle hook shim.",
    )
    parser.add_argument("event", choices=_ALLOWED_EVENTS, help="Lifecycle hook event name.")
    parser.add_argument(
        "--format",
        choices=_ALLOWED_FORMATS,
        default="antigravity",
        help="Host hook wire format (default: antigravity).",
    )
    parser.add_argument("--data-dir", default=None, help="Optional persistent metrics directory.")
    args = parser.parse_args(argv)

    if args.data_dir is not None:
        # Reject blank or NUL-injected --data-dir values as malformed CLI usage.
        if not args.data_dir.strip() or "\x00" in args.data_dir:
            sys.stderr.write("[omnibus-hook-shim] Invalid --data-dir value.\n")
            sys.stderr.flush()
            return 2

    tail_args = [args.event, "--format", _forward_format(args.format)]
    if args.data_dir is not None:
        tail_args.extend(["--data-dir", args.data_dir])

    plugin_root = resolve_plugin_root()
    plugin_data = resolve_plugin_data()
    version = _read_plugin_version(plugin_root)
    force_venv = _is_env_truthy("OMNIBUS_FORCE_PLUGIN_VENV")
    prefer_path = _is_env_truthy("OMNIBUS_PREFER_PATH")

    # Check 0 (Explicit OMNIBUS_PREFER_PATH opt-in): reuse omnibus-hook on PATH first unless venv is forced.
    if prefer_path and not force_venv:
        omnibus_hook = _safe_which("omnibus-hook")
        if omnibus_hook:
            rc = _exec_or_run([omnibus_hook, *tail_args])
            if rc is not None:
                return rc

    # Check 1 (Cached Tier 2 Venv - primary default hot path): execute <venv_python> -S -P <hooks.py> directly.
    if version is not None:
        targets = _resolve_cached_venv_targets(plugin_data, version)
        if targets is not None:
            venv_python, hooks_py = targets
            rc = _exec_or_run([str(venv_python), "-S", "-P", str(hooks_py), *tail_args])
            if rc is not None:
                return rc

    # Check 2 (Preinstalled Binary Fallback): reuse omnibus-hook on PATH when cached venv is not yet ready.
    if not force_venv:
        omnibus_hook = _safe_which("omnibus-hook")
        if omnibus_hook:
            rc = _exec_or_run([omnibus_hook, *tail_args])
            if rc is not None:
                return rc

    # Check 3 (Cold-Boot Warming Fail-Open): return empty JSON cleanly while MCP warms the venv.
    return _fail_open()


if __name__ == "__main__":
    raise SystemExit(main())
