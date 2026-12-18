# SPDX-License-Identifier: Apache-2.0
"""Workspace readiness diagnostics for ``omnibus doctor --workspace``."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from typing import Any, Sequence

from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.platform.keystore import OmnibusHomeSecurityError, omnibus_home
from omnibus_engine.platform.tier_storage import resolve_runtime_data_dir
from omnibus_engine.workflows.workspace_profile import (
    inspect_workspace_profile_config,
    resolve_add_dirs,
    resolve_unset_env,
)

HERDR_SOCKET_ENV = "HERDR_SOCKET_PATH"
WORKSPACE_PROFILE_ENV = "OMNIBUS_WORKSPACE_PROFILE"


def _probe_writable_dir(target: Path, label: str) -> tuple[bool, str]:
    try:
        if target.is_symlink():
            return False, f"{label} '{target}' must not be a symlink"
        if target.exists():
            if not target.is_dir():
                return False, f"{label} '{target}' exists but is not a directory"
            probe_root = target
            state = "exists"
        else:
            probe_root = target.parent
            while probe_root != probe_root.parent and not probe_root.exists():
                probe_root = probe_root.parent
            if not probe_root.is_dir():
                return False, f"{label} '{target}' has no existing ancestor directory"
            state = f"uncreated (ancestor '{probe_root}')"
        with tempfile.NamedTemporaryFile(dir=probe_root, prefix=".omnibus-ws-probe-", delete=True):
            pass
        return True, f"{label} '{target}' is writable ({state})"
    except OSError as exc:
        return False, f"{label} '{target}' is not writable: {exc}"


def _check_home_and_data_dir(
    *,
    home: Path | None = None,
    data_dir: Path | str | None = None,
) -> dict[str, Any]:
    try:
        eff_home = Path(home).expanduser() if home is not None else omnibus_home()
    except (OmnibusHomeSecurityError, OSError, ValueError) as exc:
        return {"name": "workspace_home_and_data_dir", "ok": False, "detail": f"Invalid OMNIBUS_HOME: {exc}"}

    try:
        eff_data = Path(data_dir).expanduser() if data_dir is not None else resolve_runtime_data_dir(home=eff_home)
    except (OmnibusHomeSecurityError, OSError, ValueError) as exc:
        return {"name": "workspace_home_and_data_dir", "ok": False, "detail": f"Invalid data_dir: {exc}"}

    home_ok, home_msg = _probe_writable_dir(eff_home, "OMNIBUS_HOME")
    data_ok, data_msg = _probe_writable_dir(eff_data, "data_dir")
    return {
        "name": "workspace_home_and_data_dir",
        "ok": home_ok and data_ok,
        "detail": f"{home_msg}; {data_msg}",
        "home": str(eff_home),
        "data_dir": str(eff_data),
    }


def _check_mount_profiles(
    *,
    selected_profile: str,
    config_path: Path | str | None = None,
    home: Path | None = None,
    cwd: Path,
) -> dict[str, Any]:
    report = inspect_workspace_profile_config(config_path=config_path, home=home)
    if not report["ok"]:
        return {
            "name": "workspace_mount_profiles",
            "ok": False,
            "detail": report["error"],
            "source": report["source"],
            "config_path": report["config_path"],
        }

    profiles = report["profiles"]
    if selected_profile not in profiles:
        return {
            "name": "workspace_mount_profiles",
            "ok": False,
            "detail": f"Profile '{selected_profile}' not found in {sorted(profiles.keys())}",
            "source": report["source"],
            "config_path": report["config_path"],
        }

    try:
        add_dirs = resolve_add_dirs(selected_profile, profiles=profiles, home=home, workspace_dir=cwd)
        unset_env = resolve_unset_env(selected_profile, profiles=profiles)
    except ValueError as exc:
        return {
            "name": "workspace_mount_profiles",
            "ok": False,
            "detail": str(exc),
            "source": report["source"],
        }

    return {
        "name": "workspace_mount_profiles",
        "ok": True,
        "detail": (
            f"Loaded {len(profiles)} profile(s) from {report['source']}; "
            f"active='{selected_profile}', add_dirs={len(add_dirs)}, unset_env={unset_env}"
        ),
        "source": report["source"],
        "config_path": report["config_path"],
        "add_dirs": add_dirs,
        "unset_env": unset_env,
    }


def _check_herdr_socket(herdr_socket_path: str | None = None) -> dict[str, Any]:
    raw = (herdr_socket_path if herdr_socket_path is not None else os.environ.get(HERDR_SOCKET_ENV, "")).strip()
    if not raw:
        return {
            "name": "herdr_socket_liveness",
            "ok": True,
            "skipped": True,
            "detail": f"{HERDR_SOCKET_ENV} not set (optional; skipped).",
        }

    sock_path = Path(raw).expanduser()
    adapter = get_platform_adapter()
    af_unix = getattr(socket, "AF_UNIX", None)
    if adapter.family == "windows" or af_unix is None:
        return {
            "name": "herdr_socket_liveness",
            "ok": False,
            "detail": f"Unix socket liveness unsupported on platform family '{adapter.family}' for '{sock_path}'.",
        }

    try:
        st = os.lstat(sock_path)
    except OSError as exc:
        return {
            "name": "herdr_socket_liveness",
            "ok": False,
            "detail": f"Herdr socket '{sock_path}' unavailable: {exc}",
        }

    if not stat.S_ISSOCK(st.st_mode):
        return {
            "name": "herdr_socket_liveness",
            "ok": False,
            "detail": f"Herdr socket path '{sock_path}' is not a Unix domain socket.",
        }

    try:
        with socket.socket(af_unix, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.5)
            sock.connect(str(sock_path))
        return {
            "name": "herdr_socket_liveness",
            "ok": True,
            "detail": f"Herdr socket reachable at '{sock_path}'.",
        }
    except OSError as exc:
        return {
            "name": "herdr_socket_liveness",
            "ok": False,
            "detail": f"Herdr socket '{sock_path}' refused connection: {exc}",
        }


def _inspect_json_host_file(path: Path, label: str, detected: list[str], errors: list[str]) -> None:
    if not path.is_file():
        return
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append(f"{label} '{path}' unreadable/invalid JSON: {exc}")
        return
    if not isinstance(parsed, dict):
        errors.append(f"{label} '{path}' must contain a JSON object")
        return
    if "omnibus" in json.dumps(parsed).lower():
        detected.append(f"{label}:{path}")


def _check_host_mcp_presence(
    *,
    cwd: Path,
    host_roots: Sequence[Path | str] | None = None,
    require_host_mcp: bool = False,
) -> dict[str, Any]:
    detected: list[str] = []
    errors: list[str] = []

    ws_json_targets = (
        ("claude-code-mcp", cwd / ".mcp.json"),
        ("claude-code-hooks", cwd / ".claude" / "settings.local.json"),
        ("cursor", cwd / ".cursor" / "mcp.json"),
        ("vscode", cwd / ".vscode" / "mcp.json"),
        ("mcp-json", cwd / "mcp.json"),
    )
    for label, path in ws_json_targets:
        _inspect_json_host_file(path, label, detected, errors)

    home_roots = [Path(r).expanduser() for r in host_roots] if host_roots is not None else [Path.home()]
    for root in home_roots:
        ag_dir = root / ".gemini" / "config" / "plugins" / "omnibus"
        if ag_dir.is_dir():
            for fname in ("plugin.json", "mcp_config.json", "hooks.json"):
                _inspect_json_host_file(ag_dir / fname, f"antigravity-{fname}", detected, errors)
        codex_toml = root / ".codex" / "config.toml"
        if codex_toml.is_file():
            try:
                text = codex_toml.read_text(encoding="utf-8")
                if "mcp_servers.omnibus" in text:
                    detected.append(f"codex:{codex_toml}")
            except OSError as exc:
                errors.append(f"codex '{codex_toml}' unreadable: {exc}")

    if errors:
        return {
            "name": "host_mcp_integration",
            "ok": False,
            "present": bool(detected),
            "detected": detected,
            "detail": "; ".join(errors),
        }
    if not detected:
        detail = "No host MCP config or plugin found (run 'omnibus integrate <host>' to install)."
        return {
            "name": "host_mcp_integration",
            "ok": not require_host_mcp,
            "present": False,
            "detected": [],
            "detail": detail,
        }
    return {
        "name": "host_mcp_integration",
        "ok": True,
        "present": True,
        "detected": detected,
        "detail": f"Detected {len(detected)} host integration artifact(s).",
    }


def _check_git_and_cwd(cwd: Path) -> dict[str, Any]:
    if not cwd.exists() or not cwd.is_dir():
        return {"name": "git_and_cwd_accessibility", "ok": False, "detail": f"CWD '{cwd}' does not exist or is not a directory."}
    if not os.access(cwd, os.R_OK | os.X_OK):
        return {"name": "git_and_cwd_accessibility", "ok": False, "detail": f"CWD '{cwd}' is not readable/traversable."}

    adapter = get_platform_adapter()
    git_exe = adapter.find_executable("git")
    if not git_exe:
        return {"name": "git_and_cwd_accessibility", "ok": False, "detail": "git executable not found on PATH."}

    try:
        proc = subprocess.run(
            [git_exe, "-C", str(cwd), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"name": "git_and_cwd_accessibility", "ok": False, "detail": f"Failed to invoke git in '{cwd}': {exc}"}

    if proc.returncode == 0:
        git_root = proc.stdout.strip()
        return {
            "name": "git_and_cwd_accessibility",
            "ok": True,
            "is_git_repo": True,
            "cwd": str(cwd),
            "git_root": git_root,
            "detail": f"CWD '{cwd}' accessible inside git repo '{git_root}'.",
        }

    stderr = (proc.stderr or "").strip()
    if "not a git repository" in stderr.lower():
        return {
            "name": "git_and_cwd_accessibility",
            "ok": True,
            "is_git_repo": False,
            "cwd": str(cwd),
            "detail": f"CWD '{cwd}' is accessible (not a git repository).",
        }
    return {
        "name": "git_and_cwd_accessibility",
        "ok": False,
        "cwd": str(cwd),
        "detail": f"git check failed in '{cwd}': {stderr or f'exit {proc.returncode}'}",
    }


def run_workspace_doctor(
    *,
    profile: str | None = None,
    config_path: Path | str | None = None,
    home: Path | None = None,
    data_dir: Path | str | None = None,
    cwd: Path | str | None = None,
    herdr_socket_path: str | None = None,
    host_roots: Sequence[Path | str] | None = None,
    require_host_mcp: bool = False,
) -> dict[str, Any]:
    """Run workspace mount, storage, Herdr socket, host MCP, and CWD/git diagnostics."""
    selected_profile = str(profile or os.environ.get(WORKSPACE_PROFILE_ENV, "") or "worker_code").strip() or "worker_code"
    eff_cwd = Path(cwd).expanduser() if cwd is not None else Path.cwd()

    checks = [
        _check_home_and_data_dir(home=home, data_dir=data_dir),
        _check_mount_profiles(selected_profile=selected_profile, config_path=config_path, home=home, cwd=eff_cwd),
        _check_herdr_socket(herdr_socket_path=herdr_socket_path),
        _check_host_mcp_presence(cwd=eff_cwd, host_roots=host_roots, require_host_mcp=require_host_mcp),
        _check_git_and_cwd(eff_cwd),
    ]
    return {
        "ok": all(bool(c.get("ok")) for c in checks),
        "profile": selected_profile,
        "checks": checks,
    }
