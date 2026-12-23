# SPDX-License-Identifier: Apache-2.0
"""Vendor-neutral AI host integration CLI: mcp, hook, metrics, and multi-client adapters."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys
from typing import Any

from omnibus_engine.mcp.dev_reload import (
    check_editable_install_drift,
    reload_host_integration,
    serve_stdio_watching,
)
from omnibus_engine.mcp.hooks import main as hooks_main
from omnibus_engine.mcp.metrics import summarize_metrics
from omnibus_engine.mcp.server import serve_stdio
from omnibus_engine.store.factory import OMNIBUS_ROOT, atomic_write_text

SUPPORTED_HOSTS: tuple[str, ...] = (
    "mcp-json",
    "vscode",
    "cursor",
    "claude-code",
    "codex",
    "antigravity",
)


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _resolve_mcp_command(*, pin_python: bool | None = None, data_dir_arg: str | None = None) -> tuple[str, list[str]]:
    use_pinned = pin_python if pin_python is not None else (shutil.which("omnibus-mcp") is None)
    if use_pinned:
        args = ["-m", "omnibus_engine.mcp.server"]
        if data_dir_arg:
            args.extend(["--data-dir", data_dir_arg])
        return sys.executable, args
    args = ["--data-dir", data_dir_arg] if data_dir_arg else []
    return "omnibus-mcp", args


def _resolve_hook_command(event: str, *, host_format: str, pin_python: bool | None = None) -> str:
    use_pinned = pin_python if pin_python is not None else (shutil.which("omnibus-hook") is None)
    if use_pinned:
        hook_script = str(Path(__file__).resolve().parents[1] / "mcp" / "hooks.py")
        # Run hooks.py directly with -S to skip site-packages & package __init__ (~9x faster cold start).
        return f'"{sys.executable}" -S "{hook_script}" {event} --format {host_format}'
    return f"omnibus-hook {event} --format {host_format}"


def build_host_config(host: str, *, pin_python: bool | None = None) -> dict[str, Any]:
    """Build portable, zero-lock-in integration payloads for any supported AI host."""
    norm = str(host or "").strip().lower()
    if norm not in SUPPORTED_HOSTS:
        raise ValueError(f"Unsupported host '{host}'. Choose one of {SUPPORTED_HOSTS}.")

    if norm == "vscode":
        cmd, args = _resolve_mcp_command(pin_python=pin_python)
        return {
            "host": "vscode",
            "default_path": ".vscode/mcp.json",
            "format": "json",
            "payload": {
                "servers": {
                    "omnibus": {
                        "type": "stdio",
                        "command": cmd,
                        "args": args,
                    },
                },
            },
        }

    if norm in {"cursor", "mcp-json"}:
        cmd, args = _resolve_mcp_command(pin_python=pin_python)
        return {
            "host": norm,
            "default_path": ".cursor/mcp.json" if norm == "cursor" else "mcp.json",
            "format": "json",
            "payload": {
                "mcpServers": {
                    "omnibus": {
                        "command": cmd,
                        "args": args,
                    },
                },
            },
        }

    if norm == "claude-code":
        cmd, args = _resolve_mcp_command(pin_python=pin_python)
        ss_cmd = _resolve_hook_command("session-start", host_format="claude-code", pin_python=pin_python)
        pre_cmd = _resolve_hook_command("pre-tool-use", host_format="claude-code", pin_python=pin_python)
        return {
            "host": "claude-code",
            "default_path": ".mcp.json",
            "hooks_path": ".claude/settings.local.json",
            "format": "json",
            "payload": {
                "mcpServers": {
                    "omnibus": {
                        "command": cmd,
                        "args": args,
                    },
                },
            },
            "hooks_payload": {
                "hooks": {
                    "SessionStart": [
                        {"hooks": [{"type": "command", "command": ss_cmd}]},
                    ],
                    "PreToolUse": [
                        {
                            "matcher": "Read|Write|Edit|MultiEdit|Bash",
                            "hooks": [{"type": "command", "command": pre_cmd}],
                        },
                    ],
                },
            },
        }

    if norm == "codex":
        cmd, args = _resolve_mcp_command(pin_python=pin_python)
        args_toml = ", ".join(json.dumps(a) for a in args)
        toml_text = (
            "[mcp_servers.omnibus]\n"
            f"command = {json.dumps(cmd)}\n"
            f"args = [{args_toml}]\n"
        )
        return {
            "host": "codex",
            "default_path": "~/.codex/config.toml",
            "format": "toml",
            "payload_toml": toml_text,
        }

    # Antigravity (CLI + App + IDE) plugin adapter — shares ~/.omnibus/data metrics with CLI & other hosts.
    cmd, args = _resolve_mcp_command(pin_python=pin_python)
    return {
        "host": "antigravity",
        "default_path": "~/.gemini/config/plugins/omnibus",
        "format": "plugin-dir",
        "payload": {
            "mcpServers": {
                "omnibus": {"command": cmd, "args": args},
            },
        },
        "hooks_payload": {
            "omnibus-governance": {
                "SessionStart": [
                    {
                        "type": "command",
                        "command": _resolve_hook_command("session-start", host_format="antigravity", pin_python=pin_python),
                        "timeout": 10,
                    },
                ],
                "PreInvocation": [
                    {
                        "type": "command",
                        "command": _resolve_hook_command("pre-invocation", host_format="antigravity", pin_python=pin_python),
                        "timeout": 5,
                    },
                ],
                "PreToolUse": [
                    {
                        "matcher": "read_file|view_file|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|run_command",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _resolve_hook_command("pre-tool-use", host_format="antigravity", pin_python=pin_python),
                                "timeout": 5,
                            },
                        ],
                    },
                ],
                "PostToolUse": [
                    {
                        "matcher": "omnibus_.*|invoke_subagent|run_workflow|ask_question|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content|run_command",
                        "hooks": [
                            {
                                "type": "command",
                                "command": _resolve_hook_command("post-tool-use", host_format="antigravity", pin_python=pin_python),
                                "timeout": 5,
                            },
                        ],
                    },
                ],
                "Stop": [
                    {
                        "type": "command",
                        "command": _resolve_hook_command("stop", host_format="antigravity", pin_python=pin_python),
                        "timeout": 5,
                    },
                ],
            },
        },
    }


def _resolve_default_plugin_dir() -> Path:
    """Resolve the Antigravity plugin source directory across editable checkouts and installed wheels."""
    repo_plugin = OMNIBUS_ROOT / "plugin"
    if (repo_plugin / "plugin.json").is_file():
        return repo_plugin
    bundled_plugin = Path(__file__).resolve().parents[1] / "plugin_bundle"
    if (bundled_plugin / "plugin.json").is_file():
        return bundled_plugin
    return repo_plugin


def apply_host_integration(
    host: str,
    *,
    target_dir: Path | None = None,
    source_plugin_dir: Path | None = None,
    pin_python: bool | None = None,
    write: bool = True,
) -> dict[str, Any]:
    """Generate or write integration config for a target AI host (zero vendor lock-in)."""
    cfg = build_host_config(host, pin_python=pin_python)
    if not write:
        return {"ok": True, "written": [], **cfg}

    norm = cfg["host"]
    written: list[str] = []

    if norm == "antigravity":
        src = Path(source_plugin_dir) if source_plugin_dir is not None else _resolve_default_plugin_dir()
        if not (src / "plugin.json").is_file():
            raise FileNotFoundError(f"Plugin manifest not found in '{src}'.")
        dst = Path(target_dir) if target_dir is not None else (Path.home() / ".gemini" / "config" / "plugins" / "omnibus")
        dst.mkdir(parents=True, exist_ok=True)
        # Update files in-place (never rmtree the watched root dir, which raises WinError 32 on Windows).
        shutil.copytree(
            src,
            dst,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__init__.py", "__pycache__", "*.pyc", "*.pyo"),
        )
        atomic_write_text(dst / "mcp_config.json", json.dumps(cfg["payload"], indent=2) + "\n")
        atomic_write_text(dst / "hooks.json", json.dumps(cfg["hooks_payload"], indent=2) + "\n")
        written.extend([str(dst / "plugin.json"), str(dst / "mcp_config.json"), str(dst / "hooks.json")])
        return {"ok": True, "host": norm, "installed_to": str(dst), "source_plugin_dir": str(src), "written": written}

    base = Path(target_dir) if target_dir is not None else Path.cwd()
    if norm == "codex":
        out_path = base / "omnibus-codex-mcp.toml"
        atomic_write_text(out_path, cfg["payload_toml"])
        written.append(str(out_path))
        return {"ok": True, "host": norm, "written": written, "toml": cfg["payload_toml"]}

    out_path = base / cfg["default_path"]
    atomic_write_text(out_path, json.dumps(cfg["payload"], indent=2) + "\n")
    written.append(str(out_path))
    if norm == "claude-code" and "hooks_payload" in cfg:
        hooks_out = base / cfg["hooks_path"]
        atomic_write_text(hooks_out, json.dumps(cfg["hooks_payload"], indent=2) + "\n")
        written.append(str(hooks_out))
    return {"ok": True, "host": norm, "written": written}


def register_integration_commands(subparsers: Any) -> None:
    p_mcp = subparsers.add_parser("mcp", help="Run the portable Omnibus stdio MCP server (open MCP + SEP-1865).")
    p_mcp.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    p_mcp.add_argument("--watch", action="store_true", help="Supervise and hot-reload worker on .py changes.")
    p_mcp.add_argument("--watch-interval", type=float, default=1.0, help="File watch poll interval in seconds.")
    p_mcp.set_defaults(handler=_cmd_mcp)

    p_hook = subparsers.add_parser("hook", help="Run a vendor-neutral lifecycle hook handler (auto-detects host format).")
    p_hook.add_argument("event", choices=("session-start", "pre-invocation", "pre-tool-use", "post-tool-use", "stop"))
    p_hook.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    p_hook.add_argument("--format", choices=("auto", "generic", "claude-code", "cursor", "antigravity"), default="auto")
    p_hook.set_defaults(handler=_cmd_hook)

    p_met = subparsers.add_parser("metrics", help="Show the Omnibus empirical effectiveness scorecard.")
    p_met.add_argument("--data-dir", default=None, help="Optional metrics directory override.")
    p_met.set_defaults(handler=_cmd_metrics)

    p_int = subparsers.add_parser(
        "integrate",
        help="Generate or install vendor-neutral MCP/hook adapters for VS Code, Cursor, Claude Code, Codex, or Antigravity.",
    )
    p_int.add_argument("host", choices=SUPPORTED_HOSTS, help="Target AI host or generic mcp-json.")
    p_int.add_argument("--target", default=None, help="Target workspace/install directory.")
    p_int.add_argument("--source", default=None, help="Optional plugin source directory (antigravity adapter).")
    p_int.add_argument("--pin-python", action="store_true", help="Pin current Python interpreter path in generated configs.")
    p_int.add_argument("--reload", action="store_true", help="Trigger host-specific MCP reload adapter after writing.")
    p_int.add_argument("--print-only", action="store_true", help="Print generated config without writing files.")
    p_int.set_defaults(handler=_cmd_integrate)


def _cmd_mcp(args: argparse.Namespace) -> int:
    if getattr(args, "watch", False):
        return serve_stdio_watching(data_dir=args.data_dir, poll_interval=float(args.watch_interval))
    return serve_stdio(data_dir=args.data_dir)


def _cmd_hook(args: argparse.Namespace) -> int:
    argv = [args.event, "--format", str(args.format)]
    if args.data_dir:
        argv.extend(["--data-dir", str(args.data_dir)])
    return hooks_main(argv)


def _cmd_metrics(args: argparse.Namespace) -> int:
    return _emit(summarize_metrics(data_dir=args.data_dir))


def _cmd_integrate(args: argparse.Namespace) -> int:
    target = Path(args.target) if args.target else None
    source = Path(args.source) if args.source else None
    pin = True if args.pin_python else None
    result = apply_host_integration(
        args.host,
        target_dir=target,
        source_plugin_dir=source,
        pin_python=pin,
        write=not bool(args.print_only),
    )
    if not args.print_only:
        result["editable_drift"] = check_editable_install_drift()
        if getattr(args, "reload", False):
            result["reload"] = reload_host_integration(args.host)
    return _emit(result)
