# SPDX-License-Identifier: Apache-2.0
"""Vendor-neutral AI host integration CLI: mcp, hook, metrics, doctor, uninstall, and multi-client adapters."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import stat
import sys
import tempfile
from typing import Any

from omnibus_engine.mcp.hooks import evaluate_pre_tool_use, main as hooks_main
from omnibus_engine.mcp.metrics import resolve_metrics_path, summarize_metrics
from omnibus_engine.mcp.server import OmnibusMCPServer, serve_stdio
from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.store.factory import atomic_write_text, resolve_plugin_dir

SUPPORTED_HOSTS: tuple[str, ...] = ("mcp-json", "vscode", "cursor", "claude-code", "codex", "antigravity")

_ANTIGRAVITY_PRE_TOOL_MATCHER = (
    "read_file|view_file|read|grep_search|find_by_name|write_file|edit_file|write_to_file|"
    "replace_file_content|multi_replace_file_content|write|edit|multiedit|run_command|bash|"
    "shell|terminal|omnibus_.*"
)
_ANTIGRAVITY_POST_TOOL_MATCHER = (
    "omnibus_.*|invoke_subagent|run_workflow|ask_question|write_file|edit_file|write_to_file|"
    "replace_file_content|multi_replace_file_content|run_command"
)
_CLAUDE_PRE_TOOL_MATCHER = "Read|Write|Edit|MultiEdit|Bash|Grep|Glob|omnibus_.*"
_CLAUDE_POST_TOOL_MATCHER = "omnibus_.*|Write|Edit|MultiEdit|Bash"
_OMNIBUS_HOOK_MARKERS: tuple[str, ...] = (
    "omnibus_engine.mcp.hooks",
    "omnibus-hook",
    "omnibus_engine/mcp/hooks.py",
    "omnibus_engine\\mcp\\hooks.py",
)
_TOML_HEADER_RE = re.compile(r"^\s*\[{1,2}\s*([^\]]+?)\s*\]{1,2}\s*(?:#.*)?$")
_EXTERNAL_URL_TAG_RE = re.compile(
    r"(?i)(?:<(?:script|link|img)\b[^>]*\b(?:src|href)\s*=\s*['\"]?https?://|fetch\s*\(\s*['\"]https?://)"
)
_IGNORED_PLUGIN_PATTERNS: tuple[str, ...] = ("hooks.template.json", "__pycache__", "*.pyc")


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _validated_python_executable() -> str:
    """Verify ``sys.executable`` is an existing, owned, non-group/world-writable binary."""
    raw = str(sys.executable or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError("sys.executable is empty or invalid; cannot pin Python interpreter.")
    cand = Path(raw)
    if not cand.is_absolute():
        raise ValueError(f"Pinned Python interpreter path must be absolute: '{raw}'.")
    try:
        lst = os.lstat(cand)
    except OSError as exc:
        raise ValueError(f"Pinned Python interpreter does not exist: '{cand}'.") from exc
    if stat.S_ISLNK(lst.st_mode) and hasattr(os, "getuid") and lst.st_uid not in (0, os.getuid()):
        raise PermissionError(f"Pinned Python symlink '{cand}' is owned by uid {lst.st_uid}, expected 0 or {os.getuid()}.")
    resolved = cand.resolve()
    if not resolved.is_absolute() or not resolved.is_file():
        raise ValueError(f"Pinned Python interpreter target does not exist or is not a file: '{resolved}'.")
    st = os.stat(resolved)
    # Trust root-owned system interpreters (uid 0) or current-user interpreters; block group/world write bits.
    require_uid = (st.st_uid != 0) if hasattr(os, "getuid") else False
    get_platform_adapter().validate_owned_stat(
        resolved, st, forbidden_mode_mask=0o022, error_cls=PermissionError,
        label="Pinned Python interpreter", require_uid=require_uid,
    )
    return raw


def _resolve_mcp_command(*, pin_python: bool | None = True, data_dir_arg: str | None = None) -> tuple[str, list[str]]:
    use_pinned = True if pin_python is None else bool(pin_python)
    if use_pinned:
        py_exe = _validated_python_executable()
        args = ["-m", "omnibus_engine.mcp.server"]
        if data_dir_arg:
            args.extend(["--data-dir", data_dir_arg])
        return py_exe, args
    return "omnibus-mcp", (["--data-dir", data_dir_arg] if data_dir_arg else [])


def _resolve_hook_command(event: str, *, host_format: str, pin_python: bool | None = True) -> str:
    use_pinned = True if pin_python is None else bool(pin_python)
    if use_pinned:
        py_exe = _validated_python_executable()
        return f"{shlex.quote(py_exe)} -m omnibus_engine.mcp.hooks {shlex.quote(event)} --format {shlex.quote(host_format)}"
    return f"omnibus-hook {shlex.quote(event)} --format {shlex.quote(host_format)}"


def _load_json_object(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"Existing config '{path}' is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Existing config '{path}' must contain a JSON object.")
    return parsed


def _is_omnibus_command(cmd: Any) -> bool:
    return isinstance(cmd, str) and any(marker in cmd for marker in _OMNIBUS_HOOK_MARKERS)


def _strip_omnibus_hook_entries(entries: Any) -> list[Any]:
    """Filter out Omnibus hook entries while preserving all unrelated user hooks."""
    if not isinstance(entries, list):
        return []
    kept: list[Any] = []
    for entry in entries:
        if not isinstance(entry, dict):
            kept.append(entry)
            continue
        if "command" in entry and _is_omnibus_command(entry.get("command")):
            continue
        sub = entry.get("hooks")
        if isinstance(sub, list):
            filtered = [h for h in sub if not (isinstance(h, dict) and _is_omnibus_command(h.get("command")))]
            if not filtered and sub:
                continue
            if len(filtered) != len(sub):
                kept.append({**entry, "hooks": filtered})
                continue
        kept.append(entry)
    return kept


def _merge_mcp_json_file(path: Path, section_key: str, omnibus_entry: dict[str, Any]) -> None:
    doc = _load_json_object(path)
    section = dict(doc[section_key]) if isinstance(doc.get(section_key), dict) else {}
    section["omnibus"] = omnibus_entry
    doc[section_key] = section
    atomic_write_text(path, json.dumps(doc, indent=2) + "\n")


def _remove_mcp_json_entry(path: Path, section_key: str) -> str | None:
    if not path.is_file():
        return None
    doc = _load_json_object(path)
    section = doc.get(section_key)
    if not isinstance(section, dict) or "omnibus" not in section:
        return None
    remaining = {k: v for k, v in section.items() if k != "omnibus"}
    if remaining:
        doc[section_key] = remaining
    else:
        doc.pop(section_key, None)
    if not doc:
        path.unlink()
        return "removed"
    atomic_write_text(path, json.dumps(doc, indent=2) + "\n")
    return "updated"


def _merge_claude_hooks_file(path: Path, new_hooks: dict[str, list[dict[str, Any]]]) -> None:
    doc = _load_json_object(path)
    hooks = dict(doc["hooks"]) if isinstance(doc.get("hooks"), dict) else {}
    for event_name, event_entries in new_hooks.items():
        cleaned = _strip_omnibus_hook_entries(hooks.get(event_name))
        cleaned.extend(event_entries)
        hooks[event_name] = cleaned
    doc["hooks"] = hooks
    atomic_write_text(path, json.dumps(doc, indent=2) + "\n")


def _remove_claude_hooks_entries(path: Path) -> str | None:
    if not path.is_file():
        return None
    doc = _load_json_object(path)
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        return None
    changed = False
    new_hooks: dict[str, Any] = {}
    for event_name, entries in hooks.items():
        if isinstance(entries, list):
            cleaned = _strip_omnibus_hook_entries(entries)
            if cleaned != entries:
                changed = True
            if cleaned:
                new_hooks[event_name] = cleaned
        else:
            new_hooks[event_name] = entries
    if not changed:
        return None
    if new_hooks:
        doc["hooks"] = new_hooks
    else:
        doc.pop("hooks", None)
    if not doc:
        path.unlink()
        return "removed"
    atomic_write_text(path, json.dumps(doc, indent=2) + "\n")
    return "updated"


def _strip_toml_section(text: str, section_name: str) -> str:
    kept: list[str] = []
    skipping = False
    for line in text.replace("\r\n", "\n").splitlines():
        match = _TOML_HEADER_RE.match(line)
        if match:
            hdr = match.group(1).strip()
            skipping = hdr == section_name or hdr.startswith(f"{section_name}.")
        if not skipping:
            kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    return ("\n".join(kept) + "\n") if kept else ""


def _merge_codex_toml(existing_text: str, omnibus_block: str) -> str:
    base = _strip_toml_section(existing_text, "mcp_servers.omnibus")
    clean_block = omnibus_block.replace("\r\n", "\n").strip("\n") + "\n"
    return (base.rstrip("\n") + "\n\n" + clean_block) if base.strip() else clean_block


def _prune_stale_plugin_files(src: Path, dst: Path) -> None:
    """Remove leftover template files or files removed in newer plugin releases."""
    allowed: set[Path] = {Path("mcp_config.json"), Path("hooks.json")}
    for item in src.rglob("*"):
        if item.is_file():
            rel = item.relative_to(src)
            if rel.name != "hooks.template.json" and "__pycache__" not in rel.parts and rel.suffix != ".pyc":
                allowed.add(rel)
    for item in list(dst.rglob("*")):
        if (item.is_file() or item.is_symlink()) and item.relative_to(dst) not in allowed:
            item.unlink()
    stale_tpl = dst / "hooks.template.json"
    if stale_tpl.exists() or stale_tpl.is_symlink():
        stale_tpl.unlink()
    for subdir in sorted((p for p in dst.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        try:
            subdir.rmdir()
        except OSError:
            pass


def build_host_config(host: str, *, pin_python: bool | None = True) -> dict[str, Any]:
    """Build portable, zero-lock-in integration payloads for any supported AI host."""
    norm = str(host or "").strip().lower()
    if norm not in SUPPORTED_HOSTS:
        raise ValueError(f"Unsupported host '{host}'. Choose one of {SUPPORTED_HOSTS}.")

    cmd, args = _resolve_mcp_command(pin_python=pin_python)
    if norm == "vscode":
        return {
            "host": "vscode", "default_path": ".vscode/mcp.json", "format": "json",
            "payload": {"servers": {"omnibus": {"type": "stdio", "command": cmd, "args": args}}},
        }
    if norm in {"cursor", "mcp-json"}:
        return {
            "host": norm, "default_path": ".cursor/mcp.json" if norm == "cursor" else "mcp.json",
            "format": "json", "payload": {"mcpServers": {"omnibus": {"command": cmd, "args": args}}},
        }
    if norm == "claude-code":
        def _cc(ev: str) -> list[dict[str, Any]]:
            return [{"type": "command", "command": _resolve_hook_command(ev, host_format="claude-code", pin_python=pin_python)}]
        return {
            "host": "claude-code", "default_path": ".mcp.json", "hooks_path": ".claude/settings.local.json",
            "format": "json", "payload": {"mcpServers": {"omnibus": {"command": cmd, "args": args}}},
            "hooks_payload": {
                "hooks": {
                    "SessionStart": [{"hooks": _cc("session-start")}],
                    "PreInvocation": [{"hooks": _cc("pre-invocation")}],
                    "PreToolUse": [{"matcher": _CLAUDE_PRE_TOOL_MATCHER, "hooks": _cc("pre-tool-use")}],
                    "PostToolUse": [{"matcher": _CLAUDE_POST_TOOL_MATCHER, "hooks": _cc("post-tool-use")}],
                    "Stop": [{"hooks": _cc("stop")}],
                },
            },
        }
    if norm == "codex":
        args_toml = ", ".join(json.dumps(a) for a in args)
        toml_text = f"[mcp_servers.omnibus]\ncommand = {json.dumps(cmd)}\nargs = [{args_toml}]\n"
        return {"host": "codex", "default_path": "~/.codex/config.toml", "format": "toml", "payload_toml": toml_text}

    def _ag(ev: str, timeout: int = 5) -> dict[str, Any]:
        return {"type": "command", "command": _resolve_hook_command(ev, host_format="antigravity", pin_python=pin_python), "timeout": timeout}

    return {
        "host": "antigravity", "default_path": "~/.gemini/config/plugins/omnibus", "format": "plugin-dir",
        "payload": {"mcpServers": {"omnibus": {"command": cmd, "args": args}}},
        "hooks_payload": {
            "omnibus-governance": {
                "SessionStart": [_ag("session-start", timeout=10)],
                "PreInvocation": [_ag("pre-invocation")],
                "PreToolUse": [{"matcher": _ANTIGRAVITY_PRE_TOOL_MATCHER, "hooks": [_ag("pre-tool-use")]}],
                "PostToolUse": [{"matcher": _ANTIGRAVITY_POST_TOOL_MATCHER, "hooks": [_ag("post-tool-use")]}],
                "Stop": [_ag("stop")],
            },
        },
    }


def apply_host_integration(
    host: str,
    *,
    target_dir: Path | None = None,
    source_plugin_dir: Path | None = None,
    pin_python: bool | None = True,
    write: bool = True,
) -> dict[str, Any]:
    """Generate or non-destructively merge integration config for a target AI host."""
    cfg = build_host_config(host, pin_python=pin_python)
    if not write:
        return {"ok": True, "written": [], **cfg}

    norm = cfg["host"]
    written: list[str] = []

    if norm == "antigravity":
        src = Path(source_plugin_dir) if source_plugin_dir is not None else resolve_plugin_dir()
        if not (src / "plugin.json").is_file():
            raise FileNotFoundError(f"Plugin manifest not found in '{src}'.")
        dst = Path(target_dir) if target_dir is not None else (Path.home() / ".gemini" / "config" / "plugins" / "omnibus")
        dst.mkdir(parents=True, exist_ok=True)
        # Update in-place without rmtree on watched root; skip template/bytecode and prune stale files.
        shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*_IGNORED_PLUGIN_PATTERNS))
        atomic_write_text(dst / "mcp_config.json", json.dumps(cfg["payload"], indent=2) + "\n")
        atomic_write_text(dst / "hooks.json", json.dumps(cfg["hooks_payload"], indent=2) + "\n")
        _prune_stale_plugin_files(src, dst)
        written.extend([str(dst / "plugin.json"), str(dst / "mcp_config.json"), str(dst / "hooks.json")])
        return {"ok": True, "host": norm, "installed_to": str(dst), "written": written}

    if norm == "codex":
        out_path = (Path(target_dir) / "config.toml") if target_dir is not None else (Path.home() / ".codex" / "config.toml")
        existing = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""
        atomic_write_text(out_path, _merge_codex_toml(existing, cfg["payload_toml"]))
        return {"ok": True, "host": norm, "written": [str(out_path)], "toml": cfg["payload_toml"]}

    base = Path(target_dir) if target_dir is not None else Path.cwd()
    out_path = base / cfg["default_path"]
    section_key = "servers" if norm == "vscode" else "mcpServers"
    _merge_mcp_json_file(out_path, section_key, cfg["payload"][section_key]["omnibus"])
    written.append(str(out_path))
    if norm == "claude-code" and "hooks_payload" in cfg:
        hooks_out = base / cfg["hooks_path"]
        _merge_claude_hooks_file(hooks_out, cfg["hooks_payload"]["hooks"])
        written.append(str(hooks_out))
    return {"ok": True, "host": norm, "written": written}


def uninstall_host_integration(host: str, *, target_dir: Path | None = None) -> dict[str, Any]:
    """Remove only Omnibus integration entries for ``host`` while preserving unrelated user config."""
    norm = str(host or "").strip().lower()
    if norm not in SUPPORTED_HOSTS:
        raise ValueError(f"Unsupported host '{host}'. Choose one of {SUPPORTED_HOSTS}.")
    removed: list[str] = []
    updated: list[str] = []

    if norm == "antigravity":
        dst = Path(target_dir) if target_dir is not None else (Path.home() / ".gemini" / "config" / "plugins" / "omnibus")
        if dst.exists() or dst.is_symlink():
            if dst.is_symlink() or dst.is_file():
                dst.unlink()
            else:
                shutil.rmtree(dst)
            removed.append(str(dst))
        return {"ok": True, "host": norm, "removed": removed, "updated": updated}

    if norm == "codex":
        out_path = (Path(target_dir) / "config.toml") if target_dir is not None else (Path.home() / ".codex" / "config.toml")
        if out_path.is_file():
            existing = out_path.read_text(encoding="utf-8")
            stripped = _strip_toml_section(existing, "mcp_servers.omnibus")
            if stripped != existing.replace("\r\n", "\n"):
                if not stripped.strip():
                    out_path.unlink()
                    removed.append(str(out_path))
                else:
                    atomic_write_text(out_path, stripped)
                    updated.append(str(out_path))
        return {"ok": True, "host": norm, "removed": removed, "updated": updated}

    base = Path(target_dir) if target_dir is not None else Path.cwd()
    rel_map = {
        "vscode": (".vscode/mcp.json", "servers"),
        "cursor": (".cursor/mcp.json", "mcpServers"),
        "mcp-json": ("mcp.json", "mcpServers"),
        "claude-code": (".mcp.json", "mcpServers"),
    }
    rel_path, section_key = rel_map[norm]
    mcp_path = base / rel_path
    outcome = _remove_mcp_json_entry(mcp_path, section_key)
    if outcome == "removed":
        removed.append(str(mcp_path))
    elif outcome == "updated":
        updated.append(str(mcp_path))
    if norm == "claude-code":
        hooks_path = base / ".claude" / "settings.local.json"
        h_out = _remove_claude_hooks_entries(hooks_path)
        if h_out == "removed":
            removed.append(str(hooks_path))
        elif h_out == "updated":
            updated.append(str(hooks_path))
    return {"ok": True, "host": norm, "removed": removed, "updated": updated}


def _doctor_check_private_storage(data_dir: Path | str | None) -> dict[str, Any]:
    from omnibus_engine.harvesters.sources import resolve_sources_file
    from omnibus_engine.platform.keystore import omnibus_home

    try:
        home = omnibus_home()
    except Exception as exc:
        return {"name": "private_storage_permissions", "ok": False, "detail": str(exc)}

    adapter = get_platform_adapter()
    candidates = (home / "local.key", resolve_sources_file(home=home), resolve_metrics_path(data_dir), home / "omnibus_metrics.jsonl")
    seen: set[Path] = set()
    checked: list[str] = []
    violations: list[str] = []
    for path in candidates:
        if path in seen or not (path.exists() or path.is_symlink()):
            continue
        seen.add(path)
        checked.append(path.name)
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                violations.append(f"{path}: symlink not permitted")
                continue
            adapter.validate_owned_stat(path, st, forbidden_mode_mask=0o077, error_cls=PermissionError, label=path.name)
        except Exception as exc:
            violations.append(str(exc))
    if violations:
        return {"name": "private_storage_permissions", "ok": False, "detail": "; ".join(violations)}
    detail = f"Checked {len(checked)} private file(s) under '{home}'" if checked else f"No private files yet under '{home}'"
    return {"name": "private_storage_permissions", "ok": True, "detail": detail}


def _doctor_check_hook_guard(tmp_dir: Path) -> dict[str, Any]:
    verdict = evaluate_pre_tool_use(
        {"tool": "read_file", "args": {"Path": "/external/tier/curated-graph.json"}},
        data_dir=tmp_dir, host_format="generic",
    )
    raw_kg_denied = verdict.get("decision") == "deny"
    orig_in, orig_out = sys.stdin, sys.stdout
    buf_out = io.StringIO()
    malformed_closed = False
    try:
        sys.stdin, sys.stdout = io.StringIO("{malformed-json"), buf_out
        rc = hooks_main(["pre-tool-use", "--format", "generic", "--data-dir", str(tmp_dir)])
        parsed: dict[str, Any] = {}
        if buf_out.getvalue().strip():
            try:
                obj = json.loads(buf_out.getvalue().strip())
                if isinstance(obj, dict):
                    parsed = obj
            except ValueError:
                pass
        malformed_closed = (rc != 0) or (parsed.get("decision") == "deny") or (parsed.get("allow") is False)
    except (SystemExit, ValueError, PermissionError):
        malformed_closed = True
    finally:
        sys.stdin, sys.stdout = orig_in, orig_out
    ok = raw_kg_denied and malformed_closed
    detail = "Raw KG read denied and malformed hook JSON fails closed" if ok else f"raw_kg_denied={raw_kg_denied}, malformed_closed={malformed_closed}"
    return {"name": "hook_syntax_and_guard", "ok": ok, "detail": detail}


def _doctor_security_checks(srv: OmnibusMCPServer, tmp_dir: Path) -> list[dict[str, Any]]:
    from omnibus_engine.mcp import server as mcp_server_mod
    from omnibus_engine.mcp.app_ui import load_app_html
    from omnibus_engine.security.mls_lattice import DEFAULT_RANK_BANDS, SecurityLabel

    sec_checks: list[dict[str, Any]] = []

    conf_band = next((b for b in DEFAULT_RANK_BANDS if b.name == "confidential"), None)
    conf_blocked = conf_band is not None and (conf_band.allow_external_cloud is False)
    resolve_fn = getattr(mcp_server_mod, "resolve_mcp_session_clearance", None)
    clr: SecurityLabel | None = None
    if callable(resolve_fn):
        try:
            cand = resolve_fn()
            if isinstance(cand, SecurityLabel):
                clr = cand
        except Exception:
            clr = None
    if clr is None:
        clr = next((getattr(srv, a, None) for a in ("clearance", "session_clearance") if isinstance(getattr(srv, a, None), SecurityLabel)), None)
    clamp_ok = conf_blocked and (clr.rank < 20 if clr is not None else True)
    sec_checks.append({
        "name": "security_cloud_clamp", "ok": clamp_ok,
        "detail": f"confidential_cloud_blocked={conf_blocked}" + (f", session_clearance_rank={clr.rank}" if clr is not None else ""),
    })

    prev_co = os.environ.get("OMNIBUS_COMPANY_KG_FILE")
    os.environ["OMNIBUS_COMPANY_KG_FILE"] = str(tmp_dir / "company-probe.json")
    try:
        rq = srv.handle_request({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "omnibus_queue", "arguments": {"action": "approve", "queue_id": "doctor-probe", "direct": True}}}) or {}
        q_res = rq.get("result") or {}
        q_rej = bool(rq.get("error")) or bool(q_res.get("isError")) or ((q_res.get("structuredContent") or {}).get("ok") is False)
        rn = srv.handle_request({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "omnibus_add_node", "arguments": {"id": "doctor-probe", "label": "Doctor Probe", "tier": "company"}}}) or {}
        n_res = rn.get("result") or {}
        n_rej = bool(rn.get("error")) or bool(n_res.get("isError")) or ((n_res.get("structuredContent") or {}).get("ok") is False)
    finally:
        if prev_co is None:
            os.environ.pop("OMNIBUS_COMPANY_KG_FILE", None)
        else:
            os.environ["OMNIBUS_COMPANY_KG_FILE"] = prev_co
    sec_checks.append({
        "name": "security_mcp_write_boundary", "ok": q_rej and n_rej,
        "detail": f"queue_direct_approve_rejected={q_rej}, company_add_node_rejected={n_rej}",
    })

    html = load_app_html()
    html_clean = not _EXTERNAL_URL_TAG_RE.search(html) and ("http://" not in html) and ("https://" not in html)
    listen_calls: list[Any] = []
    orig_listen = socket.socket.listen

    def _spy_listen(self: socket.socket, *args: Any, **kwargs: Any) -> Any:
        listen_calls.append(args)
        return orig_listen(self, *args, **kwargs)

    socket.socket.listen = _spy_listen  # type: ignore[method-assign]
    try:
        probe_srv = OmnibusMCPServer(data_dir=tmp_dir)
        probe_srv.handle_request({"jsonrpc": "2.0", "id": 20, "method": "initialize", "params": {}})
        probe_srv.handle_request({"jsonrpc": "2.0", "id": 21, "method": "tools/list", "params": {}})
    finally:
        socket.socket.listen = orig_listen  # type: ignore[method-assign]

    airgap_ok, airgap_note = True, "not_installed"
    try:
        from meshworks.airgap import enforce_airgap_socket_trap
    except ImportError:
        enforce_airgap_socket_trap = None
    if enforce_airgap_socket_trap is not None:
        with enforce_airgap_socket_trap():
            try:
                socket.getaddrinfo("example.com", 443)
                airgap_ok, airgap_note = False, "failed_to_block"
            except (PermissionError, RuntimeError):
                airgap_ok, airgap_note = True, "verified"
    sec_checks.append({
        "name": "security_zero_egress", "ok": html_clean and not listen_calls and airgap_ok,
        "detail": f"html_zero_egress={html_clean}, listening_sockets={len(listen_calls)}, airgap_trap={airgap_note}",
    })
    return sec_checks


def run_doctor(*, security: bool = False, workspace: bool = False, workspace_profile: str | None = None, data_dir: Path | str | None = None) -> dict[str, Any]:
    """Run Omnibus operational health and optional live security/workspace boundary self-checks."""
    from omnibus_engine.kg.curator import validate_all_tiers

    checks: list[dict[str, Any]] = []
    try:
        py_exe = _validated_python_executable()
        checks.append({"name": "python_pinning", "ok": True, "detail": f"Pinned interpreter verified: {py_exe}"})
    except (PermissionError, ValueError, OSError) as exc:
        checks.append({"name": "python_pinning", "ok": False, "detail": str(exc)})

    checks.append(_doctor_check_private_storage(data_dir))

    with tempfile.TemporaryDirectory(prefix="omnibus-doctor-") as td:
        tmp_dir = Path(td)
        try:
            srv = OmnibusMCPServer(data_dir=data_dir if data_dir is not None else tmp_dir)
            init_r = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
            list_r = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            proto = ((init_r or {}).get("result") or {}).get("protocolVersion")
            tools = ((list_r or {}).get("result") or {}).get("tools") or []
            checks.append({"name": "mcp_stdio_handshake", "ok": bool(proto) and len(tools) > 0, "detail": f"protocol={proto}, tools={len(tools)}"})
        except Exception as exc:
            srv = OmnibusMCPServer(data_dir=tmp_dir)
            checks.append({"name": "mcp_stdio_handshake", "ok": False, "detail": str(exc)})

        checks.append(_doctor_check_hook_guard(tmp_dir))

        try:
            tier_rep = validate_all_tiers()
            tier_ok = bool(tier_rep.get("ok"))
            checks.append({"name": "tier_validation", "ok": tier_ok, "detail": f"Validated {len(tier_rep.get('tiers') or {})} tier(s); ok={tier_ok}"})
        except Exception as exc:
            checks.append({"name": "tier_validation", "ok": False, "detail": str(exc)})

        if security:
            checks.extend(_doctor_security_checks(srv, tmp_dir))

    ws_report: dict[str, Any] | None = None
    if workspace:
        from omnibus_engine.workflows.workspace_doctor import run_workspace_doctor
        ws_report = run_workspace_doctor(profile=workspace_profile, data_dir=data_dir)
        checks.extend(ws_report.get("checks") or [])

    report: dict[str, Any] = {"ok": all(bool(c.get("ok")) for c in checks), "security_mode": bool(security), "workspace_mode": bool(workspace), "checks": checks}
    if ws_report is not None:
        report["profile"] = ws_report.get("profile")
    return report


def register_integration_commands(subparsers: Any) -> None:
    p_mcp = subparsers.add_parser("mcp", help="Run the portable Omnibus stdio MCP server (open MCP + SEP-1865).")
    p_mcp.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    p_mcp.set_defaults(handler=_cmd_mcp)

    p_hook = subparsers.add_parser("hook", help="Run a vendor-neutral lifecycle hook handler (auto-detects host format).")
    p_hook.add_argument("event", choices=("session-start", "pre-invocation", "pre-tool-use", "post-tool-use", "stop"))
    p_hook.add_argument("--data-dir", default=None, help="Persistent data/metrics directory.")
    p_hook.add_argument("--format", choices=("auto", "generic", "claude-code", "cursor", "antigravity"), default="auto")
    p_hook.set_defaults(handler=_cmd_hook)

    p_met = subparsers.add_parser("metrics", help="Show the Omnibus empirical effectiveness scorecard.")
    p_met.add_argument("--data-dir", default=None, help="Optional metrics directory override.")
    p_met.set_defaults(handler=_cmd_metrics)

    p_int = subparsers.add_parser("integrate", help="Generate or merge MCP/hook adapters for supported AI hosts.")
    p_int.add_argument("host", choices=SUPPORTED_HOSTS, help="Target AI host or generic mcp-json.")
    p_int.add_argument("--target", default=None, help="Target workspace/install directory.")
    p_int.add_argument("--source", default=None, help="Optional plugin source directory (antigravity adapter).")
    p_int.add_argument("--pin-python", dest="pin_python", action="store_true", default=None, help="Pin current Python interpreter path (default).")
    p_int.add_argument("--no-pin-python", dest="pin_python", action="store_false", help="Use bare PATH binaries instead of pinning sys.executable.")
    p_int.add_argument("--print-only", action="store_true", help="Print generated config without writing files.")
    p_int.set_defaults(handler=_cmd_integrate)

    p_un = subparsers.add_parser("uninstall", help="Remove Omnibus integration entries for a host while preserving unrelated config.")
    p_un.add_argument("host", choices=SUPPORTED_HOSTS, help="Target AI host or generic mcp-json.")
    p_un.add_argument("--target", default=None, help="Target workspace/install directory.")
    p_un.set_defaults(handler=_cmd_uninstall)

    p_doc = subparsers.add_parser("doctor", help="Run Omnibus environment, integration, and optional --security/--workspace self-checks.")
    p_doc.add_argument("--security", action="store_true", help="Run live in-process security boundary self-tests.")
    p_doc.add_argument("--workspace", action="store_true", help="Run workspace mount profile, Herdr socket, host MCP, and CWD/git checks.")
    p_doc.add_argument("--profile", default=None, help="Optional workspace mount profile for --workspace.")
    p_doc.add_argument("--data-dir", default=None, help="Optional data/metrics directory override.")
    p_doc.set_defaults(handler=_cmd_doctor)


def _cmd_mcp(args: argparse.Namespace) -> int:
    return serve_stdio(data_dir=args.data_dir)


def _cmd_hook(args: argparse.Namespace) -> int:
    argv = [args.event, "--format", str(args.format)]
    if args.data_dir:
        argv.extend(["--data-dir", str(args.data_dir)])
    return hooks_main(argv)


def _cmd_metrics(args: argparse.Namespace) -> int:
    return _emit(summarize_metrics(data_dir=args.data_dir))


def _cmd_integrate(args: argparse.Namespace) -> int:
    pin = True if args.pin_python is None else bool(args.pin_python)
    return _emit(apply_host_integration(
        args.host,
        target_dir=Path(args.target) if args.target else None,
        source_plugin_dir=Path(args.source) if args.source else None,
        pin_python=pin,
        write=not bool(args.print_only),
    ))


def _cmd_uninstall(args: argparse.Namespace) -> int:
    return _emit(uninstall_host_integration(args.host, target_dir=Path(args.target) if args.target else None))


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(security=bool(args.security), workspace=bool(args.workspace), workspace_profile=args.profile, data_dir=args.data_dir)
    _emit(report)
    return 0 if report["ok"] else 1
