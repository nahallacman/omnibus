# SPDX-License-Identifier: Apache-2.0
"""Offline CI & pre-push verification gate for Omnibus (omnibus-engine) v2."""

from __future__ import annotations

import ast
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import time
import tomllib
from typing import Any, Iterator, Sequence
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
MAX_MODULE_LOC = 700

_LEGACY_ROOTS = ("omnibus_engine", "brain_engine", "engine", "bridge", "tooling", "plugins/herdr-neon-cockpit")
_PRIVATE_FORBIDDEN_PATHS = (".gitlab-ci.yml", ".ci-wheelhouse", ".agents", ".ai", ".gemini", "AGENTS.md", "GEMINI.md")
_TEXT_SUFFIXES = frozenset({".py", ".cjs", ".json", ".yml", ".yaml", ".toml", ".md", ".txt", ".sh", ".in", ".svg", ".html"})
_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"})
def _load_public_hygiene_module() -> Any:
    """Load ``omnibus_engine.security.public_hygiene`` for shared generic and local-only hygiene rules."""
    src_str = str(SRC_DIR)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        from omnibus_engine.security import public_hygiene as mod

        return mod
    except ImportError:
        mod_path = SRC_DIR / "omnibus_engine" / "security" / "public_hygiene.py"
        spec = importlib.util.spec_from_file_location("omnibus_ci_verify_public_hygiene", mod_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load public_hygiene module from {mod_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


_PUBLIC_HYGIENE = _load_public_hygiene_module()
_OPSEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = _PUBLIC_HYGIENE.OPSEC_PATTERNS
_LEGACY_ENGINE_CLI_RE = re.compile(r"(?<![A-Za-z0-9_])engine\.cli(?![A-Za-z0-9_])")
_ZOMBIE_TOKENS = ("sub_hydrogen", "hydrogen_local", "hydrogen_cast")
_ALLOWED_PLUGIN_KEYS = frozenset({
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
})
_KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_ALLOWED_HOOK_EVENTS = frozenset({
    "SessionStart",
    "PreInvocation",
    "PreToolUse",
    "PostToolUse",
    "PostInvocation",
    "Stop",
})
_GROUPED_HOOK_EVENTS = frozenset({"PreToolUse", "PostToolUse"})
_FLAT_HOOK_EVENTS = frozenset({"SessionStart", "PreInvocation", "PostInvocation", "Stop"})
_BUNDLE_SKIP_NAMES = frozenset({"__pycache__", ".DS_Store"})
_BUNDLE_SKIP_SUFFIXES = frozenset({".pyc", ".pyo"})


def _bootstrap_import_paths() -> str:
    """Resolve ``src/`` and ``meshworks`` (site-packages first, sibling fallback for local dev)."""
    for _p in (str(REPO_ROOT), str(SRC_DIR)):
        if _p not in sys.path:
            sys.path.insert(0, _p)

    mw_path = ""
    try:
        import meshworks  # noqa: F401
        mw_path = str(Path(meshworks.__file__).resolve().parents[1])
    except ImportError:
        candidates: list[Path | None] = [
            Path(os.environ["OMNIBUS_MESHWORKS_SRC"]) if os.environ.get("OMNIBUS_MESHWORKS_SRC") else None,
            REPO_ROOT.parent / "meshworks" / "src",
            REPO_ROOT.parent.parent / "meshworks" / "src",
            REPO_ROOT.parent.parent.parent / "meshworks" / "src",
        ]
        sibling_wt = REPO_ROOT.parent.parent / "meshworks"
        if sibling_wt.is_dir():
            candidates.extend(sorted(sibling_wt.glob("*/src")))
        for cand in candidates:
            if cand is not None and (cand / "meshworks" / "__init__.py").is_file():
                sys.path.insert(0, str(cand))
                mw_path = str(cand)
                break
        try:
            import meshworks  # noqa: F401
        except ImportError:
            mw_path = ""

    py_paths = [str(SRC_DIR)]
    if mw_path and mw_path not in py_paths:
        py_paths.append(mw_path)
    existing_pp = os.environ.get("PYTHONPATH", "").strip()
    if existing_pp:
        py_paths.append(existing_pp)
    os.environ["PYTHONPATH"] = os.pathsep.join(py_paths)
    os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost,::1")
    return mw_path


def _iter_repo_files(roots: tuple[Path, ...]) -> list[Path]:
    out: list[Path] = []
    for root in roots:
        if root.is_file():
            out.append(root)
            continue
        if not root.is_dir():
            continue
        for item in sorted(root.rglob("*")):
            if any(part in _SKIP_DIRS for part in item.parts):
                continue
            if item.is_file():
                out.append(item)
    return out


def verify_lf_endings() -> list[str]:
    targets = _iter_repo_files((
        SRC_DIR,
        REPO_ROOT / "config",
        REPO_ROOT / "containers",
        REPO_ROOT / "docs",
        REPO_ROOT / "example-repos",
        REPO_ROOT / "packaging",
        REPO_ROOT / "plugin",
        REPO_ROOT / "scripts",
        REPO_ROOT / "tests",
        REPO_ROOT / ".github",
        REPO_ROOT / ".pre-commit-config.yaml",
        REPO_ROOT / ".pre-commit-hooks.yaml",
        REPO_ROOT / ".release-it.json",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "requirements.txt",
        REPO_ROOT / "MANIFEST.in",
        REPO_ROOT / ".gitignore",
        REPO_ROOT / "README.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "PRIVACY.md",
        REPO_ROOT / "NOTICE.md",
        REPO_ROOT / "omnibus",
    ))
    crlf_files: list[str] = []
    for path in targets:
        if path.suffix.lower() in _TEXT_SUFFIXES or path.name in {"omnibus", "Dockerfile.api", ".gitignore"}:
            if b"\r\n" in path.read_bytes():
                crlf_files.append(path.relative_to(REPO_ROOT).as_posix())
    return crlf_files


def scan_public_leak_text(
    rel: str,
    text: str,
    *,
    extra_rules: Sequence[tuple[str, re.Pattern[str], frozenset[str]]] | None = None,
    rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True,
) -> list[str]:
    """Scan a repository-relative path and text body against generic and optional local-only rules."""
    findings: list[str] = []
    if _PUBLIC_HYGIENE.is_forbidden_local_rules_path(rel):
        findings.append(f"{rel}: matched forbidden_local_rules_file")
    if extra_rules is not None and rules_files is None:
        local_rules = tuple(extra_rules)
    else:
        disk_rules = _PUBLIC_HYGIENE.load_local_hygiene_rules(
            repo_root=REPO_ROOT,
            explicit_files=rules_files,
            include_defaults=include_default_local_rules,
        )
        local_rules = disk_rules + (tuple(extra_rules) if extra_rules is not None else ())
    for rule_name, pattern, targets in _PUBLIC_HYGIENE.GENERIC_HYGIENE_PATTERNS + local_rules:
        hit_path = "path" in targets and bool(pattern.search(rel))
        hit_content = "content" in targets and bool(pattern.search(text))
        if hit_path or hit_content:
            findings.append(f"{rel}: matched {rule_name}")
    return findings


def verify_opsec_and_zero_leaks(
    *,
    rules_files: Sequence[Path | str] | None = None,
    include_default_local_rules: bool = True,
) -> list[str]:
    scan_targets = _iter_repo_files((
        SRC_DIR,
        REPO_ROOT / "config",
        REPO_ROOT / "containers",
        REPO_ROOT / "docs",
        REPO_ROOT / "example-repos",
        REPO_ROOT / "packaging",
        REPO_ROOT / "plugin",
        REPO_ROOT / "scripts",
        REPO_ROOT / ".github",
        REPO_ROOT / ".pre-commit-config.yaml",
        REPO_ROOT / ".pre-commit-hooks.yaml",
        REPO_ROOT / ".release-it.json",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "requirements.txt",
        REPO_ROOT / "README.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "PRIVACY.md",
        REPO_ROOT / "NOTICE.md",
        REPO_ROOT / "tests",
    ))
    local_rules = _PUBLIC_HYGIENE.load_local_hygiene_rules(
        repo_root=REPO_ROOT,
        explicit_files=rules_files,
        include_defaults=include_default_local_rules,
    )
    findings: list[str] = []
    for path in scan_targets:
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(REPO_ROOT).as_posix()
        findings.extend(scan_public_leak_text(rel, text, extra_rules=local_rules))
    return findings


def verify_v2_module_constraints() -> dict[str, object]:
    errors: list[str] = []
    for legacy in _LEGACY_ROOTS:
        if (REPO_ROOT / legacy).exists():
            errors.append(f"Legacy directory still present: {legacy}")

    py_files = sorted((SRC_DIR / "omnibus_engine").rglob("*.py"))
    max_loc = 0
    max_loc_file = ""
    adapter_rel = "src/omnibus_engine/platform/adapter.py"

    for path in py_files:
        rel = path.relative_to(REPO_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        loc = len(lines)
        if loc > max_loc:
            max_loc = loc
            max_loc_file = rel
        if loc > MAX_MODULE_LOC:
            errors.append(f"Module exceeds {MAX_MODULE_LOC} LOC cap: {rel} ({loc} LOC)")

        if not text.startswith("# SPDX-License-Identifier: Apache-2.0"):
            errors.append(f"Missing SPDX Apache-2.0 header: {rel}")

        low = text.lower()
        for zombie in _ZOMBIE_TOKENS:
            if zombie in low:
                errors.append(f"Zombie token '{zombie}' found in {rel}")

        if rel != adapter_rel:
            tree = ast.parse(text, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    # Enforce single OS-branching site inside platform/adapter.py.
                    if (node.value.id == "os" and node.attr == "name") or (
                        node.value.id == "sys" and node.attr == "platform"
                    ):
                        errors.append(f"Direct {node.value.id}.{node.attr} usage outside {adapter_rel}: {rel}")

    cast_cfg = REPO_ROOT / "config" / "cast-models.json"
    if cast_cfg.is_file():
        cfg_text = cast_cfg.read_text(encoding="utf-8").lower()
        for zombie in _ZOMBIE_TOKENS:
            if zombie in cfg_text:
                errors.append(f"Zombie token '{zombie}' found in config/cast-models.json")

    return {
        "ok": len(errors) == 0,
        "module_count": len(py_files),
        "max_loc": max_loc,
        "max_loc_file": max_loc_file,
        "errors": errors,
    }


def _validate_hook_handler(handler: object, context: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(handler, dict):
        return [f"{context}: handler must be a JSON object"]
    if "matcher" in handler or "hooks" in handler:
        errs.append(f"{context}: flat event handler must not contain 'matcher' or 'hooks' wrapper keys")
    h_type = handler.get("type", "command")
    if h_type != "command":
        errs.append(f"{context}: unsupported handler type {h_type!r} (only 'command' is supported)")
    cmd = handler.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        errs.append(f"{context}: handler must declare a non-empty string 'command'")
    if "timeout" in handler:
        timeout = handler["timeout"]
        # Reject booleans (isinstance(True, int) is True in Python) and non-positive timeouts.
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            errs.append(f"{context}: handler 'timeout' must be a positive integer")
    return errs


def _validate_hooks_manifest(hooks_data: object, label: str) -> list[str]:
    """Validate Antigravity protojson lifecycle hook manifest structure."""
    errs: list[str] = []
    if not isinstance(hooks_data, dict) or not hooks_data:
        return [f"{label}: root must be a non-empty JSON object of named hooks"]

    for hook_name, spec in hooks_data.items():
        if not isinstance(hook_name, str) or not hook_name.strip():
            errs.append(f"{label}: top-level hook names must be non-empty strings")
            continue
        if not isinstance(spec, dict):
            errs.append(f"{label}.{hook_name}: hook spec must be a JSON object")
            continue
        unknown_spec_keys = sorted(set(spec.keys()) - (_ALLOWED_HOOK_EVENTS | {"enabled"}))
        if unknown_spec_keys:
            errs.append(f"{label}.{hook_name}: invalid hook event/config keys: {unknown_spec_keys}")
        if "enabled" in spec and not isinstance(spec["enabled"], bool):
            errs.append(f"{label}.{hook_name}.enabled: must be a boolean")

        for event_name, entries in spec.items():
            if event_name == "enabled" or event_name not in _ALLOWED_HOOK_EVENTS:
                continue
            if not isinstance(entries, list) or not entries:
                errs.append(f"{label}.{hook_name}.{event_name}: must be a non-empty array")
                continue
            if event_name in _GROUPED_HOOK_EVENTS:
                for idx, group in enumerate(entries):
                    ctx = f"{label}.{hook_name}.{event_name}[{idx}]"
                    if not isinstance(group, dict):
                        errs.append(f"{ctx}: grouped tool event entry must be an object with 'matcher' and 'hooks'")
                        continue
                    matcher = group.get("matcher")
                    if not isinstance(matcher, str):
                        errs.append(f"{ctx}: missing string 'matcher'")
                    elif matcher and matcher != "*":
                        try:
                            re.compile(matcher)
                        except re.error as exc:
                            errs.append(f"{ctx}: invalid matcher regex {matcher!r}: {exc}")
                    sub_hooks = group.get("hooks")
                    if not isinstance(sub_hooks, list) or not sub_hooks:
                        errs.append(f"{ctx}: missing non-empty 'hooks' handler array")
                    else:
                        for h_idx, handler in enumerate(sub_hooks):
                            errs.extend(_validate_hook_handler(handler, f"{ctx}.hooks[{h_idx}]"))
            elif event_name in _FLAT_HOOK_EVENTS:
                for idx, handler in enumerate(entries):
                    errs.extend(_validate_hook_handler(handler, f"{label}.{hook_name}.{event_name}[{idx}]"))

    gov = hooks_data.get("omnibus-governance")
    if not isinstance(gov, dict) or not gov.get("SessionStart") or not gov.get("PreToolUse"):
        errs.append(f"{label}: 'omnibus-governance' must declare SessionStart and PreToolUse handlers")
    return errs


def _iter_plugin_rel_files(root_dir: Path, *, ignore_init: bool = False) -> list[Path]:
    out: list[Path] = []
    if not root_dir.is_dir():
        return out
    for item in sorted(root_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(root_dir)
        # Ignore bytecode caches, OS metadata, and the package marker inside plugin_bundle/.
        if any(part in _BUNDLE_SKIP_NAMES for part in rel.parts) or item.suffix.lower() in _BUNDLE_SKIP_SUFFIXES:
            continue
        if ignore_init and rel.as_posix() == "__init__.py":
            continue
        out.append(rel)
    return out


def _verify_precommit_hygiene_files() -> list[str]:
    """Verify pre-commit YAML configs, absence of legacy engine.cli refs, and lint_public_hygiene.py syntax/SPDX."""
    errs: list[str] = []
    hygiene_script = REPO_ROOT / "scripts" / "lint_public_hygiene.py"
    if not hygiene_script.is_file():
        errs.append("Missing public hygiene CLI script: scripts/lint_public_hygiene.py")
    else:
        script_text = hygiene_script.read_text(encoding="utf-8")
        if not any("SPDX-License-Identifier: Apache-2.0" in line for line in script_text.splitlines()[:2]):
            errs.append("Missing SPDX Apache-2.0 header in scripts/lint_public_hygiene.py")
        try:
            ast.parse(script_text, filename="scripts/lint_public_hygiene.py")
        except SyntaxError as exc:
            errs.append(f"Syntax error in scripts/lint_public_hygiene.py: {exc}")

    try:
        import yaml
    except ImportError as exc:
        return [*errs, f"PyYAML is required to validate pre-commit manifests: {exc}"]

    for rel, expected_kind in ((".pre-commit-config.yaml", dict), (".pre-commit-hooks.yaml", list)):
        cfg_path = REPO_ROOT / rel
        if not cfg_path.is_file():
            errs.append(f"Missing pre-commit manifest: {rel}")
            continue
        raw_text = cfg_path.read_text(encoding="utf-8")
        if not raw_text.startswith("# SPDX-License-Identifier: Apache-2.0"):
            errs.append(f"Missing SPDX Apache-2.0 header in {rel}")
        if _LEGACY_ENGINE_CLI_RE.search(raw_text):
            errs.append(f"{rel} must not reference legacy 'engine.cli'")
        try:
            parsed = yaml.safe_load(raw_text)
        except Exception as exc:
            errs.append(f"Failed to parse {rel} as YAML: {exc}")
            continue
        if not isinstance(parsed, expected_kind):
            errs.append(f"{rel} root must parse as a {expected_kind.__name__}")
        elif rel == ".pre-commit-config.yaml" and not isinstance(parsed.get("repos"), list):
            errs.append(".pre-commit-config.yaml must declare a 'repos' list")
        elif rel == ".pre-commit-hooks.yaml" and not parsed:
            errs.append(".pre-commit-hooks.yaml must declare at least one hook")

    gitignore_path = REPO_ROOT / ".gitignore"
    if not gitignore_path.is_file():
        errs.append("Missing root .gitignore")
    else:
        gi_entries = {line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()}
        if _PUBLIC_HYGIENE.LOCAL_RULES_REPO_FILENAME not in gi_entries:
            errs.append(
                f".gitignore must ignore '{_PUBLIC_HYGIENE.LOCAL_RULES_REPO_FILENAME}' so local hygiene rules are never committed"
            )
    return errs


def verify_plugin_and_public_hygiene() -> dict[str, object]:
    """Validate Antigravity plugin manifest schema, hooks, wheel bundle parity, and public repo boundary."""
    errors: list[str] = []
    for forbidden in _PRIVATE_FORBIDDEN_PATHS:
        if (REPO_ROOT / forbidden).exists():
            errors.append(f"Private/internal path must not exist in public repo: {forbidden}")

    pyproject_version = ""
    pyproject_path = REPO_ROOT / "pyproject.toml"
    if pyproject_path.is_file():
        pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        pyproject_version = str((pyproject_data.get("project") or {}).get("version") or "").strip()

    plugin_dir = REPO_ROOT / "plugin"
    manifest_path = plugin_dir / "plugin.json"
    skills_count = 0
    agents_count = 0
    bundle_files_count = 0
    hooks_source = ""
    if not manifest_path.is_file():
        errors.append("Missing plugin/plugin.json")
    else:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        unknown_keys = sorted(set(manifest.keys()) - _ALLOWED_PLUGIN_KEYS)
        if unknown_keys:
            errors.append(f"Unknown top-level keys in plugin/plugin.json: {unknown_keys}")
        name = str(manifest.get("name") or "")
        if not _KEBAB_RE.match(name):
            errors.append(f"Invalid kebab-case plugin name: {name!r}")
        manifest_version = str(manifest.get("version") or "").strip()
        if pyproject_version and manifest_version != pyproject_version:
            errors.append(
                f"plugin/plugin.json version ({manifest_version!r}) does not match pyproject.toml ({pyproject_version!r})"
            )
        if not str(manifest.get("description") or "").strip():
            errors.append("Missing plugin description")
        logo_rel = str(manifest.get("logo") or "")
        if logo_rel:
            logo_path = plugin_dir / logo_rel
            # Reject absolute paths or parent escapes on relative plugin logo assets.
            if Path(logo_rel).is_absolute() or ".." in Path(logo_rel).parts or not logo_path.is_file():
                errors.append(f"Invalid or missing plugin logo: {logo_rel!r}")
        prompts = manifest.get("suggestedPrompts") or []
        if not isinstance(prompts, list) or not (1 <= len(prompts) <= 3):
            errors.append("plugin.json suggestedPrompts must contain 1 to 3 non-empty prompts")

        skills = sorted((plugin_dir / "skills").glob("*/SKILL.md"))
        agents = sorted((plugin_dir / "agents").glob("*.md"))
        skills_count = len(skills)
        agents_count = len(agents)
        if skills_count < 1:
            errors.append("plugin/skills/ must contain at least one SKILL.md")
        if agents_count < 1:
            errors.append("plugin/agents/ must contain at least one agent markdown file")
        if not (plugin_dir / "rules" / "AGENTS.md").is_file():
            errors.append("Missing plugin/rules/AGENTS.md")
        else:
            rules_words = len((plugin_dir / "rules" / "AGENTS.md").read_text(encoding="utf-8").split())
            if rules_words > 150:
                errors.append(f"plugin/rules/AGENTS.md exceeds 150-word always-on budget ({rules_words} words)")
        if not (REPO_ROOT / "PRIVACY.md").is_file():
            errors.append("Missing root PRIVACY.md disclosure document")
        if not (REPO_ROOT / "SECURITY.md").is_file():
            errors.append("Missing root SECURITY.md policy document")
        notice_path = REPO_ROOT / "NOTICE.md"
        if not notice_path.is_file():
            errors.append("Missing root NOTICE.md third-party license notice")
        else:
            notice_text = notice_path.read_text(encoding="utf-8")
            for required_license_token in ("cryptography", "PyJWT", "PyYAML", "LGPL-3.0"):
                if required_license_token not in notice_text:
                    errors.append(
                        f"NOTICE.md missing required third-party license disclosure: {required_license_token!r}"
                    )

        mcp_cfg_path = plugin_dir / "mcp_config.json"
        if not mcp_cfg_path.is_file():
            errors.append("Missing plugin/mcp_config.json")
        else:
            mcp_cfg = json.loads(mcp_cfg_path.read_text(encoding="utf-8"))
            servers = mcp_cfg.get("mcpServers") if isinstance(mcp_cfg, dict) else None
            if not isinstance(servers, dict) or not servers:
                errors.append("plugin/mcp_config.json must declare a non-empty mcpServers map")
            else:
                if "omnibus" not in servers:
                    errors.append("plugin/mcp_config.json must declare mcpServers.omnibus")
                for srv_name, srv_cfg in servers.items():
                    # Enforce plugin-prefixed MCP server names to prevent global namespace collisions.
                    if name and not (srv_name == name or srv_name.startswith(f"{name}-") or srv_name.startswith(f"{name}_")):
                        errors.append(f"plugin/mcp_config.json server {srv_name!r} must be namespaced with plugin name {name!r}")
                    if not isinstance(srv_cfg, dict) or not (
                        str(srv_cfg.get("command") or "").strip() or str(srv_cfg.get("url") or "").strip()
                    ):
                        errors.append(f"plugin/mcp_config.json server {srv_name!r} must declare 'command' or 'url'")

        hooks_tpl_path = plugin_dir / "hooks.template.json"
        hooks_live_path = plugin_dir / "hooks.json"
        if not hooks_tpl_path.is_file() and not hooks_live_path.is_file():
            errors.append("Missing plugin/hooks.template.json (or plugin/hooks.json)")
        else:
            hooks_source = "hooks.json" if hooks_live_path.is_file() else "hooks.template.json"
            live_data: object | None = None
            tpl_data: object | None = None
            if hooks_live_path.is_file():
                live_data = json.loads(hooks_live_path.read_text(encoding="utf-8"))
                errors.extend(_validate_hooks_manifest(live_data, "plugin/hooks.json"))
            if hooks_tpl_path.is_file():
                tpl_data = json.loads(hooks_tpl_path.read_text(encoding="utf-8"))
                errors.extend(_validate_hooks_manifest(tpl_data, "plugin/hooks.template.json"))
            if live_data is not None and tpl_data is not None and live_data != tpl_data:
                errors.append("plugin/hooks.json and plugin/hooks.template.json have drifted")

        marketplace_tpl_path = plugin_dir / "marketplace.template.json"
        if not marketplace_tpl_path.is_file():
            errors.append("Missing plugin/marketplace.template.json")
        else:
            mkt = json.loads(marketplace_tpl_path.read_text(encoding="utf-8"))
            mkt_plugins = mkt.get("plugins") if isinstance(mkt, dict) else None
            if not isinstance(mkt, dict) or not str(mkt.get("name") or "").strip() or not isinstance(mkt_plugins, list):
                errors.append("plugin/marketplace.template.json must declare 'name' and 'plugins' list")
            else:
                omnibus_entries = [p for p in mkt_plugins if isinstance(p, dict) and p.get("name") == "omnibus"]
                if len(omnibus_entries) != 1:
                    errors.append("plugin/marketplace.template.json must register exactly one 'omnibus' plugin entry")
                else:
                    entry = omnibus_entries[0]
                    if pyproject_version and str(entry.get("version") or "") != pyproject_version:
                        errors.append(
                            f"plugin/marketplace.template.json version ({entry.get('version')!r}) != pyproject.toml ({pyproject_version!r})"
                        )
                    src_obj = entry.get("source")
                    if not isinstance(src_obj, dict) or src_obj.get("path") != "plugin":
                        errors.append("plugin/marketplace.template.json omnibus entry must set source.path = 'plugin'")
                    elif pyproject_version and str(src_obj.get("ref") or "") != f"v{pyproject_version}":
                        errors.append(
                            f"plugin/marketplace.template.json source.ref ({src_obj.get('ref')!r}) != 'v{pyproject_version}'"
                        )

        bundle_dir = SRC_DIR / "omnibus_engine" / "plugin_bundle"
        if not bundle_dir.is_dir():
            errors.append("Missing wheel plugin bundle mirror: src/omnibus_engine/plugin_bundle/")
        else:
            bundle_init = bundle_dir / "__init__.py"
            if not bundle_init.is_file():
                errors.append("Missing src/omnibus_engine/plugin_bundle/__init__.py")
            src_rels = _iter_plugin_rel_files(plugin_dir, ignore_init=False)
            dst_rels = _iter_plugin_rel_files(bundle_dir, ignore_init=True)
            bundle_files_count = len(src_rels)
            src_names = {rel.as_posix() for rel in src_rels}
            dst_names = {rel.as_posix() for rel in dst_rels}
            for rel in src_rels:
                rel_posix = rel.as_posix()
                src_file = plugin_dir / rel
                dst_file = bundle_dir / rel
                if not dst_file.is_file():
                    errors.append(f"Missing plugin_bundle mirror file: src/omnibus_engine/plugin_bundle/{rel_posix}")
                elif src_file.read_bytes() != dst_file.read_bytes():
                    errors.append(f"Byte mismatch between plugin/{rel_posix} and src/omnibus_engine/plugin_bundle/{rel_posix}")
            for extra in sorted(dst_names - src_names):
                errors.append(f"Stale extra file in src/omnibus_engine/plugin_bundle/{extra} not found in plugin/")

        app_html_path = SRC_DIR / "omnibus_engine" / "mcp" / "assets" / "omnibus-app.html"
        if not app_html_path.is_file():
            errors.append("Missing bundled MCP App HTML: src/omnibus_engine/mcp/assets/omnibus-app.html")
        else:
            html_text = app_html_path.read_text(encoding="utf-8")
            if _find_ui_external_urls(html_text):
                errors.append("Bundled MCP App HTML must not contain external or protocol-relative URLs (air-gap CSP violation)")
            for required_html_guard in (
                "event.source !== window.parent",
                'msg.jsonrpc !== "2.0"',
                'data-theme="light"',
                "ui/notifications/size-changed",
            ):
                if required_html_guard not in html_text:
                    errors.append(
                        f"Bundled MCP App HTML missing required SEP-1865 security/UI guard: {required_html_guard!r}"
                    )

        try:
            from omnibus_engine.mcp.tool_schemas import TOOL_DEFINITIONS as _mcp_tools
            required_ann_keys = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
            for tdef in _mcp_tools:
                tname = str(tdef.get("name") or "<unknown>")
                ann = tdef.get("annotations")
                if not isinstance(ann, dict):
                    errors.append(f"MCP tool {tname!r} missing 'annotations' object")
                    continue
                for akey in required_ann_keys:
                    if not isinstance(ann.get(akey), bool):
                        errors.append(f"MCP tool {tname!r} annotation {akey!r} must be a boolean")
            # Enforce jargon-free public MCP schemas across the full serialized TOOL_DEFINITIONS payload.
            serialized_tools_json = json.dumps(_mcp_tools, sort_keys=True).lower()
            for forbidden_jargon in ("jev", "graphify"):
                if forbidden_jargon in serialized_tools_json:
                    offending_tools = [
                        str(tdef.get("name") or "<unknown>")
                        for tdef in _mcp_tools
                        if forbidden_jargon in json.dumps(tdef, sort_keys=True).lower()
                    ]
                    errors.append(
                        f"Internal jargon {forbidden_jargon!r} leaked in serialized MCP TOOL_DEFINITIONS "
                        f"(tools: {', '.join(offending_tools) or 'unknown'})"
                    )
        except Exception as exc:
            errors.append(f"Unable to verify MCP tool annotations: {exc}")

    errors.extend(_verify_precommit_hygiene_files())

    return {
        "ok": len(errors) == 0,
        "plugin_skills": skills_count,
        "plugin_agents": agents_count,
        "plugin_bundle_files": bundle_files_count,
        "hooks_manifest_source": hooks_source,
        "errors": errors,
    }


_WORKFLOW_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)
_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
_FORBIDDEN_PYPI_SECRET_RE = re.compile(r"\b(?:PYPI_API_TOKEN|TWINE_PASSWORD|TWINE_USERNAME)\b")
_UI_HTTP_URL_RE = re.compile(r"(?i)https?://")
# Reject protocol-relative URLs in HTML/CSS/fetch sinks while allowing ordinary JS // comments.
_UI_PROTOCOL_RELATIVE_URL_RE = re.compile(
    r"""(?i)(?:\b(?:src|href)\s*=\s*["']?//|\burl\(\s*["']?//|\bfetch\(\s*["'`]//)"""
)


def _find_ui_external_urls(html_text: str) -> list[str]:
    """Return any external http(s):// or protocol-relative // URL sinks found in MCP App HTML."""
    hits: list[str] = []
    for match in _UI_HTTP_URL_RE.finditer(html_text):
        hits.append(match.group(0))
    for match in _UI_PROTOCOL_RELATIVE_URL_RE.finditer(html_text):
        hits.append(match.group(0))
    return hits


def _check_oidc_id_token_job_scoped(wf_text: str, wf_label: str, *, require_oidc_job: bool = True) -> list[str]:
    """Parse workflow YAML and enforce that 'id-token: write' is strictly job-scoped, never workflow-level."""
    errs: list[str] = []
    try:
        import yaml

        doc = yaml.safe_load(wf_text)
    except Exception as exc:
        return [f"{wf_label}: failed to parse workflow YAML: {exc}"]
    if not isinstance(doc, dict):
        return [f"{wf_label}: workflow YAML root must be a mapping"]

    top_perms = doc.get("permissions")
    if isinstance(top_perms, str) and top_perms.strip().lower() in {"write-all", "write"}:
        errs.append(f"{wf_label}: workflow-level permissions must not grant '{top_perms}'")
    elif isinstance(top_perms, dict) and str(top_perms.get("id-token") or "").strip().lower() == "write":
        errs.append(f"{wf_label}: 'id-token: write' must be job-scoped, not declared at workflow top level")

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errs.append(f"{wf_label}: workflow must define a non-empty 'jobs' mapping")
        return errs

    # Only attestations: write is permitted alongside id-token: write because
    # actions/attest-build-provenance requires both scopes to mint and store SLSA attestations.
    allowed_oidc_write_scopes = frozenset({"id-token", "attestations"})
    oidc_jobs: list[str] = []
    for job_name, job_cfg in jobs.items():
        if not isinstance(job_cfg, dict):
            continue
        jperms = job_cfg.get("permissions")
        if isinstance(jperms, dict) and str(jperms.get("id-token") or "").strip().lower() == "write":
            oidc_jobs.append(str(job_name))
            # Block broad write scopes (e.g. contents, packages, actions, security-events) on OIDC jobs;
            # allow only id-token and attestations (required by actions/attest-build-provenance).
            extra_writes = [
                k for k, v in jperms.items()
                if k not in allowed_oidc_write_scopes and str(v or "").strip().lower() == "write"
            ]
            if extra_writes:
                errs.append(f"{wf_label}: OIDC job '{job_name}' grants unexpected extra write permissions: {extra_writes}")

    if require_oidc_job and not oidc_jobs:
        errs.append(f"{wf_label}: must declare job-scoped 'id-token: write' for OIDC Trusted Publishing")
    return errs


def verify_tier2_plugin_publishing() -> dict[str, object]:
    """Verify Tier 2 runtime shims, SHA-pinned OIDC workflows, and offline root dist build."""
    errors: list[str] = []
    tier2_scripts = (
        "scripts/plugin_dist/bootstrap_mcp.py",
        "scripts/plugin_dist/run_hook.py",
        "scripts/build_plugin_dist.py",
    )
    for rel in tier2_scripts:
        path = REPO_ROOT / rel
        if not path.is_file():
            errors.append(f"Missing Tier 2 script: {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        if not any("SPDX-License-Identifier: Apache-2.0" in line for line in text.splitlines()[:2]):
            errors.append(f"Missing SPDX Apache-2.0 header in {rel}")
        try:
            ast.parse(text, filename=rel)
        except SyntaxError as exc:
            errors.append(f"Syntax error in {rel}: {exc}")

    launcher_rel = "scripts/plugin_dist/launch_python.cjs"
    launcher_path = REPO_ROOT / launcher_rel
    if not launcher_path.is_file():
        errors.append(f"Missing Tier 2 cross-OS launcher shim: {launcher_rel}")
    else:
        launcher_text = launcher_path.read_text(encoding="utf-8")
        if not any("SPDX-License-Identifier: Apache-2.0" in line for line in launcher_text.splitlines()[:2]):
            errors.append(f"Missing SPDX Apache-2.0 header in {launcher_rel}")

    workflow_files = (
        ".github/workflows/ci.yml",
        ".github/workflows/publish-pypi.yml",
        ".github/workflows/publish-plugin-dist.yml",
    )
    pinned_uses_count = 0
    for wf_rel in workflow_files:
        wf_path = REPO_ROOT / wf_rel
        if not wf_path.is_file():
            errors.append(f"Missing GitHub Actions workflow: {wf_rel}")
            continue
        wf_text = wf_path.read_text(encoding="utf-8")
        if not wf_text.startswith("# SPDX-License-Identifier: Apache-2.0"):
            errors.append(f"Missing SPDX Apache-2.0 header in {wf_rel}")
        uses_refs = _WORKFLOW_USES_RE.findall(wf_text)
        for ref in uses_refs:
            pinned_uses_count += 1
            if ref.startswith("./.github/workflows/"):
                # Local repo-relative reusable workflows run at the caller's exact commit SHA;
                # reject path traversal and verify the referenced workflow file exists in REPO_ROOT.
                rel_target = Path(ref[2:])
                target_path = (REPO_ROOT / rel_target).resolve()
                try:
                    target_path.relative_to(REPO_ROOT.resolve())
                except ValueError:
                    errors.append(f"Escaped local reusable workflow reference in {wf_rel}: {ref}")
                    continue
                if ".." in rel_target.parts or not target_path.is_file():
                    errors.append(f"Missing local reusable workflow target in {wf_rel}: {ref}")
                continue
            if not _SHA_PIN_RE.search(ref):
                errors.append(f"Unpinned GitHub Action reference in {wf_rel}: {ref}")

    dependabot_path = REPO_ROOT / ".github" / "dependabot.yml"
    if not dependabot_path.is_file():
        errors.append("Missing .github/dependabot.yml")
    else:
        dep_text = dependabot_path.read_text(encoding="utf-8")
        if not dep_text.startswith("# SPDX-License-Identifier: Apache-2.0"):
            errors.append("Missing SPDX Apache-2.0 header in .github/dependabot.yml")
        try:
            import yaml

            dep_doc = yaml.safe_load(dep_text)
            updates = dep_doc.get("updates") if isinstance(dep_doc, dict) else None
            # Require Dependabot v2 configuration monitoring the github-actions ecosystem.
            if not isinstance(dep_doc, dict) or dep_doc.get("version") != 2 or not isinstance(updates, list):
                errors.append(".github/dependabot.yml must declare version: 2 and an 'updates' list")
            elif not any(isinstance(u, dict) and u.get("package-ecosystem") == "github-actions" for u in updates):
                errors.append(".github/dependabot.yml must monitor the 'github-actions' ecosystem")
        except Exception as exc:
            errors.append(f"Failed to parse .github/dependabot.yml: {exc}")

    build_constraints_path = REPO_ROOT / "packaging" / "build-constraints.txt"
    if not build_constraints_path.is_file():
        errors.append("Missing packaging/build-constraints.txt")
    else:
        bc_text = build_constraints_path.read_text(encoding="utf-8")
        if not bc_text.startswith("# SPDX-License-Identifier: Apache-2.0"):
            errors.append("Missing SPDX Apache-2.0 header in packaging/build-constraints.txt")
        for pkg in ("setuptools", "wheel"):
            if not re.search(rf"(?m)^{pkg}==[0-9]+(?:\.[0-9]+)+$", bc_text):
                errors.append(f"packaging/build-constraints.txt must pin exact '{pkg}==<version>'")

    ci_wf_path = REPO_ROOT / ".github/workflows/ci.yml"
    if ci_wf_path.is_file():
        ci_text = ci_wf_path.read_text(encoding="utf-8")
        errors.extend(_check_oidc_id_token_job_scoped(ci_text, ".github/workflows/ci.yml", require_oidc_job=False))

    pypi_wf_path = REPO_ROOT / ".github/workflows/publish-pypi.yml"
    if pypi_wf_path.is_file():
        pypi_text = pypi_wf_path.read_text(encoding="utf-8")
        errors.extend(_check_oidc_id_token_job_scoped(pypi_text, ".github/workflows/publish-pypi.yml", require_oidc_job=True))
        if "pypa/gh-action-pypi-publish@" not in pypi_text:
            errors.append(".github/workflows/publish-pypi.yml must use pypa/gh-action-pypi-publish")
        if "PIP_CONSTRAINT" not in pypi_text:
            errors.append(".github/workflows/publish-pypi.yml must export PIP_CONSTRAINT for PEP-517 build pinning")
        if _FORBIDDEN_PYPI_SECRET_RE.search(pypi_text):
            errors.append(".github/workflows/publish-pypi.yml must not reference long-lived PyPI token secrets")
        if "pip_audit" not in pypi_text and "pip-audit" not in pypi_text:
            errors.append(".github/workflows/publish-pypi.yml must run pip-audit on release dependencies")
        if "cyclonedx" not in pypi_text:
            errors.append(".github/workflows/publish-pypi.yml must emit a CycloneDX SBOM artifact")

    dist_wf_path = REPO_ROOT / ".github/workflows/publish-plugin-dist.yml"
    if dist_wf_path.is_file():
        dist_text = dist_wf_path.read_text(encoding="utf-8")
        errors.extend(_check_oidc_id_token_job_scoped(dist_text, ".github/workflows/publish-plugin-dist.yml", require_oidc_job=True))
        if "GIT_ASKPASS" not in dist_text:
            errors.append(".github/workflows/publish-plugin-dist.yml must authenticate companion pushes via GIT_ASKPASS")
        if "actions/attest-build-provenance@" not in dist_text:
            errors.append(".github/workflows/publish-plugin-dist.yml must attest build provenance via actions/attest-build-provenance")
        if "environment: plugin-dist" not in dist_text:
            errors.append(".github/workflows/publish-plugin-dist.yml must gate companion repo sync behind environment: plugin-dist")

    dist_file_count = 0
    builder_path = REPO_ROOT / "scripts" / "build_plugin_dist.py"
    if builder_path.is_file():
        spec = importlib.util.spec_from_file_location("omnibus_build_plugin_dist", builder_path)
        if spec is None or spec.loader is None:
            errors.append("Unable to import scripts/build_plugin_dist.py")
        else:
            builder_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(builder_mod)
            with tempfile.TemporaryDirectory(prefix="omnibus-tier2-ci-") as tmp_dir:
                build_res = builder_mod.build_plugin_dist(
                    Path(tmp_dir) / "omnibus-plugin",
                    repo_root=REPO_ROOT,
                    clean=True,
                    validate=True,
                )
                dist_file_count = len(build_res.get("written_files") or [])
                if not build_res.get("ok"):
                    val_errs = (build_res.get("validation") or {}).get("errors") or []
                    errors.extend(f"Tier 2 dist validation: {err}" for err in val_errs)

    return {
        "ok": len(errors) == 0,
        "pinned_workflow_uses": pinned_uses_count,
        "dist_file_count": dist_file_count,
        "errors": errors,
    }


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
_AMBIENT_OPERATOR_LLM_ENV_VARS: tuple[str, ...] = (
    "OMNIBUS_ALLOWED_PRIVATE_LLM_HOSTS",
    "OMNIBUS_LOCAL_LLM_URL",
    "OMNIBUS_LOCAL_LLM_MODEL",
    "OMNIBUS_LOCAL_LLM_TOKEN_ENV",
    "OMNIBUS_LOCAL_LLM_CA_FILE",
    "OMNIBUS_LOCAL_LLM_FALLBACK_URLS",
    "OMNIBUS_LOCAL_LLM_FALLBACK_MODELS",
    "OMNIBUS_LOCAL_LLM_FALLBACK_TOKEN_ENVS",
    "OMNIBUS_LOCAL_LLM_PREFER_LOOPBACK",
    "OMNIBUS_LOCAL_LLM_LOOPBACK_MODEL",
)


@contextmanager
def _isolated_unit_test_env() -> Iterator[None]:
    """Strip ambient operator private-LLM env vars during air-gapped offline unit tests and restore afterward."""
    saved: dict[str, str] = {}
    for key in _AMBIENT_OPERATOR_LLM_ENV_VARS:
        if key in os.environ:
            saved[key] = os.environ.pop(key)
    try:
        yield
    finally:
        for key in _AMBIENT_OPERATOR_LLM_ENV_VARS:
            if key in saved:
                os.environ[key] = saved[key]
            else:
                os.environ.pop(key, None)


def _norm_airgap_host(raw_host: object) -> str:
    if isinstance(raw_host, (bytes, bytearray)):
        text = raw_host.decode("ascii", errors="replace")
    else:
        text = str(raw_host or "")
    return text.strip().lower().strip("[]").rstrip(".")


@contextmanager
def _fallback_airgap_socket_trap() -> Iterator[None]:
    """Pure-stdlib outbound socket/DNS block (permits loopback) when ``meshworks`` is absent."""
    orig_connect = socket.socket.connect
    orig_create = socket.create_connection
    orig_getaddrinfo = socket.getaddrinfo

    def _guarded_connect(self: socket.socket, address: object, *args: object, **kwargs: object) -> object:
        host = address[0] if isinstance(address, tuple) and address else ""
        if _norm_airgap_host(host) not in _LOOPBACK_HOSTS:
            raise PermissionError(f"AIRGAP_TRAP_BLOCKED: outbound connect blocked for host '{host}'")
        return orig_connect(self, address, *args, **kwargs)  # type: ignore[arg-type]

    def _guarded_create_connection(address: object, *args: object, **kwargs: object) -> socket.socket:
        host = address[0] if isinstance(address, tuple) and address else ""
        if _norm_airgap_host(host) not in _LOOPBACK_HOSTS:
            raise PermissionError(f"AIRGAP_TRAP_BLOCKED: outbound connection blocked for host '{host}'")
        return orig_create(address, *args, **kwargs)  # type: ignore[arg-type]

    def _guarded_getaddrinfo(
        host: object,
        port: object,
        family: int = 0,
        type: int = 0,  # noqa: A002
        proto: int = 0,
        flags: int = 0,
    ) -> object:
        if (host is None or host == "") and (flags & socket.AI_PASSIVE):
            return orig_getaddrinfo(host, port, family, type, proto, flags)
        if _norm_airgap_host(host) not in _LOOPBACK_HOSTS:
            raise PermissionError(f"AIRGAP_TRAP_BLOCKED: DNS lookup blocked for host '{host}'")
        return orig_getaddrinfo(host, port, family, type, proto, flags)

    socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
    socket.create_connection = _guarded_create_connection  # type: ignore[assignment]
    socket.getaddrinfo = _guarded_getaddrinfo  # type: ignore[assignment]
    try:
        yield
    finally:
        socket.socket.connect = orig_connect  # type: ignore[method-assign]
        socket.create_connection = orig_create  # type: ignore[assignment]
        socket.getaddrinfo = orig_getaddrinfo  # type: ignore[assignment]


def run_unittest_dir(test_dir: Path, *, airgap_trap: bool = False) -> dict[str, object]:
    try:
        from meshworks.airgap import enforce_airgap_socket_trap as _trap
    except ImportError:
        _trap = _fallback_airgap_socket_trap

    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(test_dir), pattern="test_*.py", top_level_dir=str(REPO_ROOT))
    runner = unittest.TextTestRunner(verbosity=2)
    started = time.perf_counter()
    if airgap_trap:
        with _isolated_unit_test_env(), _trap():
            result = runner.run(suite)
    else:
        result = runner.run(suite)
    elapsed = round(time.perf_counter() - started, 3)
    return {
        "ok": result.wasSuccessful(),
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "elapsed_seconds": elapsed,
    }


def main() -> int:
    mw_path = _bootstrap_import_paths()
    crlf = verify_lf_endings()
    opsec = verify_opsec_and_zero_leaks()
    constraints = verify_v2_module_constraints()
    plugin_hygiene = verify_plugin_and_public_hygiene()
    tier2_publishing = verify_tier2_plugin_publishing()
    unit_res = run_unittest_dir(REPO_ROOT / "tests" / "unit", airgap_trap=True)
    integ_res = run_unittest_dir(REPO_ROOT / "tests" / "integration", airgap_trap=False)

    summary = {
        "meshworks_resolved_from": mw_path,
        "crlf_files": crlf,
        "opsec_findings": opsec,
        "module_constraints": constraints,
        "plugin_public_hygiene": plugin_hygiene,
        "tier2_plugin_publishing": tier2_publishing,
        "unit_tests": unit_res,
        "integration_tests": integ_res,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))

    # Allow higher wall-clock budget on CI runners (240s) and local Windows (60s for 340+ tests + Defender/NTFS),
    # while keeping POSIX local dev strictly under 15.0s.
    if os.environ.get("CI") or os.environ.get("GITLAB_CI"):
        default_unit_budget = 240.0
    elif os.name == "nt":
        default_unit_budget = 60.0
    else:
        default_unit_budget = 15.0
    unit_budget = float(os.environ.get("OMNIBUS_UNIT_BUDGET_SECONDS", str(default_unit_budget)))
    unit_fast_ok = float(unit_res["elapsed_seconds"]) < unit_budget
    # Require every static gate, Tier 2 dist check, test suite, and latency budget to pass together.
    all_ok = (
        not crlf
        and not opsec
        and bool(constraints["ok"])
        and bool(plugin_hygiene["ok"])
        and bool(tier2_publishing["ok"])
        and bool(unit_res["ok"])
        and bool(integ_res["ok"])
        and unit_fast_ok
    )
    if not unit_fast_ok:
        print(f"FAIL: unit suite took {unit_res['elapsed_seconds']}s (>= {unit_budget}s budget)", file=sys.stderr)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
