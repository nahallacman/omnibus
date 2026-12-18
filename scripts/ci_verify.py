# SPDX-License-Identifier: Apache-2.0
"""Offline CI & pre-push verification gate for Omnibus (omnibus-engine) v2."""

from __future__ import annotations

import ast
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
import tomllib
from typing import Iterator
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
MAX_MODULE_LOC = 700

_LEGACY_ROOTS = ("omnibus_engine", "brain_engine", "engine", "bridge", "tooling", "plugins/herdr-neon-cockpit")
_PRIVATE_FORBIDDEN_PATHS = (".gitlab-ci.yml", ".ci-wheelhouse", ".agents", ".ai", ".gemini", "AGENTS.md", "GEMINI.md")
_TEXT_SUFFIXES = frozenset({".py", ".json", ".yml", ".yaml", ".toml", ".md", ".txt", ".sh", ".in", ".svg", ".html"})
_SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"})
_OPSEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("homelab_domain", re.compile(r"(?i)\b[a-z0-9\-]+\.home\.arpa\b|\bhome\.arpa\b")),
    ("duckdns_domain", re.compile(r"(?i)\b[a-z0-9\-]+\.duckdns\.org\b")),
    ("private_lan_ip", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "personal_home_path",
        re.compile(
            r"(?:/home|/Users)/(?!(?:dev|omnibus|linuxbrew|user|runner|ubuntu|alice|bob)(?:/|$))[A-Za-z0-9._-]+/"
        ),
    ),
    ("pem_private_key", re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")),
    (
        "gcp_sa_private_key",
        re.compile(r'"private_key"\s*:\s*"-----BEGIN\b|"private_key_id"\s*:\s*"[0-9a-fA-F]{16,}"'),
    ),
)
_COMMON_SCAN_ROOTS: tuple[Path, ...] = (
    SRC_DIR,
    REPO_ROOT / "config",
    REPO_ROOT / "containers",
    REPO_ROOT / "devcontainer",
    REPO_ROOT / "docs",
    REPO_ROOT / "example-repos",
    REPO_ROOT / "examples",
    REPO_ROOT / "harness",
    REPO_ROOT / "plugin",
    REPO_ROOT / "scripts",
    REPO_ROOT / "tests",
    REPO_ROOT / ".github",
    REPO_ROOT / "pyproject.toml",
    REPO_ROOT / "requirements.txt",
    REPO_ROOT / "requirements-lock.txt",
    REPO_ROOT / "README.md",
    REPO_ROOT / "CHANGELOG.md",
    REPO_ROOT / "CONTRIBUTING.md",
    REPO_ROOT / "SECURITY.md",
    REPO_ROOT / "NOTICE.md",
)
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
    targets = _iter_repo_files(
        _COMMON_SCAN_ROOTS
        + (
            REPO_ROOT / "MANIFEST.in",
            REPO_ROOT / ".gitignore",
            REPO_ROOT / "omnibus",
        )
    )
    crlf_files: list[str] = []
    for path in targets:
        if path.suffix.lower() in _TEXT_SUFFIXES or path.name in {"omnibus", "Dockerfile.api", ".gitignore"}:
            if b"\r\n" in path.read_bytes():
                crlf_files.append(path.relative_to(REPO_ROOT).as_posix())
    return crlf_files


def _resolve_external_denylist_path(denylist_path: Path | str | None = None) -> Path:
    if denylist_path is not None:
        return Path(denylist_path).expanduser()
    env_path = os.environ.get("OMNIBUS_OPSEC_DENYLIST", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return Path.home() / ".omnibus" / "opsec-denylist.txt"


def load_external_opsec_denylist(
    denylist_path: Path | str | None = None,
) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Load optional local OPSEC denylist rules without exposing private pattern literals."""
    candidate = _resolve_external_denylist_path(denylist_path)
    if not candidate.is_file():
        return ()

    rules: list[tuple[str, re.Pattern[str]]] = []
    for line_no, raw_line in enumerate(
        candidate.read_text(encoding="utf-8", errors="replace").splitlines(),
        start=1,
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        rule_name = f"external_denylist:line_{line_no}"
        if line.startswith("re:"):
            expr = line[3:].strip()
            if not expr:
                continue
            try:
                compiled = re.compile(expr)
            except re.error:
                raise ValueError(f"Invalid regex in external OPSEC denylist at line {line_no}") from None
        else:
            compiled = re.compile(re.escape(line), re.IGNORECASE)
        rules.append((rule_name, compiled))
    return tuple(rules)


def verify_opsec_and_zero_leaks(
    scan_roots: tuple[Path, ...] | None = None,
    *,
    denylist_path: Path | str | None = None,
) -> list[str]:
    roots = _COMMON_SCAN_ROOTS if scan_roots is None else scan_roots
    scan_targets = _iter_repo_files(roots)
    patterns = _OPSEC_PATTERNS + load_external_opsec_denylist(denylist_path)
    repo_resolved = REPO_ROOT.resolve()
    self_resolved = Path(__file__).resolve()
    findings: list[str] = []
    for path in scan_targets:
        resolved = path.resolve()
        if resolved == self_resolved:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(REPO_ROOT).as_posix() if resolved.is_relative_to(repo_resolved) else path.as_posix()
        for rule_name, pattern in patterns:
            if pattern.search(text):
                findings.append(f"{rel}: matched {rule_name}")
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


_APP_HTML_VERSION_RE = re.compile(r"""appInfo\s*:\s*\{[^}]*\bversion\s*:\s*["']([^"']+)["']""")


def _extract_init_version(init_path: Path) -> str | None:
    tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=str(init_path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "__version__":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        return node.value.value.strip()
    return None


def verify_version_parity() -> dict[str, object]:
    """Assert that version declarations match across package, plugin, Python module, and MCP App HTML."""
    errors: list[str] = []
    versions: dict[str, str | None] = {}

    pyproject_path = REPO_ROOT / "pyproject.toml"
    plugin_json_path = REPO_ROOT / "plugin" / "plugin.json"
    init_py_path = SRC_DIR / "omnibus_engine" / "__init__.py"
    app_html_path = SRC_DIR / "omnibus_engine" / "mcp" / "assets" / "omnibus-app.html"

    # 1. pyproject.toml
    rel_py = "pyproject.toml"
    if not pyproject_path.is_file():
        versions[rel_py] = None
        errors.append(f"Missing {rel_py}")
    else:
        parsed_toml = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        ver = str((parsed_toml.get("project") or {}).get("version") or "").strip() or None
        versions[rel_py] = ver
        if not ver:
            errors.append(f"Could not extract [project].version from {rel_py}")

    # 2. plugin/plugin.json
    rel_plug = "plugin/plugin.json"
    if not plugin_json_path.is_file():
        versions[rel_plug] = None
        errors.append(f"Missing {rel_plug}")
    else:
        parsed_json = json.loads(plugin_json_path.read_text(encoding="utf-8"))
        ver = str(parsed_json.get("version") or "").strip() or None
        versions[rel_plug] = ver
        if not ver:
            errors.append(f"Could not extract version from {rel_plug}")

    # 3. src/omnibus_engine/__init__.py
    rel_init = "src/omnibus_engine/__init__.py"
    if not init_py_path.is_file():
        versions[rel_init] = None
        errors.append(f"Missing {rel_init}")
    else:
        ver = _extract_init_version(init_py_path)
        versions[rel_init] = ver
        if not ver:
            errors.append(f"Could not extract __version__ from {rel_init}")

    # 4. src/omnibus_engine/mcp/assets/omnibus-app.html
    rel_html = "src/omnibus_engine/mcp/assets/omnibus-app.html"
    if not app_html_path.is_file():
        versions[rel_html] = None
        errors.append(f"Missing {rel_html}")
    else:
        match = _APP_HTML_VERSION_RE.search(app_html_path.read_text(encoding="utf-8"))
        ver = match.group(1).strip() if match else None
        versions[rel_html] = ver
        if not ver:
            errors.append(f"Could not extract appInfo.version from {rel_html}")

    distinct = sorted({v for v in versions.values() if v})
    if len(distinct) > 1:
        diff_lines = ", ".join(f"{k}={v!r}" for k, v in versions.items())
        errors.append(f"Version drift detected across manifests/assets ({distinct}): {diff_lines}")

    canonical = distinct[0] if len(distinct) == 1 and all(versions.values()) else None
    return {
        "ok": len(errors) == 0,
        "version": canonical,
        "versions": versions,
        "errors": errors,
    }


def verify_plugin_and_public_hygiene() -> dict[str, object]:
    """Validate Antigravity plugin manifest schema and clean-room public repo boundary."""
    errors: list[str] = []
    for forbidden in _PRIVATE_FORBIDDEN_PATHS:
        if (REPO_ROOT / forbidden).exists():
            errors.append(f"Private/internal path must not exist in public repo: {forbidden}")

    plugin_dir = REPO_ROOT / "plugin"
    manifest_path = plugin_dir / "plugin.json"
    skills_count = 0
    agents_count = 0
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
        mcp_cfg_path = plugin_dir / "mcp_config.json"
        if not mcp_cfg_path.is_file():
            errors.append("Missing plugin/mcp_config.json")
        else:
            mcp_cfg = json.loads(mcp_cfg_path.read_text(encoding="utf-8"))
            if "omnibus" not in (mcp_cfg.get("mcpServers") or {}):
                errors.append("plugin/mcp_config.json must declare mcpServers.omnibus")
        hooks_tpl_path = plugin_dir / "hooks.template.json"
        hooks_live_path = plugin_dir / "hooks.json"
        if not hooks_tpl_path.is_file() and not hooks_live_path.is_file():
            errors.append("Missing plugin/hooks.template.json (or plugin/hooks.json)")
        else:
            hooks_data = json.loads((hooks_live_path if hooks_live_path.is_file() else hooks_tpl_path).read_text(encoding="utf-8"))
            gov = hooks_data.get("omnibus-governance") or {}
            if not gov.get("SessionStart") or not gov.get("PreToolUse"):
                errors.append("plugin hooks config must declare SessionStart and PreToolUse handlers")
        app_html_path = SRC_DIR / "omnibus_engine" / "mcp" / "assets" / "omnibus-app.html"
        if not app_html_path.is_file():
            errors.append("Missing bundled MCP App HTML: src/omnibus_engine/mcp/assets/omnibus-app.html")
        else:
            html_text = app_html_path.read_text(encoding="utf-8")
            if "http://" in html_text or "https://" in html_text:
                errors.append("Bundled MCP App HTML must not contain external URLs (air-gap CSP violation)")

    return {
        "ok": len(errors) == 0,
        "plugin_skills": skills_count,
        "plugin_agents": agents_count,
        "errors": errors,
    }


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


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
        with _trap():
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
    version_parity = verify_version_parity()
    unit_res = run_unittest_dir(REPO_ROOT / "tests" / "unit", airgap_trap=True)
    integ_res = run_unittest_dir(REPO_ROOT / "tests" / "integration", airgap_trap=False)

    summary = {
        "meshworks_resolved_from": mw_path,
        "crlf_files": crlf,
        "opsec_findings": opsec,
        "module_constraints": constraints,
        "plugin_public_hygiene": plugin_hygiene,
        "version_parity": version_parity,
        "unit_tests": unit_res,
        "integration_tests": integ_res,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))

    # Allow higher wall-clock budget on shared/contended CI runners while keeping strict local dev speed.
    default_unit_budget = 240.0 if (os.environ.get("CI") or os.environ.get("GITLAB_CI")) else 15.0
    unit_budget = float(os.environ.get("OMNIBUS_UNIT_BUDGET_SECONDS", str(default_unit_budget)))
    unit_fast_ok = float(unit_res["elapsed_seconds"]) < unit_budget
    all_ok = (
        not crlf
        and not opsec
        and bool(constraints["ok"])
        and bool(plugin_hygiene["ok"])
        and bool(version_parity["ok"])
        and bool(unit_res["ok"])
        and bool(integ_res["ok"])
        and unit_fast_ok
    )
    if not version_parity["ok"]:
        for err in version_parity["errors"]:
            print(f"FAIL: version_parity: {err}", file=sys.stderr)
    if not unit_fast_ok:
        print(f"FAIL: unit suite took {unit_res['elapsed_seconds']}s (>= {unit_budget}s budget)", file=sys.stderr)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
