# SPDX-License-Identifier: Apache-2.0
"""Synchronize and validate Omnibus release version pins after a release-it bump.

Invoked automatically by ``.release-it.json`` (``hooks["after:bump"]``) after
``@release-it/bumper`` updates ``pyproject.toml`` and ``plugin/plugin.json``:

  python3 scripts/sync_release_version.py 2.2.0

Also supports ``--dry-run`` preview, ``--sync-plugin-bundle`` explicit bundle
mirroring, and ``--check`` CI parity verification across ``pyproject.toml``,
``plugin/plugin.json``, ``plugin/marketplace.template.json``,
``src/omnibus_engine/__init__.py``, ``src/omnibus_engine/plugin_bundle/``,
and the Omnibus-only release pins in ``docs/AI_INTEGRATION_PROMPT.md``.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")

_INIT_REL = Path("src/omnibus_engine/__init__.py")
_PROMPT_REL = Path("docs/AI_INTEGRATION_PROMPT.md")
_PYPROJECT_REL = Path("pyproject.toml")
_PLUGIN_REL = Path("plugin/plugin.json")
_PLUGIN_DIR_REL = Path("plugin")
_PLUGIN_BUNDLE_REL = Path("src/omnibus_engine/plugin_bundle")
_MARKETPLACE_TPL_REL = Path("plugin/marketplace.template.json")
_BUNDLE_INIT_CONTENT = (
    "# SPDX-License-Identifier: Apache-2.0\n"
    '"""Packaged Antigravity plugin bundle mirror shipped inside omnibus-engine wheels."""\n'
)
_BUNDLE_SKIP_NAMES = frozenset({"__pycache__", ".DS_Store"})
_BUNDLE_SKIP_SUFFIXES = frozenset({".pyc", ".pyo"})
_TEXT_BUNDLE_SUFFIXES = frozenset({".json", ".md", ".svg", ".txt", ".yml", ".yaml", ".toml"})

_INIT_VERSION_RE = re.compile(
    r'(^__version__\s*=\s*")\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?(")',
    re.MULTILINE,
)

# Targeted Omnibus-only patterns so companion pins (meshworks, opscryer) are never modified.
_PROMPT_PIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "quick_trigger_omnibus",
        re.compile(r"(Omnibus\s*\(v)\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?(\))"),
    ),
    (
        "manifest_omnibus_row",
        re.compile(
            r"(^\|[^|\n]*\|\s*`omnibus-engine`\s*\|[^|\n]*\|\s*`v)\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?(`\s*\|)",
            re.MULTILINE,
        ),
    ),
    (
        "section_heading_omnibus",
        re.compile(
            r"(^###\s+\d+\.\s+`omnibus`\s+\(`omnibus-engine`\)\s+`v)\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?(`)",
            re.MULTILINE,
        ),
    ),
    (
        "pip_install_omnibus",
        re.compile(
            r'(pip install "git\+https://github\.com/nahallacman/omnibus\.git@v)\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?(")',
        ),
    ),
)


def validate_version(raw: str) -> str:
    """Validate and return a strict SemVer string without a leading ``v`` prefix."""
    cleaned = str(raw or "").strip()
    if not SEMVER_RE.match(cleaned):
        raise ValueError(
            f"Invalid semantic version {raw!r}; expected X.Y.Z (optional prerelease/build suffix, no leading 'v')."
        )
    return cleaned


def _read_lf_text(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _write_lf_text(path: Path, text: str) -> None:
    normalized = text.replace("\r\n", "\n")
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(normalized)


def _replace_exactly_once(pattern: re.Pattern[str], text: str, version: str, label: str) -> str:
    updated, count = pattern.subn(lambda match: f"{match.group(1)}{version}{match.group(2)}", text)
    if count != 1:
        raise ValueError(f"Expected exactly 1 match for {label}, found {count}.")
    return updated


def render_init_version(content: str, version: str) -> str:
    """Return updated ``__init__.py`` text with ``__version__`` set to ``version``."""
    return _replace_exactly_once(_INIT_VERSION_RE, content, version, "src/omnibus_engine/__init__.py __version__")


def render_ai_prompt_pins(content: str, version: str) -> str:
    """Return updated ``docs/AI_INTEGRATION_PROMPT.md`` with only Omnibus release pins synced."""
    updated = content
    for label, pattern in _PROMPT_PIN_PATTERNS:
        updated = _replace_exactly_once(pattern, updated, version, f"docs/AI_INTEGRATION_PROMPT.md:{label}")
    return updated


def render_marketplace_template(content: str, version: str) -> str:
    """Return updated ``plugin/marketplace.template.json`` with Omnibus version & tag ref synced."""
    data = json.loads(content)
    plugins = data.get("plugins")
    if not isinstance(plugins, list):
        raise ValueError("plugin/marketplace.template.json must declare a 'plugins' list.")
    matched = 0
    for entry in plugins:
        if isinstance(entry, dict) and entry.get("name") == "omnibus":
            entry["version"] = version
            source = entry.get("source")
            if isinstance(source, dict) and "ref" in source:
                source["ref"] = f"v{version}"
            matched += 1
    if matched != 1:
        raise ValueError(f"Expected exactly 1 'omnibus' entry in plugin/marketplace.template.json, found {matched}.")
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def iter_distributable_plugin_files(root_dir: Path, *, ignore_init: bool = False) -> list[Path]:
    """Return sorted relative file paths under ``root_dir`` excluding Python cache artifacts."""
    if not root_dir.is_dir():
        return []
    files: list[Path] = []
    for item in sorted(root_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(root_dir)
        # Skip bytecode caches, OS metadata, and (inside plugin_bundle/) the package marker.
        if any(part in _BUNDLE_SKIP_NAMES for part in rel.parts) or item.suffix.lower() in _BUNDLE_SKIP_SUFFIXES:
            continue
        if ignore_init and rel.as_posix() == "__init__.py":
            continue
        files.append(rel)
    return files


def _normalized_bundle_bytes(path: Path) -> bytes:
    raw = path.read_bytes()
    if path.suffix.lower() in _TEXT_BUNDLE_SUFFIXES:
        return raw.replace(b"\r\n", b"\n")
    return raw


def check_plugin_bundle_parity(repo_root: Path) -> list[str]:
    """Verify byte-for-byte parity between ``plugin/`` and ``src/omnibus_engine/plugin_bundle/``."""
    root = Path(repo_root).resolve()
    plugin_dir = root / _PLUGIN_DIR_REL
    bundle_dir = root / _PLUGIN_BUNDLE_REL
    issues: list[str] = []

    if not plugin_dir.is_dir():
        return [f"Missing plugin source directory: {_PLUGIN_DIR_REL.as_posix()}"]
    if not bundle_dir.is_dir():
        return [f"Missing packaged plugin bundle directory: {_PLUGIN_BUNDLE_REL.as_posix()}"]

    bundle_init = bundle_dir / "__init__.py"
    if not bundle_init.is_file():
        issues.append(f"Missing {_PLUGIN_BUNDLE_REL.as_posix()}/__init__.py")
    elif not _read_lf_text(bundle_init).startswith("# SPDX-License-Identifier: Apache-2.0"):
        issues.append(f"Missing SPDX Apache-2.0 header in {_PLUGIN_BUNDLE_REL.as_posix()}/__init__.py")

    src_files = iter_distributable_plugin_files(plugin_dir, ignore_init=False)
    dst_files = iter_distributable_plugin_files(bundle_dir, ignore_init=True)
    src_set = {rel.as_posix() for rel in src_files}
    dst_set = {rel.as_posix() for rel in dst_files}

    for rel in src_files:
        rel_str = rel.as_posix()
        src_path = plugin_dir / rel
        dst_path = bundle_dir / rel
        if not dst_path.is_file():
            issues.append(f"Missing mirrored file in plugin_bundle: {rel_str}")
            continue
        if src_path.read_bytes() != dst_path.read_bytes():
            issues.append(f"Byte drift between plugin/{rel_str} and {_PLUGIN_BUNDLE_REL.as_posix()}/{rel_str}")

    for extra in sorted(dst_set - src_set):
        issues.append(f"Stale extra file in plugin_bundle not present in plugin/: {extra}")

    return issues


def sync_plugin_bundle(repo_root: Path, *, dry_run: bool = False) -> list[str]:
    """Mirror ``plugin/`` into ``src/omnibus_engine/plugin_bundle/`` with strict LF endings."""
    root = Path(repo_root).resolve()
    plugin_dir = root / _PLUGIN_DIR_REL
    bundle_dir = root / _PLUGIN_BUNDLE_REL
    if not plugin_dir.is_dir():
        raise FileNotFoundError(f"Plugin directory not found: {plugin_dir}")

    changed: list[str] = []
    bundle_init = bundle_dir / "__init__.py"
    if not bundle_init.is_file():
        changed.append((_PLUGIN_BUNDLE_REL / "__init__.py").as_posix())
        if not dry_run:
            bundle_dir.mkdir(parents=True, exist_ok=True)
            _write_lf_text(bundle_init, _BUNDLE_INIT_CONTENT)

    src_files = iter_distributable_plugin_files(plugin_dir, ignore_init=False)
    src_set = {rel.as_posix() for rel in src_files}

    for rel in src_files:
        src_path = plugin_dir / rel
        dst_path = bundle_dir / rel
        expected = _normalized_bundle_bytes(src_path)
        current = dst_path.read_bytes() if dst_path.is_file() else None
        if current != expected:
            changed.append((_PLUGIN_BUNDLE_REL / rel).as_posix())
            if not dry_run:
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                dst_path.write_bytes(expected)

    if bundle_dir.is_dir():
        for dst_rel in iter_distributable_plugin_files(bundle_dir, ignore_init=True):
            if dst_rel.as_posix() not in src_set:
                changed.append((_PLUGIN_BUNDLE_REL / dst_rel).as_posix())
                if not dry_run:
                    (bundle_dir / dst_rel).unlink()

    return changed


def read_pyproject_version(repo_root: Path) -> str:
    """Read ``project.version`` from ``pyproject.toml`` using stdlib ``tomllib``."""
    data = tomllib.loads(_read_lf_text(repo_root / _PYPROJECT_REL))
    project = data.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("version"), str):
        raise ValueError("Missing [project].version in pyproject.toml")
    return validate_version(project["version"])


def read_plugin_version(repo_root: Path) -> str:
    """Read ``version`` from ``plugin/plugin.json``."""
    data = json.loads(_read_lf_text(repo_root / _PLUGIN_REL))
    if not isinstance(data, dict) or not isinstance(data.get("version"), str):
        raise ValueError("Missing top-level 'version' in plugin/plugin.json")
    return validate_version(data["version"])


def sync_release_version(
    version: str,
    *,
    repo_root: Path = REPO_ROOT,
    dry_run: bool = False,
    check: bool = False,
    sync_bundle: bool | None = None,
) -> dict[str, Any]:
    """Sync or verify Omnibus release version pins and wheel plugin bundle under ``repo_root``."""
    target = validate_version(version)
    root = Path(repo_root).resolve()
    init_path = root / _INIT_REL
    prompt_path = root / _PROMPT_REL
    marketplace_path = root / _MARKETPLACE_TPL_REL
    bundle_dir = root / _PLUGIN_BUNDLE_REL
    manage_bundle = bundle_dir.is_dir() if sync_bundle is None else bool(sync_bundle)

    init_before = _read_lf_text(init_path)
    init_after = render_init_version(init_before, target)
    prompt_before = _read_lf_text(prompt_path)
    prompt_after = render_ai_prompt_pins(prompt_before, target)
    marketplace_before = _read_lf_text(marketplace_path) if marketplace_path.is_file() else None
    marketplace_after = render_marketplace_template(marketplace_before, target) if marketplace_before is not None else None

    drifted: list[str] = []
    updated_files: list[str] = []

    pyproject_path = root / _PYPROJECT_REL
    if not pyproject_path.is_file():
        raise ValueError(f"Missing required release manifest: {_PYPROJECT_REL.as_posix()}")
    plugin_path = root / _PLUGIN_REL
    if not plugin_path.is_file():
        raise ValueError(f"Missing required plugin manifest: {_PLUGIN_REL.as_posix()}")

    if check:
        pyproject_ver = read_pyproject_version(root)
        if pyproject_ver != target:
            drifted.append(f"{_PYPROJECT_REL.as_posix()} ({pyproject_ver} != {target})")
        plugin_ver = read_plugin_version(root)
        if plugin_ver != target:
            drifted.append(f"{_PLUGIN_REL.as_posix()} ({plugin_ver} != {target})")
        if init_after != init_before:
            drifted.append(_INIT_REL.as_posix())
        if prompt_after != prompt_before:
            drifted.append(_PROMPT_REL.as_posix())
        if marketplace_before is not None and marketplace_after != marketplace_before:
            drifted.append(_MARKETPLACE_TPL_REL.as_posix())
        if manage_bundle:
            drifted.extend(check_plugin_bundle_parity(root))
        return {
            "ok": len(drifted) == 0,
            "mode": "check",
            "version": target,
            "drifted": drifted,
            "updated_files": [],
        }

    text_updates: list[tuple[Path, Path, str, str]] = [
        (_INIT_REL, init_path, init_before, init_after),
        (_PROMPT_REL, prompt_path, prompt_before, prompt_after),
    ]
    if marketplace_before is not None and marketplace_after is not None:
        text_updates.append((_MARKETPLACE_TPL_REL, marketplace_path, marketplace_before, marketplace_after))

    for rel, path, before, after in text_updates:
        raw_has_crlf = b"\r\n" in path.read_bytes()
        # Rewrite when version content changed or when normalizing pre-existing CRLF endings to LF.
        if after != before or raw_has_crlf:
            updated_files.append(rel.as_posix())
            if not dry_run:
                _write_lf_text(path, after)

    if manage_bundle:
        updated_files.extend(sync_plugin_bundle(root, dry_run=dry_run))

    return {
        "ok": True,
        "mode": "dry-run" if dry_run else "apply",
        "version": target,
        "drifted": [],
        "updated_files": updated_files,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sync_release_version.py",
        description="Sync or check Omnibus release version pins and wheel plugin bundle parity.",
    )
    parser.add_argument(
        "version",
        nargs="?",
        default=None,
        help="Target SemVer string (X.Y.Z). Optional with --check or --sync-plugin-bundle (defaults to pyproject.toml).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory (defaults to this script's repository root).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify version parity across pyproject.toml, plugin/, plugin_bundle/, __init__.py, and AI_INTEGRATION_PROMPT.md.",
    )
    parser.add_argument(
        "--sync-plugin-bundle",
        action="store_true",
        help="Force mirroring plugin/ into src/omnibus_engine/plugin_bundle/ (or checking parity with --check).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview files that would change without writing to disk.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    root = Path(args.repo_root).resolve()

    try:
        if args.version is None:
            if not (args.check or args.sync_plugin_bundle):
                parser.error("the following arguments are required: version (unless --check or --sync-plugin-bundle is passed)")
            target_version = read_pyproject_version(root)
        else:
            target_version = validate_version(args.version)

        result = sync_release_version(
            target_version,
            repo_root=root,
            dry_run=bool(args.dry_run),
            check=bool(args.check),
            sync_bundle=True if args.sync_plugin_bundle else None,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True), file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
