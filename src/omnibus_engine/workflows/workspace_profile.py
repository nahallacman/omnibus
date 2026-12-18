# SPDX-License-Identifier: Apache-2.0
"""Vendor-neutral workspace mount profile loader, env isolator, and worker role inference."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.store.factory import read_json_safe

WORKSPACE_MOUNTS_ENV = "OMNIBUS_WORKSPACE_MOUNTS"
DEFAULT_WORKER_UNSET_ENV: tuple[str, ...] = ("OMNIBUS_DATA_DIR", "OMNIBUS_STATE_ROOT")

DEFAULT_WORKSPACE_PROFILES: dict[str, dict[str, Any]] = {
    "orchestrator": {
        "description": "Coordinator profile with access to Omnibus tiers and offline MR review bundles.",
        "add_dirs": ["~/.omnibus", "~/.omnibus/tiers", "/tmp/mr-reviews"],
        "unset_env": [],
    },
    "worker_code": {
        "description": "Code worker profile with isolated runtime data env vars.",
        "add_dirs": ["~/.omnibus"],
        "unset_env": list(DEFAULT_WORKER_UNSET_ENV),
    },
    "worker_review": {
        "description": "Review worker profile mounted to offline MR review bundles.",
        "add_dirs": ["/tmp/mr-reviews"],
        "unset_env": list(DEFAULT_WORKER_UNSET_ENV),
    },
    "worker_kg": {
        "description": "Knowledge Graph curation worker profile mounted to Omnibus tiers.",
        "add_dirs": ["~/.omnibus", "~/.omnibus/tiers"],
        "unset_env": list(DEFAULT_WORKER_UNSET_ENV),
    },
}

_REVIEW_WORD_RE = re.compile(r"\breview(?:s|er|ing)?\b", re.IGNORECASE)
_KG_WORD_RE = re.compile(r"\b(?:knowledge[\s_-]*graph|kg|omnibus)\b", re.IGNORECASE)


def _dedupe_str_list(values: Sequence[Any]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in values:
        text = str(item or "").strip()
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _normalize_profile_entry(raw: Any, name: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"Workspace profile '{name}' must be a JSON object.")
    entry: dict[str, Any] = {"description": str(raw.get("description") or "")}
    for field_name, required in (("add_dirs", True), ("unset_env", True), ("ensure_dirs", False)):
        if not required and field_name not in raw:
            continue
        val = raw.get(field_name, [])
        if not isinstance(val, list) or any(not isinstance(x, str) for x in val):
            raise ValueError(f"Workspace profile '{name}' field '{field_name}' must be a list of strings.")
        entry[field_name] = _dedupe_str_list(val)
    return entry


def _extract_profiles_mapping(doc: Any, source_label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(doc, Mapping):
        raise ValueError(f"Workspace mount config from {source_label} must be a JSON object.")
    raw_profiles = doc.get("profiles") if "profiles" in doc else doc
    if not isinstance(raw_profiles, Mapping):
        raise ValueError(f"Workspace mount 'profiles' in {source_label} must be a JSON object.")
    merged = copy.deepcopy(DEFAULT_WORKSPACE_PROFILES)
    for prof_name, prof_val in raw_profiles.items():
        key = str(prof_name or "").strip()
        if not key:
            continue
        merged[key] = _normalize_profile_entry(prof_val, key)
    return merged


def _read_json_strict(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read workspace mount config '{path}': {exc}") from exc
    if not raw.strip():
        raise ValueError(f"Workspace mount config '{path}' is empty.")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"Workspace mount config '{path}' contains invalid JSON: {exc}") from exc


def _resolve_omnibus_home_dir(home: Path | None = None) -> Path | None:
    if home is not None:
        return Path(home).expanduser()
    raw_home = os.environ.get("OMNIBUS_HOME", "").strip()
    if raw_home:
        return Path(raw_home).expanduser()
    return None


def _candidate_sources(
    config_path: Path | str | None = None,
    *,
    home: Path | None = None,
) -> list[tuple[str, Path, bool]]:
    """Return ordered ``(source_kind, path, is_config_json)`` mount config candidates."""
    candidates: list[tuple[str, Path, bool]] = []
    if config_path is not None and str(config_path).strip():
        candidates.append(("explicit_config_path", Path(config_path).expanduser(), False))
    env_mounts = os.environ.get(WORKSPACE_MOUNTS_ENV, "").strip()
    if env_mounts:
        candidates.append(("env_workspace_mounts", Path(env_mounts).expanduser(), False))
    eff_home = _resolve_omnibus_home_dir(home)
    if eff_home is not None:
        candidates.append(("omnibus_home_mounts", eff_home / "workspace-mounts.json", False))
    default_home = Path.home() / ".omnibus"
    candidates.append(("user_home_mounts", default_home / "workspace-mounts.json", False))
    if eff_home is not None:
        candidates.append(("omnibus_home_config_json", eff_home / "config.json", True))
    candidates.append(("user_home_config_json", default_home / "config.json", True))
    return candidates


def _err_report(source: str, path: Path | str, error: str) -> dict[str, Any]:
    return {
        "ok": False, "source": source, "config_path": str(path),
        "error": error, "profiles": copy.deepcopy(DEFAULT_WORKSPACE_PROFILES),
    }


def inspect_workspace_profile_config(
    config_path: Path | str | None = None,
    *,
    home: Path | None = None,
    require_explicit: bool = True,
) -> dict[str, Any]:
    """Resolve and validate the highest-precedence workspace mount profile configuration."""
    if require_explicit:
        if config_path is not None and str(config_path).strip():
            explicit_p = Path(config_path).expanduser()
            if not explicit_p.is_file():
                return _err_report("explicit_config_path", explicit_p, f"Explicit workspace mount config not found: '{explicit_p}'")
        else:
            env_mounts = os.environ.get(WORKSPACE_MOUNTS_ENV, "").strip()
            if env_mounts and not Path(env_mounts).expanduser().is_file():
                return _err_report("env_workspace_mounts", Path(env_mounts).expanduser(), f"{WORKSPACE_MOUNTS_ENV} points to missing file: '{env_mounts}'")

    seen_paths: set[Path] = set()
    for source_kind, cand_path, is_cfg_json in _candidate_sources(config_path, home=home):
        if cand_path in seen_paths or not cand_path.is_file():
            continue
        seen_paths.add(cand_path)
        try:
            if is_cfg_json:
                doc = read_json_safe(cand_path, None)
                if not isinstance(doc, Mapping) or doc.get("workspace_mounts") is None:
                    continue
                profiles = _extract_profiles_mapping(doc["workspace_mounts"], f"{cand_path}['workspace_mounts']")
            else:
                profiles = _extract_profiles_mapping(_read_json_strict(cand_path), str(cand_path))
            return {"ok": True, "source": source_kind, "config_path": str(cand_path), "error": "", "profiles": profiles}
        except ValueError as exc:
            return _err_report(source_kind, cand_path, str(exc))

    return {"ok": True, "source": "defaults", "config_path": "", "error": "", "profiles": copy.deepcopy(DEFAULT_WORKSPACE_PROFILES)}


def load_workspace_profiles(
    config_path: Path | str | None = None,
    *,
    home: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load workspace mount profiles following precedence down to generic defaults."""
    report = inspect_workspace_profile_config(config_path=config_path, home=home, require_explicit=False)
    if not report["ok"]:
        raise ValueError(report["error"])
    return report["profiles"]


def _get_profile(
    profile_name: str,
    *,
    config_path: Path | str | None = None,
    home: Path | None = None,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
) -> Mapping[str, Any]:
    loaded = profiles if profiles is not None else load_workspace_profiles(config_path=config_path, home=home)
    if profile_name not in loaded:
        raise ValueError(f"Unknown workspace profile '{profile_name}'. Available: {sorted(loaded.keys())}")
    return loaded[profile_name]


def _expand_mount_path(
    raw_path: str,
    *,
    home: Path | None = None,
    workspace_dir: Path | str | None = None,
) -> Path:
    eff_home = _resolve_omnibus_home_dir(home) or (Path.home() / ".omnibus")
    eff_ws = Path(workspace_dir).expanduser() if workspace_dir is not None else Path.cwd()
    text = str(raw_path).strip()
    text = text.replace("{OMNIBUS_HOME}", str(eff_home)).replace("{WORKSPACE}", str(eff_ws))
    text = os.path.expandvars(text)
    if eff_home is not None and home is not None and (text == "~/.omnibus" or text.startswith("~/.omnibus/")):
        suffix = text[len("~/.omnibus") :].lstrip("/")
        return (eff_home / suffix) if suffix else eff_home
    cand = Path(text).expanduser()
    if not cand.is_absolute():
        cand = eff_ws / cand
    return cand


def resolve_add_dirs(
    profile_name: str, *, config_path: Path | str | None = None, home: Path | None = None,
    profiles: Mapping[str, Mapping[str, Any]] | None = None, workspace_dir: Path | str | None = None,
    existing_only: bool = False,
) -> list[str]:
    """Resolve expanded ``--add-dir`` mount paths for a workspace profile."""
    prof = _get_profile(profile_name, config_path=config_path, home=home, profiles=profiles)
    out: list[str] = []
    seen: set[str] = set()
    for raw in prof.get("add_dirs") or []:
        resolved = _expand_mount_path(str(raw), home=home, workspace_dir=workspace_dir)
        if existing_only and not resolved.is_dir():
            continue
        rendered = str(resolved)
        if rendered not in seen:
            seen.add(rendered)
            out.append(rendered)
    return out


def resolve_unset_env(
    profile_name: str, *, config_path: Path | str | None = None, home: Path | None = None,
    profiles: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[str]:
    """Return deduplicated environment variable names to unset for a workspace profile."""
    prof = _get_profile(profile_name, config_path=config_path, home=home, profiles=profiles)
    return _dedupe_str_list(prof.get("unset_env") or [])


def ensure_profile_dirs(
    profile_name: str, *, config_path: Path | str | None = None, home: Path | None = None,
    profiles: Mapping[str, Mapping[str, Any]] | None = None, workspace_dir: Path | str | None = None,
    mode: int | None = 0o700,
) -> list[Path]:
    """Create missing directories declared by a workspace profile with private permissions."""
    prof = _get_profile(profile_name, config_path=config_path, home=home, profiles=profiles)
    adapter = get_platform_adapter()
    ensured: list[Path] = []
    seen: set[Path] = set()
    for raw in list(prof.get("add_dirs") or []) + list(prof.get("ensure_dirs") or []):
        target = _expand_mount_path(str(raw), home=home, workspace_dir=workspace_dir)
        if target in seen:
            continue
        seen.add(target)
        if target.is_symlink():
            raise PermissionError(f"Refusing symlink directory in ensure_profile_dirs: '{target}'")
        existed = target.exists()
        target.mkdir(parents=True, exist_ok=True, mode=mode if mode is not None else 0o777)
        if not existed and mode is not None:
            adapter.chmod_if_supported(target, mode)
        ensured.append(target)
    return ensured


def infer_worker_profile(
    task_text: str = "", *, role: str = "", paths: Sequence[str] = (), explicit_profile: str | None = None,
) -> str:
    """Infer worker mount profile from generic task keywords (review, kg/omnibus, or code)."""
    if explicit_profile is not None and str(explicit_profile).strip():
        return str(explicit_profile).strip()
    if str(role or "").strip().lower() == "orchestrator":
        return "orchestrator"
    low = " ".join([str(task_text or ""), str(role or ""), *(str(p) for p in paths)]).lower()
    if "/tmp/mr-reviews" in low or _REVIEW_WORD_RE.search(low):
        return "worker_review"
    if _KG_WORD_RE.search(low):
        return "worker_kg"
    return "worker_code"
