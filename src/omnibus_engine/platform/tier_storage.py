# SPDX-License-Identifier: Apache-2.0
"""External Knowledge Graph & runtime data storage isolation for Omnibus.

Prevents company, group, and personal Knowledge Graph payloads from being edited
inside tool repositories (``omnibus``, ``opscryer``, ``meshworks``) by resolving
and provisioning per-workstation external tier directories under ``OMNIBUS_HOME``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, Optional, Tuple

from omnibus_engine.platform.keystore import omnibus_home, ensure_private_dir, load_local_key, write_private_bytes
from omnibus_engine.security.harness_guard import resolve_harness_environment
from omnibus_engine.store.factory import OMNIBUS_ROOT, DATA_DIR, read_json_safe, write_json_atomic

TIERS_DIR_ENV = "OMNIBUS_TIERS_DIR"
DATA_DIR_ENV = "OMNIBUS_DATA_DIR"

TIER_KG_FILE_ENVS: Dict[str, str] = {
    "company": "OMNIBUS_COMPANY_KG_FILE",
    "group": "OMNIBUS_GROUP_KG_FILE",
    "personal": "OMNIBUS_PERSONAL_KG_FILE",
}

TIER_SKILLS_DIR_ENVS: Dict[str, str] = {
    "company": "OMNIBUS_COMPANY_SKILLS_DIR",
    "group": "OMNIBUS_GROUP_SKILLS_DIR",
    "personal": "OMNIBUS_PERSONAL_SKILLS_DIR",
}

_TOOL_REPO_MARKERS: Tuple[Tuple[str, ...], ...] = (
    ("src", "omnibus_engine", "kg", "curator.py"),
    ("omnibus_engine", "kg_curator.py"),
    ("opscryer_browser.py",),
    ("src", "opscryer", "__init__.py"),
    ("src", "meshworks", "cast.py"),
    ("meshworks", "cast_harness.py"),
)


class ToolRepoWriteBlockedError(ValueError):
    """Raised when a Knowledge Graph write/bind targets a code/tool repository."""


def _has_symlink_component(path: Path) -> bool:
    cur = Path(path)
    while True:
        try:
            if cur.is_symlink():
                return True
        except OSError:
            return True
        if cur.parent == cur:
            break
        cur = cur.parent
    return False


def find_enclosing_tool_repo(path: Path, engine_root: Path = OMNIBUS_ROOT) -> Optional[Path]:
    """Return the enclosing tool repository root when ``path`` sits inside a tool repo."""
    try:
        eng_resolved = Path(engine_root).resolve()
        cand_resolved = Path(path).resolve()
    except OSError:
        return Path(engine_root)

    if cand_resolved == eng_resolved or cand_resolved.is_relative_to(eng_resolved):
        return eng_resolved

    for ancestor in (cand_resolved, *cand_resolved.parents):
        if (ancestor / ".git").exists() and any((ancestor.joinpath(*parts)).is_file() for parts in _TOOL_REPO_MARKERS):
            return ancestor
    return None


def find_enclosing_git_repo(path: Path) -> Optional[Path]:
    """Return the enclosing Git repository root when ``path`` sits inside any Git repository."""
    try:
        cand_resolved = Path(path).resolve()
    except OSError:
        return None
    for ancestor in (cand_resolved, *cand_resolved.parents):
        try:
            os.lstat(ancestor / ".git")
            return ancestor
        except OSError:
            continue
    return None


def is_inside_tool_repository(path: Path, engine_root: Path = OMNIBUS_ROOT) -> bool:
    """Return True iff ``path`` resides inside a tracked tool/code repository."""
    return find_enclosing_tool_repo(path, engine_root=engine_root) is not None


def assert_external_kg_write_target(
    target_path: Path,
    allow_engine_repo_write: bool = False,
    engine_root: Path = OMNIBUS_ROOT,
    *,
    allow_worktree_staging: bool = False,
    home: Optional[Path] = None,
) -> Path:
    """Fail closed when a Knowledge Graph mutation targets a tool repo, arbitrary git repo, or symlink."""
    candidate = Path(target_path)
    if _has_symlink_component(candidate):
        raise ToolRepoWriteBlockedError(
            f"TOOL_REPO_KG_WRITE_BLOCKED: Refusing symlink Knowledge Graph path '{candidate}'."
        )
    if not allow_engine_repo_write:
        repo = find_enclosing_tool_repo(candidate, engine_root=engine_root)
        if repo is not None:
            raise ToolRepoWriteBlockedError(
                f"TOOL_REPO_KG_WRITE_BLOCKED: Refusing to write or stage Knowledge Graph data inside tool repository "
                f"'{repo}'. Run 'omnibus init' or 'omnibus kg bind-repo' to use an external tier directory."
            )
    cand_resolved = candidate.resolve()
    if not allow_engine_repo_write and not allow_worktree_staging:
        inside_omnibus_home = False
        try:
            eff_home_resolved = _effective_omnibus_home(home).resolve()
            inside_omnibus_home = cand_resolved == eff_home_resolved or cand_resolved.is_relative_to(eff_home_resolved)
        except (ValueError, OSError):
            inside_omnibus_home = False
        inside_worktree_staging = any(p.name == ".kg-worktrees" for p in cand_resolved.parents)
        if not inside_omnibus_home and not inside_worktree_staging:
            git_repo = find_enclosing_git_repo(cand_resolved)
            if git_repo is not None:
                raise ToolRepoWriteBlockedError(
                    f"GIT_REPO_KG_WRITE_BLOCKED: Refusing direct Knowledge Graph write inside Git repository "
                    f"'{git_repo}' outside OMNIBUS_HOME. Stage via mr_stager worktree or store tiers under OMNIBUS_HOME."
                )
    return cand_resolved


def _effective_omnibus_home(home: Optional[Path] = None) -> Path:
    return Path(home) if home is not None else omnibus_home()


def _load_workstation_cfg(home: Optional[Path] = None) -> Dict[str, Any]:
    doc = read_json_safe(_effective_omnibus_home(home) / "config.json", None)
    return doc if isinstance(doc, dict) else {}


def resolve_runtime_data_dir(explicit: Optional[Path] = None, home: Optional[Path] = None) -> Path:
    """Resolve runtime Omnibus data dir (explicit -> explicit home -> OMNIBUS_STATE_ROOT -> OMNIBUS_DATA_DIR -> config -> OMNIBUS_HOME -> DATA_DIR)."""
    if explicit is not None:
        return Path(explicit)
    if home is not None:
        cfg = _load_workstation_cfg(home)
        raw_cfg_dir = str(cfg.get("data_dir") or "").strip()
        return Path(raw_cfg_dir) if raw_cfg_dir else (Path(home) / "data")
    env_state_root = os.environ.get("OMNIBUS_STATE_ROOT", "").strip()
    if env_state_root:
        return Path(env_state_root) / "data"
    env_dir = os.environ.get(DATA_DIR_ENV, "").strip()
    if env_dir:
        return Path(env_dir)
    cfg = _load_workstation_cfg(None)
    raw_cfg_dir = str(cfg.get("data_dir") or "").strip()
    if raw_cfg_dir:
        return Path(raw_cfg_dir)
    env_home = os.environ.get("OMNIBUS_HOME", "").strip()
    if env_home:
        return Path(env_home) / "data"
    return DATA_DIR


def resolve_tier_kg_file(tier: str, home: Optional[Path] = None) -> Path:
    """Resolve the external curated-graph.json path for ``company``, ``group``, or ``personal``."""
    tier_norm = str(tier or "personal").strip().lower()
    env_var = TIER_KG_FILE_ENVS.get(tier_norm, "")
    if env_var:
        raw_env = os.environ.get(env_var, "").strip()
        if raw_env:
            return Path(raw_env)
    tier_dirs = resolve_workstation_tier_dirs(home)
    if tier_norm in tier_dirs:
        return tier_dirs[tier_norm] / "curated-graph.json"
    env_tiers_dir = os.environ.get(TIERS_DIR_ENV, "").strip()
    if env_tiers_dir:
        return Path(env_tiers_dir) / f"{tier_norm}-skills" / "curated-graph.json"
    eff_home = _effective_omnibus_home(home)
    return eff_home / "tiers" / f"{tier_norm}-skills" / "curated-graph.json"


def resolve_workstation_tier_dirs(home: Optional[Path] = None) -> Dict[str, Path]:
    """Return configured external tier directories from ``<OMNIBUS_HOME>/config.json``."""
    cfg = _load_workstation_cfg(home)
    out: Dict[str, Path] = {}
    tier_dirs_raw = cfg.get("tier_dirs") if isinstance(cfg.get("tier_dirs"), dict) else {}
    tiers_root_raw = str(cfg.get("tiers_dir") or "").strip()
    for tier in ("company", "group", "personal"):
        raw = str(tier_dirs_raw.get(tier) or "").strip()
        if not raw and tiers_root_raw:
            candidate = Path(tiers_root_raw) / f"{tier}-skills"
            if candidate.is_dir():
                raw = str(candidate)
        if raw:
            out[tier] = Path(raw)
    return out


def _run_git_local(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {**resolve_harness_environment(), "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=env,
    )


def _init_external_tier_git(tier_dir: Path, tier_name: str) -> None:
    if (tier_dir / ".git").exists():
        return
    gitattributes = tier_dir / ".gitattributes"
    if not gitattributes.exists():
        with open(gitattributes, "w", encoding="utf-8", newline="\n") as handle:
            handle.write("* text=auto eol=lf\n")
    init_res = _run_git_local(["init", "-b", "main"], cwd=tier_dir)
    if init_res.returncode != 0:
        _run_git_local(["init"], cwd=tier_dir)
        _run_git_local(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=tier_dir)
    _run_git_local(["config", "core.autocrlf", "false"], cwd=tier_dir)
    _run_git_local(["config", "commit.gpgsign", "false"], cwd=tier_dir)
    if not _run_git_local(["config", "--get", "user.name"], cwd=tier_dir).stdout.strip():
        _run_git_local(["config", "user.name", "Omnibus Tier Bootstrap"], cwd=tier_dir)
    if not _run_git_local(["config", "--get", "user.email"], cwd=tier_dir).stdout.strip():
        _run_git_local(["config", "user.email", "omnibus-kg@localhost"], cwd=tier_dir)
    _run_git_local(["add", "-A"], cwd=tier_dir)
    _run_git_local(["commit", "-m", f"chore: initialize external {tier_name} knowledge tier"], cwd=tier_dir)


def _copy_seed_tree(src_dir: Path, dst_dir: Path, *, copy_curated_graph: bool) -> None:
    if not src_dir.is_dir():
        return
    for item in sorted(src_dir.rglob("*")):
        rel = item.relative_to(src_dir)
        if ".git" in rel.parts or "live-watch-canary" in rel.parts:
            continue
        if rel.as_posix() == "curated-graph.json" and not copy_curated_graph:
            continue
        if item.is_dir():
            (dst_dir / rel).mkdir(parents=True, exist_ok=True)
            continue
        target = dst_dir / rel
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = item.read_bytes().replace(b"\r\n", b"\n")
        with open(target, "wb") as handle:
            handle.write(raw)


def provision_external_tiers(
    tiers_root: Path,
    seed_from_examples: bool = True,
    init_git: bool = True,
    engine_root: Path = OMNIBUS_ROOT,
) -> Dict[str, Any]:
    """Create isolated external ``company``, ``group``, and ``personal`` tier repos outside tool repos."""
    from omnibus_engine.kg.curator import VALID_TIERS, load_tier_graph

    safe_root = assert_external_kg_write_target(Path(tiers_root), allow_engine_repo_write=False, engine_root=engine_root)
    safe_root.mkdir(parents=True, exist_ok=True)
    tier_dirs: Dict[str, str] = {}
    for tier_name in VALID_TIERS:
        tier_dir = safe_root / f"{tier_name}-skills"
        tier_dir.mkdir(parents=True, exist_ok=True)
        kg_file = tier_dir / "curated-graph.json"
        example_dir = Path(engine_root) / "example-repos" / f"{tier_name}-skills"
        if seed_from_examples and example_dir.is_dir():
            _copy_seed_tree(example_dir, tier_dir, copy_curated_graph=(tier_name in ("company", "group") and not kg_file.exists()))
        if not kg_file.exists():
            write_json_atomic(kg_file, load_tier_graph(tier_name, explicit_path=kg_file))
        if init_git:
            _init_external_tier_git(tier_dir, tier_name)
        tier_dirs[tier_name] = str(tier_dir)
    return {"tiers_dir": str(safe_root), "tier_dirs": tier_dirs}


def bind_external_tier_repo(
    tier: str,
    repo_dir: Path,
    home: Optional[Path] = None,
    create_if_missing: bool = True,
    engine_root: Path = OMNIBUS_ROOT,
) -> Dict[str, Any]:
    """Bind a tier (company|group|personal) to an external repository directory outside tool repos."""
    from omnibus_engine.kg.curator import VALID_TIERS, load_tier_graph, query_unified_knowledge
    from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate

    tier_name = str(tier or "").strip().lower()
    if tier_name not in VALID_TIERS:
        raise ValueError(f"Unsupported tier '{tier}'. Expected one of {VALID_TIERS}.")
    safe_repo = assert_external_kg_write_target(
        Path(repo_dir),
        allow_engine_repo_write=False,
        engine_root=engine_root,
        allow_worktree_staging=True,
        home=home,
    )
    if create_if_missing:
        safe_repo.mkdir(parents=True, exist_ok=True)
    elif not safe_repo.is_dir():
        raise FileNotFoundError(f"External tier directory not found: {safe_repo}")

    kg_file = safe_repo / "curated-graph.json"
    if not kg_file.exists():
        if not create_if_missing:
            raise FileNotFoundError(f"External tier curated-graph.json not found: {kg_file}")
        write_json_atomic(kg_file, load_tier_graph(tier_name, explicit_path=kg_file))

    doc = load_tier_graph(tier_name, explicit_path=kg_file)
    enforce_graph_boundary_gate(doc, target_tier=tier_name)

    eff_home = _effective_omnibus_home(home)
    ensure_private_dir(eff_home)
    load_local_key(home=eff_home, create=True)
    cfg = _load_workstation_cfg(eff_home)
    tier_dirs = dict(cfg.get("tier_dirs") or {}) if isinstance(cfg.get("tier_dirs"), dict) else {}
    tier_dirs[tier_name] = str(safe_repo)

    eff_data = Path(os.environ.get(DATA_DIR_ENV) or cfg.get("data_dir") or (eff_home / "data"))
    eff_data.mkdir(parents=True, exist_ok=True)
    updated_cfg = {
        "schema_version": cfg.get("schema_version") or "brain-workstation-config/v2",
        "mode": cfg.get("mode") or "local",
        "central_url": cfg.get("central_url") or "",
        **{k: v for k, v in cfg.items() if k not in {"schema_version", "mode", "central_url", "tier_dirs", "data_dir"}},
        "data_dir": str(eff_data),
        "tier_dirs": tier_dirs,
    }
    write_private_bytes(eff_home / "config.json", (json.dumps(updated_cfg, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    unified = query_unified_knowledge("", tier_paths={tier_name: kg_file}, home=eff_home)
    return {
        "status": "bound",
        "tier": tier_name,
        "repo_dir": str(safe_repo),
        "kg_file": str(kg_file),
        "storage_isolated": True,
        "graph_revision": unified.get("graph_revision"),
        "node_count": unified.get("total_nodes", 0),
        "edge_count": len(unified.get("matched_edges", [])),
    }
