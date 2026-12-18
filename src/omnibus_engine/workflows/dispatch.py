# SPDX-License-Identifier: Apache-2.0
"""Vendor-neutral tiered task dispatcher with T3 gating, worker isolation, and Herdr launch."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
from typing import Any, Callable, Mapping, Sequence

from omnibus_engine.integrations.herdr_client import HerdrClient
from omnibus_engine.store.factory import read_json_safe
from omnibus_engine.store.protocol import OmnibusStateStore
from omnibus_engine.workflows.workspace_profile import (
    DEFAULT_WORKER_UNSET_ENV,
    infer_worker_profile,
    resolve_add_dirs,
    resolve_unset_env,
)

DISPATCH_TIERS_ENV = "OMNIBUS_DISPATCH_TIERS"
HERDR_URL_ENV = "HERDR_URL"
_TIER_ORDER: tuple[str, ...] = ("T0", "T1", "T2", "T3")
_FAILED_RUN_STATUSES = frozenset({"failed", "error", "rejected"})
_SLUG_RE = re.compile(r"[^a-z0-9-]+")

DEFAULT_DISPATCH_TIERS_CONFIG: dict[str, Any] = {
    "version": 1,
    "default_tier": "T1",
    "tiers": {
        "T0": {"label": "local-free", "engine": "local", "model": "local-free-model", "gated": False, "cost_class": "free"},
        "T1": {"label": "default-coding", "engine": "default", "model": "default-coding-model", "gated": False, "cost_class": "standard"},
        "T2": {"label": "refactor-and-architecture", "engine": "default", "model": "refactor-model", "gated": False, "cost_class": "elevated"},
        "T3": {"label": "frontier-escalated", "engine": "default", "model": "frontier-model", "gated": True, "cost_class": "frontier"},
    },
    "routing_rules": {
        "t0_docs_config": {
            "target_tier": "T0", "evaluated_before": ["T2"],
            "scope_prefixes": ["docs/", "config/", ".ai/"],
            "scope_extensions": [".md", ".markdown", ".rst", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"],
            "keywords": ["docs", "documentation", "readme", "changelog", "markdown", "config", "typo"],
            "excluded_keywords": ["security", "auth", "refactor", "architecture", "migration", "kg", "knowledge graph", "mls"],
        },
        "t2_refactor": {
            "target_tier": "T2", "min_scope_paths": 5,
            "keywords": ["refactor", "architecture", "redesign", "migration", "multi-file", "cross-module", "schema"],
        },
        "t3_gate": {
            "target_tier": "T3", "gated": True, "allowed_priorities": ["P0"],
            "unlock_scope_keywords": ["security", "architecture", "kg", "knowledge graph", "mls", "auth"],
            "unlock_on_prior_phase1_failure": True, "require_explicit_escalate_reason": True,
        },
    },
}


def _dedupe_strs(values: Sequence[Any]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in values:
        val = str(raw or "").strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _resolve_omnibus_home(home: Path | None = None) -> Path | None:
    if home is not None:
        return Path(home).expanduser()
    raw = os.environ.get("OMNIBUS_HOME", "").strip()
    return Path(raw).expanduser() if raw else None


def _candidate_sources(config_path: Path | str | None = None, *, home: Path | None = None) -> list[tuple[str, Path, bool]]:
    candidates: list[tuple[str, Path, bool]] = []
    if config_path is not None and str(config_path).strip():
        candidates.append(("explicit_config_path", Path(config_path).expanduser(), False))
    env_cfg = os.environ.get(DISPATCH_TIERS_ENV, "").strip()
    if env_cfg:
        candidates.append(("env_dispatch_tiers", Path(env_cfg).expanduser(), False))
    eff_home = _resolve_omnibus_home(home)
    if eff_home is not None:
        candidates.append(("omnibus_home_dispatch_tiers", eff_home / "dispatch-tiers.json", False))
    user_home = Path.home() / ".omnibus"
    candidates.append(("user_home_dispatch_tiers", user_home / "dispatch-tiers.json", False))
    if eff_home is not None:
        candidates.append(("omnibus_home_config_json", eff_home / "config.json", True))
    candidates.append(("user_home_config_json", user_home / "config.json", True))
    return candidates


def _read_json_strict(path: Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read dispatch tiers config '{path}': {exc}") from exc
    if not raw.strip():
        raise ValueError(f"Dispatch tiers config '{path}' is empty.")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"Dispatch tiers config '{path}' contains invalid JSON: {exc}") from exc


def _normalize_dispatch_config(doc: Any, source_label: str) -> dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise ValueError(f"Dispatch tiers config from {source_label} must be a JSON object.")
    merged = copy.deepcopy(DEFAULT_DISPATCH_TIERS_CONFIG)
    raw_tiers = doc.get("tiers")
    if raw_tiers is None and any(k in doc for k in _TIER_ORDER):
        raw_tiers = {k: doc[k] for k in _TIER_ORDER if k in doc}
    if raw_tiers is not None:
        if not isinstance(raw_tiers, Mapping):
            raise ValueError(f"Dispatch tiers 'tiers' in {source_label} must be a JSON object.")
        for t_key, t_val in raw_tiers.items():
            norm_key = str(t_key or "").strip().upper()
            if not norm_key or not isinstance(t_val, Mapping):
                raise ValueError(f"Dispatch tier '{t_key}' in {source_label} must be a JSON object.")
            base = dict(merged["tiers"].get(norm_key, {}))
            base.update({k: v for k, v in t_val.items() if v is not None})
            base["gated"] = bool(base.get("gated", norm_key == "T3"))
            if not str(base.get("model") or "").strip():
                raise ValueError(f"Dispatch tier '{norm_key}' in {source_label} requires a non-empty 'model'.")
            merged["tiers"][norm_key] = base
    if "default_tier" in doc and doc["default_tier"] is not None:
        dt = str(doc["default_tier"]).strip().upper()
        if dt not in merged["tiers"]:
            raise ValueError(f"Unknown default_tier '{dt}' in {source_label}.")
        merged["default_tier"] = dt
    raw_rules = doc.get("routing_rules")
    if raw_rules is not None:
        if not isinstance(raw_rules, Mapping):
            raise ValueError(f"Dispatch 'routing_rules' in {source_label} must be a JSON object.")
        for r_key, r_val in raw_rules.items():
            if not isinstance(r_val, Mapping):
                raise ValueError(f"Routing rule '{r_key}' in {source_label} must be a JSON object.")
            existing = dict(merged["routing_rules"].get(r_key, {}))
            existing.update(dict(r_val))
            merged["routing_rules"][r_key] = existing
    return merged


def inspect_dispatch_tiers_config(
    config_path: Path | str | None = None,
    *,
    home: Path | None = None,
    require_explicit: bool = True,
) -> dict[str, Any]:
    """Resolve and validate the highest-precedence dispatch tier configuration."""
    if require_explicit:
        if config_path is not None and str(config_path).strip():
            exp = Path(config_path).expanduser()
            if not exp.is_file():
                return {"ok": False, "source": "explicit_config_path", "config_path": str(exp), "error": f"Explicit dispatch tiers config not found: '{exp}'", "config": copy.deepcopy(DEFAULT_DISPATCH_TIERS_CONFIG)}
        else:
            env_cfg = os.environ.get(DISPATCH_TIERS_ENV, "").strip()
            if env_cfg and not Path(env_cfg).expanduser().is_file():
                exp = Path(env_cfg).expanduser()
                return {"ok": False, "source": "env_dispatch_tiers", "config_path": str(exp), "error": f"{DISPATCH_TIERS_ENV} points to missing file: '{env_cfg}'", "config": copy.deepcopy(DEFAULT_DISPATCH_TIERS_CONFIG)}

    seen: set[Path] = set()
    for source_kind, cand_path, is_cfg_json in _candidate_sources(config_path, home=home):
        if cand_path in seen or not cand_path.is_file():
            continue
        seen.add(cand_path)
        try:
            if is_cfg_json:
                doc = read_json_safe(cand_path, None)
                if not isinstance(doc, Mapping) or doc.get("dispatch_tiers") is None:
                    continue
                cfg = _normalize_dispatch_config(doc["dispatch_tiers"], f"{cand_path}['dispatch_tiers']")
            else:
                cfg = _normalize_dispatch_config(_read_json_strict(cand_path), str(cand_path))
            return {"ok": True, "source": source_kind, "config_path": str(cand_path), "error": "", "config": cfg}
        except ValueError as exc:
            return {"ok": False, "source": source_kind, "config_path": str(cand_path), "error": str(exc), "config": copy.deepcopy(DEFAULT_DISPATCH_TIERS_CONFIG)}

    return {"ok": True, "source": "defaults", "config_path": "", "error": "", "config": copy.deepcopy(DEFAULT_DISPATCH_TIERS_CONFIG)}


def load_dispatch_tiers(config_path: Path | str | None = None, *, home: Path | None = None) -> dict[str, Any]:
    """Load dispatch tiers following precedence down to generic built-in defaults."""
    report = inspect_dispatch_tiers_config(config_path=config_path, home=home, require_explicit=True)
    if not report["ok"]:
        raise ValueError(report["error"])
    return report["config"]


def _keyword_match(text: str, keywords: Sequence[str]) -> str | None:
    low = text.lower()
    for kw in keywords:
        term = str(kw or "").strip().lower()
        if not term:
            continue
        pat = r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])"
        if re.search(pat, low):
            return term
    return None


def _has_prior_phase1_failure(prior_failures: Sequence[Mapping[str, Any]] | int, task: Mapping[str, Any] | None) -> bool:
    if isinstance(prior_failures, int) and not isinstance(prior_failures, bool):
        if prior_failures > 0:
            return True
    elif isinstance(prior_failures, Sequence) and not isinstance(prior_failures, (str, bytes)):
        for item in prior_failures:
            if not isinstance(item, Mapping):
                continue
            phase = str(item.get("phase") or "1").strip().lower()
            is_phase1 = phase in {"1", "phase-1", "phase1", "phase_1", ""}
            status = str(item.get("status") or "").strip().lower()
            failed = status in _FAILED_RUN_STATUSES or item.get("verification_passed") is False or bool(item.get("failed"))
            if is_phase1 and failed:
                return True
    if task:
        if bool(task.get("prior_phase1_failure")) or bool(task.get("phase1_failed")):
            return True
        raw_cnt = task.get("failed_runs")
        if isinstance(raw_cnt, int) and not isinstance(raw_cnt, bool) and raw_cnt > 0:
            return True
    return False


def _extract_task_inputs(
    task: Mapping[str, Any] | None, *, scope_paths: Sequence[str], priority: str, title: str, description: str,
) -> tuple[str, str, str, list[str], str]:
    t = task or {}
    eff_priority = (priority or str(t.get("priority") or "")).strip().upper()
    eff_title, eff_desc = title or str(t.get("title") or ""), description or str(t.get("description") or "")
    raw_scopes = list(scope_paths) if scope_paths else list(t.get("locked_scope") or t.get("scope") or [])
    eff_scopes = _dedupe_strs(p.replace("\\", "/").lstrip("./") for p in raw_scopes)
    tags = _dedupe_strs(list(t.get("tags") or []) + list(t.get("labels") or []))
    return eff_priority, eff_title, eff_desc, eff_scopes, " ".join([eff_title, eff_desc, *eff_scopes, *tags]).strip()


def check_t3_gate(
    *,
    task: Mapping[str, Any] | None = None,
    escalate: str | bool | None = None,
    prior_failures: Sequence[Mapping[str, Any]] | int = (),
    scope_paths: Sequence[str] = (),
    priority: str = "",
    title: str = "",
    description: str = "",
    tier_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate whether gated T3 frontier dispatch is unlocked."""
    cfg = tier_config if tier_config is not None else DEFAULT_DISPATCH_TIERS_CONFIG
    t3_cfg = (cfg.get("tiers") or {}).get("T3") or {}
    gate_rule = (cfg.get("routing_rules") or {}).get("t3_gate") or {}
    gated = bool(t3_cfg.get("gated", gate_rule.get("gated", True)))

    eff_priority, _title, _desc, _scopes, combined_text = _extract_task_inputs(
        task, scope_paths=scope_paths, priority=priority, title=title, description=description
    )
    triggers: list[str] = []
    esc_reason = ""
    if isinstance(escalate, str) and escalate.strip():
        esc_reason = escalate.strip()
        triggers.append("explicit_escalate")
    elif escalate is None and task and str(task.get("dispatch_escalation_reason") or task.get("escalation_reason") or "").strip():
        esc_reason = str(task.get("dispatch_escalation_reason") or task.get("escalation_reason")).strip()
        triggers.append("explicit_escalate")

    allowed_prios = {str(p).strip().upper() for p in (gate_rule.get("allowed_priorities") or ["P0"])}
    unlock_kws = gate_rule.get("unlock_scope_keywords") or ["security", "architecture", "kg", "knowledge graph", "mls", "auth"]
    matched_kw = _keyword_match(combined_text, unlock_kws)
    if eff_priority in allowed_prios and matched_kw is not None:
        triggers.append(f"p0_scope:{matched_kw}")

    if bool(gate_rule.get("unlock_on_prior_phase1_failure", True)) and _has_prior_phase1_failure(prior_failures, task):
        triggers.append("prior_phase1_failure")

    allowed = (not gated) or bool(triggers)
    reason = ", ".join(triggers) if triggers else (
        "T3 is gated: provide --escalate '<reason>', P0 security/architecture/kg scope, or a prior Phase-1 failure."
    )
    return {
        "allowed": allowed,
        "gated": gated,
        "reason": reason,
        "unlock_triggers": triggers,
        "escalation_reason": esc_reason,
    }


def _is_t0_docs_config(scope_paths: Sequence[str], combined_text: str, rule: Mapping[str, Any]) -> bool:
    excluded = rule.get("excluded_keywords") or []
    if _keyword_match(combined_text, excluded) is not None:
        return False
    prefixes = tuple(str(p).lower() for p in (rule.get("scope_prefixes") or []))
    exts = tuple(str(e).lower() for e in (rule.get("scope_extensions") or []))
    if scope_paths:
        for path in scope_paths:
            low = path.lower()
            if not (any(low.startswith(pref) for pref in prefixes) or any(low.endswith(ext) for ext in exts)):
                return False
        return True
    return _keyword_match(combined_text, rule.get("keywords") or []) is not None


def select_dispatch_tier(
    *,
    task: Mapping[str, Any] | None = None,
    requested_tier: str | None = None,
    escalate: str | None = None,
    prior_failures: Sequence[Mapping[str, Any]] | int = (),
    scope_paths: Sequence[str] = (),
    priority: str = "",
    title: str = "",
    description: str = "",
    config_path: Path | str | None = None,
    home: Path | None = None,
    tier_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Select dispatch tier (T0 docs/config before T2 refactor, T1 default, gated T3)."""
    cfg = dict(tier_config) if tier_config is not None else load_dispatch_tiers(config_path=config_path, home=home)
    tiers = cfg.get("tiers") or {}
    rules = cfg.get("routing_rules") or {}
    eff_priority, eff_title, eff_desc, eff_scopes, combined = _extract_task_inputs(
        task, scope_paths=scope_paths, priority=priority, title=title, description=description
    )
    gate = check_t3_gate(
        task=task, escalate=escalate, prior_failures=prior_failures, scope_paths=eff_scopes,
        priority=eff_priority, title=eff_title, description=eff_desc, tier_config=cfg,
    )

    reason = ""
    if requested_tier is not None and str(requested_tier).strip():
        chosen = str(requested_tier).strip().upper()
        if chosen not in tiers:
            raise ValueError(f"Unknown dispatch tier '{chosen}'. Available: {sorted(tiers.keys())}")
        if chosen == "T3" and not gate["allowed"]:
            raise ValueError(f"T3_GATE_LOCKED: {gate['reason']}")
        reason = f"explicit_tier:{chosen}"
    elif escalate and str(escalate).strip():
        chosen = "T3"
        reason = f"escalated:{gate['reason']}"
    elif gate["allowed"] and gate["unlock_triggers"]:
        chosen = "T3"
        reason = f"t3_unlocked:{gate['reason']}"
    elif _is_t0_docs_config(eff_scopes, combined, rules.get("t0_docs_config") or {}):
        chosen = str((rules.get("t0_docs_config") or {}).get("target_tier") or "T0").upper()
        reason = "t0_docs_config_scope"
    else:
        t2_rule = rules.get("t2_refactor") or {}
        min_paths = int(t2_rule.get("min_scope_paths", 5))
        t2_kw = _keyword_match(" ".join([eff_title, eff_desc]), t2_rule.get("keywords") or [])
        if len(eff_scopes) >= min_paths or t2_kw is not None:
            chosen = str(t2_rule.get("target_tier") or "T2").upper()
            reason = f"t2_scope_count:{len(eff_scopes)}" if len(eff_scopes) >= min_paths else f"t2_keyword:{t2_kw}"
        else:
            chosen = str(cfg.get("default_tier") or "T1").upper()
            reason = "default_tier"

    spec = dict(tiers[chosen])
    return {
        "tier": chosen,
        "model": str(spec.get("model") or ""),
        "engine": str(spec.get("engine") or "default"),
        "label": str(spec.get("label") or chosen.lower()),
        "cost_class": str(spec.get("cost_class") or ""),
        "reason": reason,
        "t3_gate": gate,
        "escalated": chosen == "T3" and bool(gate["unlock_triggers"]),
    }


def _task_slug(task_id: str) -> str:
    cleaned = _SLUG_RE.sub("-", task_id.strip().lower()).strip("-")
    return cleaned or "task"


def _probe_herdr(herdr_url: str | None, herdr_client: HerdrClient | None) -> dict[str, Any] | None:
    eff_url = (herdr_url if herdr_url is not None else os.environ.get(HERDR_URL_ENV, "")).strip()
    if herdr_client is None and not eff_url:
        return None
    client = herdr_client if herdr_client is not None else HerdrClient(eff_url)
    try:
        health = client.health()
        workspaces = client.list_workspaces() if health.get("status") == 200 else None
        return {"ok": health.get("status") == 200, "health": health, "workspaces": workspaces}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def build_dispatch_plan(
    task_id: str,
    *,
    task: Mapping[str, Any] | None = None,
    store: OmnibusStateStore | None = None,
    requested_tier: str | None = None,
    profile: str | None = None,
    escalate: str | None = None,
    worktree: str | Path | bool | None = None,
    dry_run: bool = True,
    focus: bool = True,
    prior_failures: Sequence[Mapping[str, Any]] | int = (),
    scope_paths: Sequence[str] = (),
    priority: str = "",
    title: str = "",
    description: str = "",
    config_path: Path | str | None = None,
    mounts_config_path: Path | str | None = None,
    home: Path | None = None,
    workspace_dir: Path | str | None = None,
    herdr_url: str | None = None,
    herdr_client: HerdrClient | None = None,
    herdr_launcher: Callable[[list[str], dict[str, str], list[str]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build (and optionally execute) an isolated tiered dispatch plan with mount profile and Herdr launch."""
    clean_id = str(task_id or "").strip()
    if not clean_id:
        raise ValueError("task_id must be non-empty.")

    resolved_task = dict(task) if task is not None else (store.get_task(clean_id) if store is not None else None)
    cfg_report = inspect_dispatch_tiers_config(config_path=config_path, home=home, require_explicit=True)
    if not cfg_report["ok"]:
        raise ValueError(cfg_report["error"])

    tier_sel = select_dispatch_tier(
        task=resolved_task, requested_tier=requested_tier, escalate=escalate, prior_failures=prior_failures,
        scope_paths=scope_paths, priority=priority, title=title, description=description,
        tier_config=cfg_report["config"],
    )
    _prio, eff_title, eff_desc, eff_scopes, _comb = _extract_task_inputs(
        resolved_task, scope_paths=scope_paths, priority=priority, title=title, description=description
    )
    worker_profile = infer_worker_profile(f"{eff_title} {eff_desc}".strip(), paths=eff_scopes, explicit_profile=profile)

    repo_root = Path(workspace_dir).expanduser().resolve() if workspace_dir is not None else Path.cwd().resolve()
    slug = _task_slug(clean_id)
    branch_name = f"feat/{slug}"
    wt_path: Path | None = None
    if isinstance(worktree, (str, Path)) and str(worktree).strip():
        wt_path = Path(worktree).expanduser().resolve()
    elif worktree is True:
        wt_path = (repo_root.parent / f"{repo_root.name}-wt" / slug).resolve()

    eff_cwd = wt_path if wt_path is not None else repo_root
    add_dirs = resolve_add_dirs(worker_profile, config_path=mounts_config_path, home=home, workspace_dir=eff_cwd)
    unset_env = resolve_unset_env(worker_profile, config_path=mounts_config_path, home=home)
    if worker_profile != "orchestrator":
        for var in DEFAULT_WORKER_UNSET_ENV:
            if var not in unset_env:
                unset_env.append(var)

    worker_env = {
        "OMNIBUS_SUBAGENT": "1",
        "OMNIBUS_DELEGATION_ROLE": "worker",
        "OMNIBUS_DISPATCH_TASK": clean_id,
        "OMNIBUS_DISPATCH_TIER": tier_sel["tier"],
        "OMNIBUS_DISPATCH_MODEL": tier_sel["model"],
        "OMNIBUS_WORKSPACE_PROFILE": worker_profile,
    }
    worktree_cmd = (
        ["git", "-C", str(repo_root), "worktree", "add", "-b", branch_name, str(wt_path)]
        if wt_path is not None else []
    )
    herdr_cmd = ["herdr", "pane", "run", "--cwd", str(eff_cwd), "--title", clean_id, "--model", tier_sel["model"]]
    if not focus:
        herdr_cmd.append("--no-focus")
    for adir in add_dirs:
        herdr_cmd.extend(["--add-dir", adir])

    unset_prefix = f"unset {' '.join(unset_env)}" if unset_env else ""
    shell_preview = (f"{unset_prefix} && " if unset_prefix else "") + " ".join(shlex.quote(a) for a in herdr_cmd)

    plan: dict[str, Any] = {
        "ok": True, "task_id": clean_id, "tier": tier_sel["tier"], "model": tier_sel["model"],
        "engine": tier_sel["engine"], "selection_reason": tier_sel["reason"], "t3_gate": tier_sel["t3_gate"],
        "escalated": tier_sel["escalated"], "profile": worker_profile, "add_dirs": add_dirs,
        "unset_env": unset_env, "worker_env": worker_env, "env_unset_command": unset_prefix,
        "workspace_dir": str(eff_cwd), "worktree_path": str(wt_path) if wt_path is not None else "",
        "worktree_branch": branch_name if wt_path is not None else "", "worktree_command": worktree_cmd,
        "herdr_command": herdr_cmd, "shell_preview": shell_preview, "focus": bool(focus), "dry_run": bool(dry_run),
        "config_source": cfg_report["source"], "config_path": cfg_report["config_path"], "launched": False,
    }

    if dry_run:
        return plan

    if wt_path is not None and not wt_path.exists():
        wt_proc = subprocess.run(worktree_cmd, capture_output=True, text=True, timeout=30, check=False)
        plan["worktree_created"] = wt_proc.returncode == 0
        if wt_proc.returncode != 0:
            plan["ok"] = False
            plan["error"] = (wt_proc.stderr or wt_proc.stdout).strip() or "git worktree add failed"
            return plan

    herdr_probe = _probe_herdr(herdr_url, herdr_client)
    if herdr_probe is not None:
        plan["herdr_status"] = herdr_probe

    if herdr_launcher is not None:
        launch_res = herdr_launcher(herdr_cmd, worker_env, unset_env)
        plan["launch_result"] = launch_res
        plan["launched"] = bool(launch_res.get("ok", True))
    elif shutil.which("herdr"):
        child_env = {k: v for k, v in os.environ.items() if k not in set(unset_env)}
        child_env.update(worker_env)
        proc = subprocess.run(herdr_cmd, env=child_env, capture_output=True, text=True, timeout=30, check=False)
        plan["launched"] = proc.returncode == 0
        plan["launch_result"] = {"returncode": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}
        if proc.returncode != 0:
            plan["ok"] = False
            plan["error"] = proc.stderr.strip() or proc.stdout.strip() or "herdr launch failed"
    else:
        plan["launched"] = False
        plan["launch_skipped_reason"] = "herdr_binary_not_found"

    if store is not None and plan["ok"]:
        store.record_run({
            "id": f"dispatch-{clean_id}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "task_id": clean_id,
            "run_kind": "dispatch",
            "status": "dispatched" if plan["launched"] else "planned",
            "tier": tier_sel["tier"],
            "model": tier_sel["model"],
            "escalated": tier_sel["escalated"],
            "escalation_reason": tier_sel["t3_gate"].get("escalation_reason", ""),
            "profile": worker_profile,
            "workspace_dir": str(eff_cwd),
        })
    return plan
