# SPDX-License-Identifier: Apache-2.0
"""Safe, reversible workstation migrator from legacy ``~/.brain`` to ``~/.omnibus``.

Defaults to ``--dry-run`` (zero filesystem writes). Pass ``--apply`` to back up
existing state, migrate tier repos, curated KG graphs, pending KG write-queue
entries, and non-secret config into ``~/.omnibus`` while skipping secret/token
files, compiling predumped skills, and refreshing host integration.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from omnibus_engine.cli.cmd_integrations import apply_host_integration  # noqa: E402
from omnibus_engine.security.capsules import scan_payload_for_dlp  # noqa: E402
from omnibus_engine.skills.predump import compile_predumped_skills_bundle  # noqa: E402
from omnibus_engine.store.factory import read_json_safe, write_json_atomic  # noqa: E402

_TIER_SUBDIRS: tuple[str, ...] = (
    "company-skills",
    "group-skills",
    "personal-skills",
    "company",
    "group",
    "personal",
)
_SAFE_CONFIG_FILES: tuple[str, ...] = (
    "cast-models.json",
    "override-consent.json",
    "daily_log.json",
    "config.json",
    "central.json",
)
_FORBIDDEN_FILENAMES: frozenset[str] = frozenset({
    "oidc-session.json",
    ".env",
    "secrets.json",
    "token",
    "id_token",
    "refresh_token",
})
_FORBIDDEN_SUFFIXES: frozenset[str] = frozenset({".key", ".pem", ".enc", ".p12", ".pfx", ".secret"})


def _is_forbidden_secret_file(path: Path) -> bool:
    name = path.name.lower()
    if name in _FORBIDDEN_FILENAMES or name.startswith(".env."):
        return True
    return path.suffix.lower() in _FORBIDDEN_SUFFIXES


def _timestamp_slug() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _discover_tier_skill_dirs(omnibus_home: Path) -> dict[str, Path]:
    tiers_dir = omnibus_home / "tiers"
    mapping: dict[str, Path] = {}
    for tier, candidates in (
        ("company", ("company-skills", "company")),
        ("group", ("group-skills", "group")),
        ("personal", ("personal-skills", "personal")),
    ):
        for sub in candidates:
            cand = tiers_dir / sub
            if cand.is_dir() and any(cand.rglob("SKILL.md")):
                mapping[tier] = cand
                break
    return mapping


def _merge_kg_write_queue(src_queue: Path, dst_queue: Path, *, apply: bool) -> dict[str, Any]:
    src_doc = read_json_safe(src_queue, {})
    src_entries = src_doc.get("entries") if isinstance(src_doc, dict) else None
    if not isinstance(src_entries, list) or not src_entries:
        return {"status": "empty_source", "added": 0}

    dst_doc = read_json_safe(dst_queue, {"schema_version": "1", "entries": []})
    dst_entries = list(dst_doc.get("entries") or []) if isinstance(dst_doc, dict) else []
    seen_ids = {str(e.get("entry_id") or "") for e in dst_entries if isinstance(e, dict)}
    new_entries = [
        e for e in src_entries if isinstance(e, dict) and str(e.get("entry_id") or "") not in seen_ids
    ]
    if apply and new_entries:
        merged = {
            "schema_version": str(dst_doc.get("schema_version") or "1") if isinstance(dst_doc, dict) else "1",
            "entries": dst_entries + new_entries,
        }
        write_json_atomic(dst_queue, merged)
    return {
        "status": "merged" if (apply and new_entries) else ("would_merge" if new_entries else "already_present"),
        "added": len(new_entries),
        "total_after": len(dst_entries) + len(new_entries),
    }


def migrate_brain_home_to_omnibus(
    *,
    brain_home: Path | None = None,
    omnibus_home: Path | None = None,
    apply: bool = False,
    run_predump: bool = True,
    refresh_antigravity: bool = True,
    antigravity_plugin_dir: Path | None = None,
) -> dict[str, Any]:
    """Migrate non-secret tiers, curated graphs, queue, and config from ``~/.brain`` to ``~/.omnibus``."""
    src_home = Path(brain_home) if brain_home is not None else (Path.home() / ".brain")
    dst_home = Path(omnibus_home) if omnibus_home is not None else (
        Path(os.environ.get("OMNIBUS_HOME", "")).expanduser()
        if os.environ.get("OMNIBUS_HOME", "").strip()
        else (Path.home() / ".omnibus")
    )

    actions: list[dict[str, Any]] = []
    skipped_secrets: list[str] = []
    warnings: list[str] = []
    backup_dir: Path | None = None

    if not src_home.exists():
        return {
            "ok": True,
            "mode": "apply" if apply else "dry_run",
            "brain_home": str(src_home),
            "omnibus_home": str(dst_home),
            "source_exists": False,
            "actions": [],
            "skipped_secrets": [],
            "warnings": [f"Legacy brain home '{src_home}' does not exist; nothing to migrate."],
            "post_cutover_steps": _post_cutover_steps(src_home),
        }

    # Inventory forbidden secret/session artifacts so they are explicitly reported as never copied.
    for child in sorted(src_home.iterdir()):
        if child.is_file() and _is_forbidden_secret_file(child):
            skipped_secrets.append(child.name)

    if apply:
        dst_home.mkdir(parents=True, exist_ok=True)
        backup_dir = dst_home / "migration-backups" / f"brain-migration-{_timestamp_slug()}"
        backup_dir.mkdir(parents=True, exist_ok=True)

    # 1. Migrate tier repositories without clobbering existing Omnibus repos.
    src_tiers = src_home / "tiers"
    dst_tiers = dst_home / "tiers"
    for sub in _TIER_SUBDIRS:
        s_dir = src_tiers / sub
        if not s_dir.is_dir():
            continue
        d_dir = dst_tiers / sub
        if d_dir.exists():
            actions.append({
                "kind": "tier_dir",
                "name": sub,
                "source": str(s_dir),
                "target": str(d_dir),
                "status": "preserved_existing",
            })
            continue
        if apply:
            d_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(s_dir, d_dir, symlinks=False)
        actions.append({
            "kind": "tier_dir",
            "name": sub,
            "source": str(s_dir),
            "target": str(d_dir),
            "status": "copied" if apply else "would_copy",
        })

    # 2. Migrate top-level curated KG files if present directly under ~/.brain.
    for kg_name in ("curated-graph.json", "knowledge-graph.json"):
        s_file = src_home / kg_name
        if not s_file.is_file():
            continue
        d_file = dst_home / kg_name
        if d_file.exists():
            actions.append({"kind": "kg_file", "name": kg_name, "status": "preserved_existing", "target": str(d_file)})
            continue
        raw = s_file.read_text(encoding="utf-8", errors="replace")
        if scan_payload_for_dlp(raw):
            skipped_secrets.append(kg_name)
            warnings.append(f"Skipped '{kg_name}' because DLP scanner flagged credential-like tokens.")
            continue
        if apply:
            assert backup_dir is not None
            shutil.copy2(s_file, backup_dir / kg_name)
            d_file.write_bytes(raw.replace("\r\n", "\n").encode("utf-8"))
        actions.append({"kind": "kg_file", "name": kg_name, "status": "copied" if apply else "would_copy", "target": str(d_file)})

    # 3. Migrate safe non-secret JSON configuration files with DLP verification.
    for cfg_name in _SAFE_CONFIG_FILES:
        s_cfg = src_home / cfg_name
        if not s_cfg.is_file():
            continue
        d_cfg = dst_home / cfg_name
        if d_cfg.exists():
            actions.append({"kind": "config_file", "name": cfg_name, "status": "preserved_existing", "target": str(d_cfg)})
            continue
        raw = s_cfg.read_text(encoding="utf-8", errors="replace")
        if scan_payload_for_dlp(raw):
            skipped_secrets.append(cfg_name)
            warnings.append(f"Skipped '{cfg_name}' because DLP scanner flagged credential-like tokens.")
            continue
        if apply:
            assert backup_dir is not None
            shutil.copy2(s_cfg, backup_dir / cfg_name)
            d_cfg.write_bytes(raw.replace("\r\n", "\n").encode("utf-8"))
        actions.append({
            "kind": "config_file",
            "name": cfg_name,
            "status": "copied" if apply else "would_copy",
            "target": str(d_cfg),
        })

    # 4. Reconcile KG write queue entries by entry_id.
    src_queue = src_home / "kg_write_queue.json"
    if src_queue.is_file():
        dst_queue = dst_home / "kg_write_queue.json"
        if apply and backup_dir is not None and dst_queue.is_file():
            shutil.copy2(dst_queue, backup_dir / "kg_write_queue.pre_merge.json")
        q_res = _merge_kg_write_queue(src_queue, dst_queue, apply=apply)
        actions.append({"kind": "kg_write_queue", "source": str(src_queue), "target": str(dst_queue), **q_res})

    # 5. Compile predumped skills bundle when skills exist.
    predump_res: dict[str, Any] = {"status": "skipped"}
    if run_predump:
        tier_skill_dirs = _discover_tier_skill_dirs(dst_home if apply else src_home)
        if tier_skill_dirs:
            out_predump = dst_home / "predumped"
            if apply:
                try:
                    compiled = compile_predumped_skills_bundle(
                        tier_dirs=tier_skill_dirs,
                        output_dir=out_predump,
                        cast_models_path=(dst_home / "cast-models.json") if (dst_home / "cast-models.json").is_file() else None,
                    )
                    predump_res = {
                        "status": "compiled",
                        "output_dir": str(out_predump),
                        "skill_count": int(compiled.get("skill_count", 0)),
                    }
                except Exception as exc:
                    predump_res = {"status": "skipped_optional_dependency", "detail": str(exc)}
                    warnings.append(f"Predump skipped cleanly: {exc}")
            else:
                predump_res = {
                    "status": "would_compile",
                    "output_dir": str(out_predump),
                    "tiers": sorted(tier_skill_dirs.keys()),
                }
        else:
            predump_res = {"status": "no_skills_found"}

    # 6. Refresh Antigravity Omnibus plugin integration.
    integrate_res: dict[str, Any] = {"status": "skipped"}
    if refresh_antigravity:
        if apply:
            try:
                integrate_res = apply_host_integration(
                    "antigravity",
                    target_dir=antigravity_plugin_dir,
                    write=True,
                )
            except Exception as exc:
                integrate_res = {"ok": False, "error": str(exc)}
                warnings.append(f"Antigravity plugin refresh failed: {exc}")
        else:
            integrate_res = {
                "status": "would_refresh_antigravity_plugin",
                "target_dir": str(antigravity_plugin_dir or (Path.home() / ".gemini" / "config" / "plugins" / "omnibus")),
            }

    return {
        "ok": True,
        "mode": "apply" if apply else "dry_run",
        "brain_home": str(src_home),
        "omnibus_home": str(dst_home),
        "source_exists": True,
        "backup_dir": str(backup_dir) if backup_dir is not None else None,
        "actions": actions,
        "skipped_secrets": sorted(set(skipped_secrets)),
        "predump": predump_res,
        "integration": integrate_res,
        "warnings": warnings,
        "post_cutover_steps": _post_cutover_steps(src_home),
    }


def _post_cutover_steps(brain_home: Path) -> list[str]:
    return [
        "1. Verify Omnibus MCP & CLI: omnibus status && omnibus kg ask 'system overview'",
        "2. If using central OIDC sync, re-authenticate cleanly: omnibus central login",
        "3. Uninstall legacy brain-kg plugin in Antigravity Plugins Manager (or remove ~/.gemini/config/plugins/brain-kg).",
        f"4. Once verified for 24-48h, archive legacy state ({brain_home}) and legacy repo (C:/dev/brain) manually.",
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="migrate_brain_to_omnibus.py",
        description="Safe, reversible migrator from legacy ~/.brain to ~/.omnibus (defaults to --dry-run).",
    )
    parser.add_argument("--brain-home", default=None, help="Path to legacy ~/.brain directory.")
    parser.add_argument("--omnibus-home", default=None, help="Path to target ~/.omnibus directory.")
    parser.add_argument("--apply", action="store_true", help="Execute migration (default is read-only --dry-run).")
    parser.add_argument("--dry-run", action="store_true", help="Explicitly preview changes without writing (default).")
    parser.add_argument("--skip-predump", action="store_true", help="Skip compiling predumped skills bundle.")
    parser.add_argument("--skip-integrate", action="store_true", help="Skip refreshing Antigravity Omnibus plugin.")
    parser.add_argument("--antigravity-plugin-dir", default=None, help="Optional override directory for Antigravity plugin.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    do_apply = bool(args.apply) and not bool(args.dry_run)
    report = migrate_brain_home_to_omnibus(
        brain_home=Path(args.brain_home) if args.brain_home else None,
        omnibus_home=Path(args.omnibus_home) if args.omnibus_home else None,
        apply=do_apply,
        run_predump=not bool(args.skip_predump),
        refresh_antigravity=not bool(args.skip_integrate),
        antigravity_plugin_dir=Path(args.antigravity_plugin_dir) if args.antigravity_plugin_dir else None,
    )
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
