# SPDX-License-Identifier: Apache-2.0
"""Self-contained 60-second Omnibus showcase demo against ``examples/sample-vault``."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SAMPLE_VAULT_DIR = REPO_ROOT / "examples" / "sample-vault"
_ISOLATED_ENV_KEYS: tuple[str, ...] = (
    "OMNIBUS_HOME",
    "OMNIBUS_TIERS_DIR",
    "OMNIBUS_DATA_DIR",
    "OMNIBUS_STATE_ROOT",
    "OMNIBUS_COMPANY_KG_FILE",
    "OMNIBUS_GROUP_KG_FILE",
    "OMNIBUS_PERSONAL_KG_FILE",
    "OMNIBUS_OPSCRYER_URL",
)


def _bootstrap_import_paths() -> None:
    """Resolve local ``src/`` and ``meshworks`` so the demo works even before editable install."""
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))
    try:
        import meshworks  # noqa: F401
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
                break


def _seed_demo_skills(tiers_dir: Path) -> None:
    """Populate company, group, and personal skills demonstrating overrides and a pinned security floor."""
    skills: tuple[tuple[str, str, bool, str], ...] = (
        ("deployment-standards", "company", False, "Company baseline blue/green Kubernetes rollout standard."),
        ("deployment-standards", "group", False, "Payments team canary rollout override."),
        ("deployment-standards", "personal", False, "Personal preview-namespace deployment override."),
        ("observability-alerts", "company", False, "Company default Prometheus alert routing."),
        ("observability-alerts", "group", False, "Payments group SLO burn-rate alert override."),
        ("secret-hygiene-floor", "company", True, "Pinned company floor prohibiting raw credentials in graphs."),
        ("secret-hygiene-floor", "personal", False, "Attempted personal relaxation (blocked by company lock)."),
    )
    for skill_id, tier, locked, desc in skills:
        skill_dir = tiers_dir / f"{tier}-skills" / skill_id
        skill_dir.mkdir(parents=True, exist_ok=True)
        lock_line = "non_overridable: true\n" if locked else ""
        content = (
            f"---\nid: {skill_id}\nname: {skill_id}\n{lock_line}description: {desc}\n---\n"
            f"# {skill_id}\n\n{desc}\n"
        )
        with open(skill_dir / "SKILL.md", "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)


def run_demo() -> dict[str, Any]:
    """Execute the full Omnibus local showcase inside an isolated temporary OMNIBUS_HOME."""
    _bootstrap_import_paths()
    from omnibus_engine.harvesters.obsidian import harvest_obsidian_vault
    from omnibus_engine.kg.curator import (
        merge_obsidian_harvest,
        query_unified_knowledge,
        traverse_relations,
        validate_all_tiers,
    )
    from omnibus_engine.mcp.server import resolve_tier_overrides
    from omnibus_engine.workflows.bootstrap import bootstrap_workstation

    started = time.perf_counter()
    saved_env = {key: os.environ.get(key) for key in _ISOLATED_ENV_KEYS}

    with tempfile.TemporaryDirectory(prefix="omnibus-demo-") as tmp:
        demo_home = Path(tmp).resolve() / "omnibus-home"
        demo_tiers = demo_home / "tiers"
        demo_data = demo_home / "data"
        try:
            for key in _ISOLATED_ENV_KEYS:
                os.environ.pop(key, None)
            os.environ["OMNIBUS_HOME"] = str(demo_home)
            os.environ["OMNIBUS_TIERS_DIR"] = str(demo_tiers)
            os.environ["OMNIBUS_DATA_DIR"] = str(demo_data)

            init_info = bootstrap_workstation(home=demo_home, tiers_dir=demo_tiers, mode="local")
            _seed_demo_skills(demo_tiers)
            overrides = resolve_tier_overrides()

            harvested = harvest_obsidian_vault(SAMPLE_VAULT_DIR)
            merged = merge_obsidian_harvest(harvested, home=demo_home)
            validation = validate_all_tiers(home=demo_home)
            relations = traverse_relations("Payments Service", depth=2, home=demo_home)

            canary_res = query_unified_knowledge("PRIVATE_CANARY_EXCLUDED", home=demo_home)
            redaction_res = query_unified_knowledge("Redaction Proof", home=demo_home)
            redaction_node = next(
                (n for n in redaction_res["matched_nodes"] if str(n.get("id", "")).endswith("redaction_proof")),
                None,
            )
            redaction_summary = str((redaction_node or {}).get("summary") or "")
            persisted_text = Path(merged["path"]).read_text(encoding="utf-8")

            note_nodes = [n for n in harvested["nodes"] if str(n.get("id", "")).startswith("obsidian-note:")]
            canary_hits = len(canary_res["matched_nodes"])
            redacted_verified = "[REDACTED_TOKEN]" in redaction_summary and "glpat-" not in persisted_text

            # Confirm bootstrap, override/lock governance, Obsidian harvest, boundary linting, traversal, and redaction.
            all_ok = (
                init_info.get("status") == "initialized"
                and overrides["overrides_count"] == 2
                and overrides["locks_count"] == 1
                and overrides["blocked_count"] == 1
                and len(note_nodes) == 6
                and bool(validation["ok"])
                and bool(relations["found"])
                and relations["total_related_nodes"] >= 5
                and canary_hits == 0
                and redacted_verified
            )

            return {
                "ok": all_ok,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                "isolated_mode": init_info["mode"],
                "key_backend": init_info["key_backend"],
                "precedence": {
                    "total_skills": overrides["total_skills"],
                    "overrides_count": overrides["overrides_count"],
                    "locks_count": overrides["locks_count"],
                    "blocked_count": overrides["blocked_count"],
                    "overrides_applied": overrides["overrides_applied"],
                    "blocked_overrides": overrides["blocked_overrides"],
                },
                "obsidian_harvest": {
                    "vault": harvested["vault"],
                    "notes_indexed": len(note_nodes),
                    "total_nodes": harvested["node_count"],
                    "edges_indexed": harvested["edge_count"],
                    "skipped_excluded_dirs": harvested["stats"]["skipped_excluded"],
                    "personal_graph_revision": merged["graph_revision"],
                },
                "validation": {
                    "all_tiers_ok": validation["ok"],
                    "tiers_checked": sorted(validation["tiers"].keys()),
                },
                "relations_2hop": {
                    "focus_id": (relations.get("focus") or {}).get("id", ""),
                    "focus_label": (relations.get("focus") or {}).get("label", ""),
                    "depth": relations["depth"],
                    "total_related_nodes": relations["total_related_nodes"],
                    "hop_counts": {hop: len(items) for hop, items in sorted(relations["hops"].items())},
                    "opscryer_url": relations["opscryer_url"],
                },
                "security_proofs": {
                    "private_canary_hits": canary_hits,
                    "redaction_token_present": "[REDACTED_TOKEN]" in redaction_summary,
                    "raw_token_absent_from_kg": "glpat-" not in persisted_text,
                    "redacted_summary": redaction_summary,
                },
            }
        finally:
            for key, prev in saved_env.items():
                if prev is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = prev


def main() -> int:
    report = run_demo()
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
