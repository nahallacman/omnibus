# SPDX-License-Identifier: Apache-2.0
"""Self-contained 60-second Omnibus work showcase: 4-layer Git repos + Obsidian + token-savings proof."""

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
    "OMNIBUS_SOURCES_FILE",
    "OMNIBUS_COMPANY_KG_FILE",
    "OMNIBUS_GROUP_KG_FILE",
    "OMNIBUS_PERSONAL_KG_FILE",
    "OMNIBUS_OPSCRYER_URL",
)


def _bootstrap_import_paths() -> None:
    """Resolve local ``src/`` (and optional ``meshworks`` if present) before editable install."""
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


def _seed_four_layer_work_repos(repos_root: Path) -> dict[str, str]:
    """Build a synthetic 4-layer Git setup (company, group, personal, project) to demonstrate token savings."""
    specs = (
        (
            "company",
            "company-platform-standards",
            "platform-gateway",
            "Company-wide ingress, mTLS certificate rotation, OIDC SSO, and zero-trust compliance baseline.",
            "https://git.company.example/platform/company-platform-standards",
        ),
        (
            "group",
            "payments-engineering",
            "payments-api",
            "Payments team settlement service, PCI audit boundary, idempotency keys, and canary rollout rules.",
            "https://git.company.example/payments/payments-engineering",
        ),
        (
            "personal",
            "engineer-personal-playbook",
            "dev-workstation-notes",
            "Engineer personal local debugging commands, staging port-forwards, and canary verification tips.",
            "https://git.company.example/devs/engineer-personal-playbook",
        ),
        (
            "project",
            "checkout-service",
            "checkout-api",
            "Checkout microservice integrating payments-api, Stripe webhooks, and retry dead-letter queues.",
            "https://git.company.example/payments/checkout-service",
        ),
    )
    layer_dirs: dict[str, str] = {}
    for layer, repo_name, comp_name, summary, remote_url in specs:
        rdir = repos_root / repo_name
        (rdir / "docs" / "runbooks").mkdir(parents=True)
        (rdir / ".git").mkdir(parents=True)
        (rdir / ".git" / "config").write_text(
            f'[remote "origin"]\n\turl = {remote_url}.git\n',
            encoding="utf-8",
            newline="\n",
        )
        (rdir / "pyproject.toml").write_text(
            f'[project]\nname = "{comp_name}"\nversion = "1.0.0"\n',
            encoding="utf-8",
            newline="\n",
        )
        (rdir / "catalog-info.yaml").write_text(
            f"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n"
            f"  name: {comp_name}\n  title: {comp_name}\n  description: {summary}\n"
            f"  links:\n    - url: https://backstage.company.example/catalog/default/component/{comp_name}\n"
            f"      title: Backstage Entity\n      type: backstage\n"
            f"spec:\n  owner: {layer}-team\n  dependsOn:\n    - component:platform-gateway\n",
            encoding="utf-8",
            newline="\n",
        )
        (rdir / "README.md").write_text(
            f"# {repo_name}\n\n{summary}\n\n" + (f"Detailed operational guidance for {comp_name}. " * 35) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        for idx in range(6):
            (rdir / "docs" / "runbooks" / f"procedure-{idx:02d}.md").write_text(
                f"---\ntitle: {comp_name} Procedure {idx:02d}\nkind: runbook\ntags: [{layer}, {comp_name}]\n---\n"
                f"# {comp_name} Procedure {idx:02d}\n\n{summary}\n\n"
                + (f"Step {idx}: verify {comp_name} readiness, SLO budgets, and failover invariants. " * 24)
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
        layer_dirs[layer] = str(rdir)
    return layer_dirs


def run_demo() -> dict[str, Any]:
    """Execute the full Omnibus multi-source local showcase inside an isolated temporary OMNIBUS_HOME."""
    _bootstrap_import_paths()
    from omnibus_engine.harvesters.sources import list_harvester_types, register_source, sync_sources
    from omnibus_engine.integrations.meshworks_client import meshworks_status
    from omnibus_engine.kg.curator import (
        query_unified_knowledge,
        record_jev_observation,
        traverse_relations,
        validate_all_tiers,
    )
    from omnibus_engine.mcp.server import OmnibusMCPServer, resolve_tier_overrides
    from omnibus_engine.workflows.bootstrap import bootstrap_workstation

    started = time.perf_counter()
    saved_env = {key: os.environ.get(key) for key in _ISOLATED_ENV_KEYS}

    with tempfile.TemporaryDirectory(prefix="omnibus-demo-") as tmp:
        tmp_root = Path(tmp).resolve()
        demo_home = tmp_root / "omnibus-home"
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

            # Register and sync BOTH core Phase-1 sources: 4-layer Git repos + Obsidian vault.
            layer_dirs = _seed_four_layer_work_repos(tmp_root / "work-git-repos")
            register_source(
                source_id="work-4layer-git",
                source_type="git_layers",
                config=layer_dirs,
                home=demo_home,
            )
            register_source(
                source_id="sample-obsidian",
                source_type="obsidian_vault",
                config={"vault": str(SAMPLE_VAULT_DIR)},
                home=demo_home,
            )
            sync_report = sync_sources(home=demo_home, data_dir=demo_data)
            corpus = sync_report["corpus"]

            # Seed one realistic operational observation so System-1 incident triage grounds into real history.
            record_jev_observation(
                subject_id="component:checkout-api",
                symptom="checkout-api returning 503 during webhook retry spikes after deploy",
                resolution="Pause Stripe retry consumer, drain checkout DLQ, and verify payments-api pool ceiling.",
                tier="personal",
                tags=["503", "webhook", "checkout-api"],
                home=demo_home,
            )

            validation = validate_all_tiers(home=demo_home)
            relations = traverse_relations("Payments Service", depth=2, home=demo_home)

            # Execute bounded MCP lookups (keyword + System-1 natural-language Ask) against the merged corpus.
            mcp = OmnibusMCPServer(data_dir=demo_data)
            t_q = time.perf_counter()
            mcp_query_res = mcp.handle_request({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "omnibus_query", "arguments": {"query": "payments-api", "limit": 5}},
            })
            query_ms = round((time.perf_counter() - t_q) * 1000.0, 2)
            assert mcp_query_res is not None
            query_text = str(mcp_query_res["result"]["content"][0]["text"])
            query_bytes = len(query_text.encode("utf-8"))

            nl_scenarios = (
                ("runbook_how_to", "How do we rotate TLS certs for payments?"),
                ("blast_radius", "What breaks if platform-gateway restarts?"),
                ("incident_triage", "checkout-api returning 503 after deploy"),
                ("governance_override", "Which skill overrides deployment-standards and what is locked?"),
            )
            nl_results: list[dict[str, Any]] = []
            nl_all_matched = True
            for idx, (expected_intent, nl_q) in enumerate(nl_scenarios, start=2):
                t_nl = time.perf_counter()
                ask_resp = mcp.handle_request({
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "omnibus_ask", "arguments": {"question": nl_q, "limit": 5}},
                })
                nl_ms = round((time.perf_counter() - t_nl) * 1000.0, 2)
                assert ask_resp is not None
                sc = ask_resp["result"]["structuredContent"]
                got_intent = str((sc.get("intent") or {}).get("id") or "")
                matched_ok = (
                    not ask_resp["result"]["isError"]
                    and got_intent == expected_intent
                    and not sc.get("escalate_to_system2")
                    and sc.get("llm_tokens") == 0
                )
                if not matched_ok:
                    nl_all_matched = False
                nl_results.append({
                    "question": nl_q,
                    "expected_intent": expected_intent,
                    "detected_intent": got_intent,
                    "confidence": sc.get("confidence"),
                    "entropy_bits": sc.get("entropy_bits"),
                    "escalate_to_system2": sc.get("escalate_to_system2"),
                    "llm_tokens": sc.get("llm_tokens"),
                    "matched_nodes": len(sc.get("matched_nodes") or []),
                    "matched_observations": len(sc.get("matched_observations") or []),
                    "neighbors": len(sc.get("neighbors") or []),
                    "latency_ms": nl_ms,
                    "answer": sc.get("answer"),
                })

            esc_resp = mcp.handle_request({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "omnibus_ask", "arguments": {"question": "Why is the office espresso grinder blinking purple?"}},
            })
            assert esc_resp is not None
            esc_sc = esc_resp["result"]["structuredContent"]
            escalation_verified = bool(esc_sc.get("escalate_to_system2")) and esc_sc.get("escalation_reason") == "no_graph_match"

            raw_corpus_bytes = int(corpus["corpus_bytes_indexed"])
            reduction_pct = (
                round(((raw_corpus_bytes - query_bytes) / raw_corpus_bytes) * 100.0, 2)
                if raw_corpus_bytes > 0
                else 0.0
            )

            from omnibus_engine.security.mls_lattice import SecurityLabel

            demo_clearance = SecurityLabel(10)
            canary_res = query_unified_knowledge("PRIVATE_CANARY_EXCLUDED", home=demo_home, clearance=demo_clearance)
            redaction_res = query_unified_knowledge("Redaction Proof", home=demo_home, clearance=demo_clearance)
            redaction_node = next(
                (n for n in redaction_res["matched_nodes"] if str(n.get("id", "")).endswith("redaction_proof")),
                None,
            )
            redaction_summary = str((redaction_node or {}).get("summary") or "")
            personal_kg_path = Path(init_info["tier_files"]["personal"])
            persisted_text = personal_kg_path.read_text(encoding="utf-8")

            canary_hits = len(canary_res["matched_nodes"])
            redacted_verified = "[REDACTED_TOKEN]" in redaction_summary and "glpat-" not in persisted_text
            all_types = list_harvester_types()
            core_types = [t["plugin_id"] for t in all_types if t.get("stage") == "core"]
            connector_types = [t["plugin_id"] for t in all_types if t.get("stage") == "connector"]

            all_ok = (
                init_info.get("status") == "initialized"
                and overrides["overrides_count"] == 2
                and overrides["locks_count"] == 1
                and overrides["blocked_count"] == 1
                and bool(sync_report["ok"])
                and corpus["sources_synced"] == 2
                and raw_corpus_bytes > 10_000
                and reduction_pct > 95.0
                and bool(validation["ok"])
                and bool(relations["found"])
                and relations["total_related_nodes"] >= 5
                and nl_all_matched
                and escalation_verified
                and canary_hits == 0
                and redacted_verified
            )

            return {
                "ok": all_ok,
                "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
                "isolated_mode": init_info["mode"],
                "key_backend": init_info["key_backend"],
                "meshworks": meshworks_status(),
                "extensible_harvesters": {
                    "active_in_demo": corpus["types_active"],
                    "core_plugins_ready": core_types,
                    "connectors_ready_next": connector_types,
                    "entry_point_group": "omnibus.harvesters",
                },
                "system1_natural_language_proof": {
                    "engine": "omnibus-system1-tree-v1",
                    "all_intents_matched": nl_all_matched,
                    "fail_closed_escalation_verified": escalation_verified,
                    "llm_tokens_used": 0,
                    "scenarios": nl_results,
                },
                "token_savings_comparison": {
                    "sources_combined": ["4-layer Git repos (company/group/personal/project)", "Obsidian vault"],
                    "raw_files_indexed": corpus["files_indexed"],
                    "naive_full_corpus_bytes": raw_corpus_bytes,
                    "naive_full_corpus_tokens_est": raw_corpus_bytes // 4,
                    "omnibus_mcp_query_bytes": query_bytes,
                    "omnibus_mcp_query_tokens_est": query_bytes // 4,
                    "tokens_saved_per_lookup_est": max(0, (raw_corpus_bytes - query_bytes) // 4),
                    "token_reduction_pct": reduction_pct,
                    "mcp_lookup_latency_ms": query_ms,
                },
                "precedence": {
                    "total_skills": overrides["total_skills"],
                    "overrides_count": overrides["overrides_count"],
                    "locks_count": overrides["locks_count"],
                    "blocked_count": overrides["blocked_count"],
                },
                "multi_source_sync": sync_report["results"],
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
