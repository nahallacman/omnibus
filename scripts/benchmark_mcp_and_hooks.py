# SPDX-License-Identifier: Apache-2.0
"""Reproducible empirical benchmark proving Omnibus MCP, multi-host hook, and Obsidian value."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"


def _bootstrap_env(extra: dict[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    mw_candidates = [
        Path(os.environ["OMNIBUS_MESHWORKS_SRC"]) if os.environ.get("OMNIBUS_MESHWORKS_SRC") else None,
        REPO_ROOT.parent / "meshworks" / "src",
        REPO_ROOT.parent.parent / "meshworks" / "src",
        REPO_ROOT.parent.parent.parent / "meshworks" / "src",
    ]
    sibling_wt = REPO_ROOT.parent.parent / "meshworks"
    if sibling_wt.is_dir():
        mw_candidates.extend(sorted(sibling_wt.glob("*/src")))
    py_parts = [str(SRC_DIR)]
    for cand in mw_candidates:
        if cand is not None and (cand / "meshworks" / "__init__.py").is_file():
            py_parts.append(str(cand))
            break
    if env.get("PYTHONPATH"):
        py_parts.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(py_parts)
    env.update(extra)
    return env


def _pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((p / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def run_empirical_benchmark() -> dict[str, Any]:
    """Measure real subprocess MCP, multi-host hook, context-savings, override, and Obsidian metrics."""
    with tempfile.TemporaryDirectory(prefix="omnibus-bench-") as tmp:
        root = Path(tmp)
        home = root / "omnibus_home"
        tiers = home / "tiers"
        data_dir = home / "data"
        for tier in ("company", "group", "personal"):
            (tiers / f"{tier}-skills").mkdir(parents=True)

        company_nodes = [
            {
                "id": f"svc:platform-{i:03d}",
                "label": f"Platform Service {i:03d}",
                "kind": "service",
                "tier": "company",
                "summary": f"Production topology, SLO thresholds, and incident runbook pointer for platform-{i:03d} " + ("detail " * 20),
            }
            for i in range(200)
        ]
        group_nodes = [
            {
                "id": f"svc:team-{i:03d}",
                "label": f"Team Service {i:03d}",
                "kind": "service",
                "tier": "group",
                "summary": f"Team-specific deployment override and ingress notes for team-{i:03d} " + ("notes " * 18),
            }
            for i in range(50)
        ]
        company_kg = tiers / "company-skills" / "curated-graph.json"
        group_kg = tiers / "group-skills" / "curated-graph.json"
        company_kg.write_text(json.dumps({"nodes": company_nodes, "edges": []}, indent=2) + "\n", encoding="utf-8", newline="\n")
        group_kg.write_text(json.dumps({"nodes": group_nodes, "edges": []}, indent=2) + "\n", encoding="utf-8", newline="\n")
        raw_kg_bytes = company_kg.stat().st_size + group_kg.stat().st_size

        for sid, tier, lock, desc in (
            ("deploy-k8s", "company", False, "Company default Kubernetes rollout"),
            ("deploy-k8s", "group", False, "Platform group rollout override"),
            ("deploy-k8s", "personal", False, "Personal staging cluster override"),
            ("observability", "company", False, "Company logging baseline"),
            ("observability", "group", False, "Team Prometheus alert override"),
            ("mls-enclave-guard", "company", True, "Pinned non-overridable MLS security floor"),
            ("mls-enclave-guard", "personal", False, "Attempted personal bypass (must be blocked)"),
        ):
            sdir = tiers / f"{tier}-skills" / sid
            sdir.mkdir(parents=True, exist_ok=True)
            lock_line = "non_overridable: true\n" if lock else ""
            (sdir / "SKILL.md").write_text(
                f"---\nid: {sid}\nname: {sid}\n{lock_line}description: {desc}\n---\n# {sid}\n",
                encoding="utf-8",
                newline="\n",
            )

        vault = root / "obsidian_vault"
        (vault / ".obsidian").mkdir(parents=True)
        (vault / "Private").mkdir(parents=True)
        (vault / ".obsidian" / "config.md").write_text("# Internal obsidian metadata\n", encoding="utf-8", newline="\n")
        (vault / "Private" / "journal.md").write_text("# Excluded private journal\n", encoding="utf-8", newline="\n")
        for i in range(50):
            nxt = (i + 1) % 50
            secret_snippet = f" token=glpat-SYNTHETIC00000000{i:04d}" if i in (5, 15, 25) else ""
            (vault / f"Note-{i:02d}.md").write_text(
                f"---\ntitle: Architecture Note {i:02d}\nkind: note\nmls_rank: 10\ntags: [arch, note-{i % 5}]\n---\n"
                f"Documenting design decision {i:02d} linked to [[Note-{nxt:02d}]].{secret_snippet}\n",
                encoding="utf-8",
                newline="\n",
            )

        # Seed a realistic 4-layer Git repo corpus alongside the Obsidian vault to prove multi-source savings.
        git_layers_root = root / "git_layers"
        layer_specs = (
            ("company", "company-platform", "platform-core", "Company platform SLOs, TLS CA trust, and zero-trust baselines. " * 25),
            ("group", "payments-team", "payments-api", "Payments team canary rollout overrides, webhook retries, and DB pool tuning. " * 25),
            ("personal", "dev-personal", "personal-notes", "Personal local debug flags, staging kubeconfig notes, and port forwards. " * 20),
            ("project", "checkout-service", "checkout-api", "Checkout API contract, idempotency keys, and integration test harness. " * 25),
        )
        layer_dirs: dict[str, str] = {}
        for layer_name, repo_name, comp_name, body_text in layer_specs:
            rdir = git_layers_root / repo_name
            (rdir / "docs").mkdir(parents=True)
            (rdir / ".ai" / "skills" / f"{layer_name}-ops").mkdir(parents=True)
            (rdir / "README.md").write_text(
                f"# {repo_name}\n\n{body_text}\n",
                encoding="utf-8",
                newline="\n",
            )
            for idx in range(6):
                (rdir / "docs" / f"runbook-{idx:02d}.md").write_text(
                    f"---\ntitle: {repo_name} Runbook {idx:02d}\nkind: runbook\ntags: [{layer_name}, {comp_name}]\n---\n"
                    f"# {repo_name} Runbook {idx:02d}\n\n{body_text}\n",
                    encoding="utf-8",
                    newline="\n",
                )
            (rdir / "catalog-info.yaml").write_text(
                f"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: {comp_name}\n"
                f"  description: Managed service in {layer_name} layer\nspec:\n  owner: {layer_name}-eng\n",
                encoding="utf-8",
                newline="\n",
            )
            layer_dirs[layer_name] = str(rdir)

        env = _bootstrap_env({
            "OMNIBUS_HOME": str(home),
            "OMNIBUS_TIERS_DIR": str(tiers),
            "OMNIBUS_DATA_DIR": str(data_dir),
            "BRAIN_HOME": str(home),
        })
        proc = subprocess.Popen(
            [sys.executable, "-m", "omnibus_engine.mcp.server", "--data-dir", str(data_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def rpc(req: dict[str, Any]) -> tuple[dict[str, Any], float]:
            t0 = time.perf_counter()
            proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
            proc.stdin.flush()
            line = proc.stdout.readline()
            dt = (time.perf_counter() - t0) * 1000.0
            return json.loads(line.decode("utf-8")), round(dt, 2)

        init_resp, init_ms = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        tools_resp, tools_ms = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        ui_resp, ui_ms = rpc({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "ui://omnibus/app.html"}})

        # Register and sync 4-layer Git repos + Obsidian vault via Python API (MCP omnibus_sources is read-only).
        from omnibus_engine.harvesters.sources import register_source, sync_sources
        from omnibus_engine.harvesters.vault_browser import remember_obsidian_vault

        saved_env = {k: os.environ.get(k) for k in ("OMNIBUS_HOME", "OMNIBUS_TIERS_DIR", "OMNIBUS_DATA_DIR", "BRAIN_HOME")}
        os.environ.update({
            "OMNIBUS_HOME": str(home),
            "OMNIBUS_TIERS_DIR": str(tiers),
            "OMNIBUS_DATA_DIR": str(data_dir),
            "BRAIN_HOME": str(home),
        })
        try:
            remember_obsidian_vault(vault, home=home)
            register_source(source_id="work-4layer-git", source_type="git_layers", config=layer_dirs, home=home)
            register_source(source_id="work-obsidian", source_type="obsidian_vault", config={"vault": str(vault)}, home=home)
            t_sync = time.perf_counter()
            src_sync_data = sync_sources(home=home)
            src_sync_ms = round((time.perf_counter() - t_sync) * 1000.0, 2)
        finally:
            for k, old_v in saved_env.items():
                if old_v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = old_v

        # Verify read-only MCP omnibus_sources list works cleanly.
        rpc({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "omnibus_sources", "arguments": {"action": "list"}},
        })

        query_latencies: list[float] = []
        last_query_bytes = 0
        for qid, term in enumerate(("platform-042", "payments-api", "platform-150", "checkout-api", "Architecture Note 10"), start=10):
            resp, dt = rpc({
                "jsonrpc": "2.0",
                "id": qid,
                "method": "tools/call",
                "params": {"name": "omnibus_query", "arguments": {"query": term, "limit": 5}},
            })
            query_latencies.append(dt)
            last_query_bytes = len(resp["result"]["content"][0]["text"].encode("utf-8"))

        nl_ask_latencies: list[float] = []
        nl_intents_ok = 0
        for aid, (expected_intent, question) in enumerate(
            (
                ("runbook_how_to", "How do we run payments canary rollout checks?"),
                ("blast_radius", "What breaks if checkout-api restarts?"),
                ("ownership_lookup", "Who owns payments-api?"),
            ),
            start=16,
        ):
            aresp, adt = rpc({
                "jsonrpc": "2.0",
                "id": aid,
                "method": "tools/call",
                "params": {"name": "omnibus_ask", "arguments": {"question": question, "limit": 5}},
            })
            nl_ask_latencies.append(adt)
            asc = aresp["result"]["structuredContent"]
            if (
                not aresp["result"]["isError"]
                and (asc.get("intent") or {}).get("id") == expected_intent
                and asc.get("llm_tokens") == 0
                and len(asc.get("matched_nodes") or []) >= 1
            ):
                nl_intents_ok += 1

        ov_resp, ov_ms = rpc({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {"name": "omnibus_resolve_overrides", "arguments": {}},
        })
        obs_resp, obs_ms = rpc({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {"name": "omnibus_harvest_obsidian", "arguments": {"vault": str(vault)}},
        })
        insp_resp, insp_ms = rpc({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {"name": "omnibus_open_inspector", "arguments": {}},
        })

        code_repo = root / "sample_repo"
        code_repo.mkdir()
        (code_repo / "pyproject.toml").write_text("[project]\nname='sample'\n", encoding="utf-8", newline="\n")
        hook_script = str(SRC_DIR / "omnibus_engine" / "mcp" / "hooks.py")

        def run_hook(event: str, payload: dict[str, Any]) -> tuple[dict[str, Any], float]:
            t0 = time.perf_counter()
            res = subprocess.run(
                [sys.executable, "-S", hook_script, event, "--data-dir", str(data_dir)],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=True,
            )
            return json.loads(res.stdout), round((time.perf_counter() - t0) * 1000.0, 2)

        ss_out, ss_ms = run_hook("session-start", {"cwd": str(code_repo)})

        # Verify vendor-neutral auto-detection across generic, Claude Code, and Antigravity payloads.
        hook_cases = [
            ("generic_allow_read", {"tool": "read_file", "args": {"path": str(code_repo / "app.py")}}, lambda o: o.get("allow") is True),
            ("claude_code_deny_raw_kg", {"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": str(company_kg)}}, lambda o: o["hookSpecificOutput"]["permissionDecision"] == "deny"),
            ("generic_deny_repo_kg_write", {"tool": "write_file", "args": {"path": str(code_repo / "curated-graph.json")}}, lambda o: o.get("allow") is False),
            ("claude_code_deny_auto_merge", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "glab mr merge --auto-merge"}}, lambda o: o["hookSpecificOutput"]["permissionDecision"] == "deny"),
            ("antigravity_deny_raw_kg", {"toolCall": {"name": "read_file", "args": {"Path": str(company_kg)}}}, lambda o: o.get("decision") == "deny"),
            ("antigravity_allow_fixture", {"toolCall": {"name": "read_file", "args": {"Path": str(code_repo / "tests" / "curated-graph.json")}}}, lambda o: o.get("decision") == "allow"),
        ]
        hook_latencies: list[float] = []
        hook_checks_passed = 0
        for _label, pl, check_fn in hook_cases:
            out, dt = run_hook("pre-tool-use", pl)
            hook_latencies.append(dt)
            if check_fn(out):
                hook_checks_passed += 1

        met_resp, _ = rpc({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "omnibus_metrics", "arguments": {}},
        })
        proc.stdin.close()
        proc.wait(timeout=5)

        ov_data = ov_resp["result"]["structuredContent"]
        obs_data = obs_resp["result"]["structuredContent"]
        corpus_info = src_sync_data.get("corpus") or {}
        ledger_summary = met_resp["result"]["structuredContent"]
        ui_html = ui_resp["result"]["contents"][0]["text"]
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        raw_corpus_bytes = int(corpus_info.get("corpus_bytes_indexed", 0) or 0)

        return {
            "ok": (
                init_resp["result"]["serverInfo"]["name"] == "omnibus-engine"
                and len(tool_names) >= 13
                and {"omnibus_ask", "omnibus_sources", "omnibus_relations", "omnibus_browse_vault"}.issubset(tool_names)
                and nl_intents_ok == 3
                and bool(src_sync_data.get("ok"))
                and raw_corpus_bytes > 0
                and hook_checks_passed == len(hook_cases)
                and not insp_resp["result"]["isError"]
                and ov_data["overrides_count"] == 2
                and ov_data["blocked_count"] == 1
                and obs_data["notes_indexed"] == 50
                and obs_data["secrets_redacted"] == 3
            ),
            "stdio_mcp": {
                "tools_exposed": len(tool_names),
                "initialize_ms": init_ms,
                "tools_list_ms": tools_ms,
                "query_p50_ms": _pct(query_latencies, 50.0),
                "query_p95_ms": _pct(query_latencies, 95.0),
                "ask_p50_ms": _pct(nl_ask_latencies, 50.0),
                "ask_intents_passed": f"{nl_intents_ok}/3",
                "overrides_resolve_ms": ov_ms,
                "inspector_open_ms": insp_ms,
                "ui_resource_read_ms": ui_ms,
                "ui_html_bytes": len(ui_html.encode("utf-8")),
                "ui_external_urls": ("http://" in ui_html or "https://" in ui_html),
            },
            "context_savings_proof": {
                "raw_multi_tier_kg_bytes": raw_kg_bytes,
                "bounded_mcp_query_bytes": last_query_bytes,
                "single_query_reduction_pct": round(((raw_kg_bytes - last_query_bytes) / raw_kg_bytes) * 100.0, 2),
                "session_total_bytes_saved": ledger_summary["context_efficiency"]["context_bytes_saved"],
                "session_estimated_tokens_saved": ledger_summary["context_efficiency"]["estimated_tokens_saved"],
            },
            "multi_source_corpus_savings_proof": {
                "sync_all_sources_ms": src_sync_ms,
                "sources_synced": corpus_info.get("sources_synced", 0),
                "types_active": corpus_info.get("types_active", []),
                "files_indexed": corpus_info.get("files_indexed", 0),
                "raw_corpus_bytes_indexed": raw_corpus_bytes,
                "estimated_raw_corpus_tokens": raw_corpus_bytes // 4,
                "bounded_mcp_query_bytes": last_query_bytes,
                "estimated_bounded_query_tokens": last_query_bytes // 4,
                "single_query_corpus_reduction_pct": (
                    round(((raw_corpus_bytes - last_query_bytes) / raw_corpus_bytes) * 100.0, 2)
                    if raw_corpus_bytes > 0
                    else 0.0
                ),
                "session_corpus_tokens_saved": ledger_summary["context_efficiency"]["estimated_corpus_tokens_saved"],
            },
            "multi_host_governance_proof": {
                "session_start_ms": ss_ms,
                "session_start_context": ss_out["context"],
                "pre_tool_use_subprocess_p50_ms": _pct(hook_latencies, 50.0),
                "pre_tool_use_subprocess_p95_ms": _pct(hook_latencies, 95.0),
                "hook_hosts_tested": ["generic", "claude-code", "antigravity"],
                "hook_cases_passed": f"{hook_checks_passed}/{len(hook_cases)}",
                "violations_mechanically_blocked": ledger_summary["hooks"]["violations_blocked"],
                "local_overrides_resolved": ov_data["overrides_count"],
                "non_overridable_locks_enforced": ov_data["blocked_count"],
            },
            "obsidian_vault_proof": {
                "harvest_50_notes_ms": obs_ms,
                "notes_indexed": obs_data["notes_indexed"],
                "excluded_private_and_dot_obsidian": True,
                "wikilink_edges_created": obs_data["edges_indexed"],
                "secrets_redacted": obs_data["secrets_redacted"],
            },
        }


def main() -> int:
    report = run_empirical_benchmark()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
