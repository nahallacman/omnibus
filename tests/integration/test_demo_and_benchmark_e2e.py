# SPDX-License-Identifier: Apache-2.0
"""Integration tests verifying the 60s showcase demo, multi-source benchmark, and ``omnibus sources`` CLI."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"


def _load_script_module(script_path: Path, name: str) -> object:
    spec = importlib.util.spec_from_file_location(name, str(script_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DemoBenchmarkAndSourcesCliE2ETest(unittest.TestCase):
    def test_demo_quickstart_multi_source_token_savings(self) -> None:
        demo_mod = _load_script_module(REPO_ROOT / "scripts" / "demo_quickstart.py", "omnibus_demo_quickstart")
        report = demo_mod.run_demo()  # type: ignore[attr-defined]
        self.assertTrue(report["ok"], json.dumps(report, indent=2))
        savings = report["token_savings_comparison"]
        self.assertGreater(savings["raw_files_indexed"], 25)
        self.assertGreater(savings["naive_full_corpus_bytes"], 30_000)
        self.assertGreater(savings["token_reduction_pct"], 95.0)
        self.assertIn("git_layers", report["extensible_harvesters"]["active_in_demo"])
        self.assertIn("obsidian_vault", report["extensible_harvesters"]["active_in_demo"])
        self.assertIn("kubernetes_live", report["extensible_harvesters"]["connectors_ready_next"])
        self.assertIn("gitlab_direct", report["extensible_harvesters"]["connectors_ready_next"])
        s1 = report["system1_natural_language_proof"]
        self.assertTrue(s1["all_intents_matched"])
        self.assertTrue(s1["fail_closed_escalation_verified"])
        self.assertEqual(s1["llm_tokens_used"], 0)
        self.assertEqual(len(s1["scenarios"]), 4)

    def test_empirical_benchmark_passes_with_multi_source_corpus_savings(self) -> None:
        bench_mod = _load_script_module(
            REPO_ROOT / "scripts" / "benchmark_mcp_and_hooks.py",
            "omnibus_bench_mcp_hooks",
        )
        report = bench_mod.run_empirical_benchmark()  # type: ignore[attr-defined]
        self.assertTrue(report["ok"], json.dumps(report, indent=2))
        self.assertGreaterEqual(report["stdio_mcp"]["tools_exposed"], 13)
        self.assertEqual(report["stdio_mcp"]["ask_intents_passed"], "3/3")
        self.assertFalse(report["stdio_mcp"]["ui_external_urls"])
        corp = report["multi_source_corpus_savings_proof"]
        self.assertEqual(corp["sources_synced"], 2)
        self.assertGreater(corp["single_query_corpus_reduction_pct"], 90.0)
        self.assertGreater(corp["session_corpus_tokens_saved"], 0)

    def test_sources_cli_subprocess_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "omnibus-home"
            vault = REPO_ROOT / "examples" / "sample-vault"
            env = {
                **os.environ,
                "PYTHONPATH": str(SRC_DIR),
                "OMNIBUS_HOME": str(home),
                "OMNIBUS_TIERS_DIR": str(home / "tiers"),
                "OMNIBUS_DATA_DIR": str(home / "data"),
            }

            def run_cli(*cli_args: str) -> dict[str, object]:
                proc = subprocess.run(
                    [sys.executable, "-m", "omnibus_engine.cli.main", *cli_args],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=f"args={cli_args}\nstderr={proc.stderr}\nstdout={proc.stdout}")
                return json.loads(proc.stdout)

            types_out = run_cli("sources", "types")
            self.assertGreaterEqual(int(types_out["count"]), 10)  # type: ignore[arg-type]

            add_out = run_cli("sources", "add", "--id", "sample-vault", "--type", "obsidian_vault", "--path", str(vault))
            self.assertTrue(add_out["ok"])

            sync_out = run_cli("sources", "sync")
            self.assertTrue(sync_out["ok"])
            self.assertEqual(sync_out["synced_count"], 1)

            list_out = run_cli("sources", "list")
            self.assertEqual(len(list_out["sources"]), 1)  # type: ignore[arg-type]

            ask_out = run_cli("kg", "ask", "How do we rotate TLS certs for payments?")
            self.assertEqual(ask_out["intent"]["id"], "runbook_how_to")  # type: ignore[index]
            self.assertEqual(ask_out["llm_tokens"], 0)
            self.assertGreaterEqual(len(ask_out["matched_nodes"]), 1)  # type: ignore[arg-type]

            rm_out = run_cli("sources", "remove", "--id", "sample-vault")
            self.assertTrue(rm_out["removed"])


if __name__ == "__main__":
    unittest.main()
