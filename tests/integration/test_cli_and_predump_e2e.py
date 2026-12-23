# SPDX-License-Identifier: Apache-2.0
"""Integration tests for subprocess CLI smoke and Brain predump -> Meshworks v2 roundtrip."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

try:
    from meshworks.cast import cast_task
    from meshworks.triage import resolve_incident_triage
    _HAS_MESHWORKS = True
except ImportError:
    cast_task = None  # type: ignore[assignment]
    resolve_incident_triage = None  # type: ignore[assignment]
    _HAS_MESHWORKS = False

from omnibus_engine import __version__
from omnibus_engine.skills.predump import compile_predumped_skills_bundle


class CliAndPredumpE2ETest(unittest.TestCase):
    def _run_cli(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        cli_timeout = int(os.environ.get("OMNIBUS_CLI_TIMEOUT", "60"))
        return subprocess.run(
            [sys.executable, "-m", "omnibus_engine.cli", *args],
            capture_output=True,
            text=True,
            timeout=cli_timeout,
            check=False,
            env=env,
        )

    def test_cli_subprocess_smoke(self) -> None:
        ver = self._run_cli("--version")
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertIn(__version__, ver.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            isolated_env = {
                "OMNIBUS_HOME": str(Path(tmp) / "omnibus_home"),
                "OMNIBUS_DATA_DIR": str(Path(tmp) / "data"),
                # Isolate Meshworks v2.0 legacy ~/.brain/cast-models.json workstation lookup during hermetic tests.
                "BRAIN_HOME": str(Path(tmp) / "omnibus_home"),
            }
            dsn = str(Path(tmp) / "cli_smoke.db")
            add_res = self._run_cli("--dsn", dsn, "task", "add", "--id", "t-cli-1", "--title", "Verify v2 CLI", extra_env=isolated_env)
            self.assertEqual(add_res.returncode, 0, add_res.stderr)
            self.assertEqual(json.loads(add_res.stdout)["id"], "t-cli-1")

            st_res = self._run_cli("--dsn", dsn, "status", extra_env=isolated_env)
            self.assertEqual(st_res.returncode, 0, st_res.stderr)
            self.assertEqual(json.loads(st_res.stdout)["counts"]["tasks"], 1)

            if _HAS_MESHWORKS:
                models_res = self._run_cli("ops", "models", extra_env=isolated_env)
                self.assertEqual(models_res.returncode, 0, models_res.stderr)
                tiers = [m["tier_id"] for m in json.loads(models_res.stdout)["models"]]
                self.assertIn("small_local", tiers)
                self.assertIn("hydrogen", tiers)
                self.assertIn("micro_local", tiers)
                self.assertNotIn("sub_hydrogen", tiers)
                self.assertNotIn("hydrogen_local", tiers)

    @unittest.skipUnless(_HAS_MESHWORKS, "optional companion package 'meshworks' not installed")
    def test_predump_to_meshworks_v2_cast_and_triage_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skills_src = root / "skills_src"
            (skills_src / "deploy-k8s").mkdir(parents=True)
            (skills_src / "deploy-k8s" / "SKILL.md").write_text(
                "---\nid: deploy-k8s\nname: Deploy K8s\ndescription: Inspect pods and rollouts.\n---\n# Steps\nRun kubectl.\n",
                encoding="utf-8",
                newline="\n",
            )
            bundle_dir = root / "predumped_bundle"
            index = compile_predumped_skills_bundle(
                tier_dirs={"company": skills_src},
                output_dir=bundle_dir,
            )
            self.assertEqual(index["default_tier"], "small_local")
            self.assertTrue((bundle_dir / "decision-tree.json").is_file())
            self.assertTrue((bundle_dir / "cast-models.json").is_file())

            envelope = cast_task(
                target="cluster-staging",
                query="check kubernetes pod rollout in namespace staging",
                bundle_dir=bundle_dir,
                classification_rank=0,
            )
            self.assertEqual(envelope["model_tier"], "small_local")

            triage = resolve_incident_triage(
                "check kubernetes pod rollout",
                enable_live_probes=False,
                skills_mode="predumped",
                predumped_bundle_dir=bundle_dir,
            )
            self.assertEqual(triage["status"], "resolved")
            self.assertEqual(triage["skills_mode"], "predumped_standalone")
            self.assertEqual(triage["brain_checks_performed"], 0)


if __name__ == "__main__":
    unittest.main()
