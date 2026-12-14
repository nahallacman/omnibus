# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/migrate_brain_to_omnibus.py workstation migration."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import migrate_brain_to_omnibus as migrator  # noqa: E402


class TestMigrateBrainToOmnibus(unittest.TestCase):
    """Verify dry-run safety, non-clobbering migration, secret exclusion, queue merge, and plugin refresh."""

    def _seed_legacy_brain_home(self, brain_home: Path) -> None:
        comp = brain_home / "tiers" / "company-skills" / "deploy-safe"
        comp.mkdir(parents=True)
        (comp / "SKILL.md").write_text(
            "---\nname: deploy-safe\ndescription: Safe deployment guide.\n---\n# Deploy Safe\n",
            encoding="utf-8",
        )
        pers = brain_home / "tiers" / "personal-skills" / "my-notes"
        pers.mkdir(parents=True)
        (pers / "SKILL.md").write_text(
            "---\nname: my-notes\ndescription: Personal helper.\n---\n# My Notes\n",
            encoding="utf-8",
        )
        (brain_home / "cast-models.json").write_text(
            json.dumps({"models": {"local-fast": {"model": "qwen2.5:7b"}}}),
            encoding="utf-8",
        )
        (brain_home / "kg_write_queue.json").write_text(
            json.dumps({
                "schema_version": "1",
                "entries": [
                    {"entry_id": "q-1", "op": "upsert-node", "status": "pending", "node_id": "svc-billing"},
                    {"entry_id": "q-2", "op": "upsert-node", "status": "pending", "node_id": "svc-search"},
                ],
            }),
            encoding="utf-8",
        )
        # Sensitive files that MUST NEVER be migrated.
        (brain_home / "oidc-session.json").write_text('{"id_token": "secret.jwt.token"}', encoding="utf-8")
        (brain_home / "device.key").write_text("private-key-material", encoding="utf-8")
        (brain_home / ".env").write_text("API_KEY=do-not-copy", encoding="utf-8")
        # Config containing a credential token must be blocked by DLP.
        fake_pat = "glpat-" + ("A" * 24)
        (brain_home / "config.json").write_text(json.dumps({"token": fake_pat}), encoding="utf-8")

    def test_01_dry_run_makes_zero_mutations_and_lists_planned_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b_home = root / ".brain"
            o_home = root / ".omnibus"
            self._seed_legacy_brain_home(b_home)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = migrator.main(["--brain-home", str(b_home), "--omnibus-home", str(o_home)])
            self.assertEqual(rc, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["mode"], "dry_run")
            self.assertFalse(o_home.exists(), "dry-run must never create target directory")
            self.assertIn("oidc-session.json", rep["skipped_secrets"])
            self.assertIn("device.key", rep["skipped_secrets"])
            self.assertIn(".env", rep["skipped_secrets"])
            self.assertIn("config.json", rep["skipped_secrets"])
            statuses = {(a["kind"], a.get("name")): a["status"] for a in rep["actions"]}
            self.assertEqual(statuses[("tier_dir", "company-skills")], "would_copy")
            self.assertEqual(statuses[("config_file", "cast-models.json")], "would_copy")

    def test_02_apply_migrates_safely_preserves_existing_tiers_and_merges_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b_home = root / ".brain"
            o_home = root / ".omnibus"
            plugin_dst = root / "agy-plugin"
            self._seed_legacy_brain_home(b_home)

            # Pre-seed an existing personal-skills repo and partial KG queue in ~/.omnibus to test non-clobbering.
            existing_pers = o_home / "tiers" / "personal-skills"
            existing_pers.mkdir(parents=True)
            (existing_pers / "KEEP_ME.txt").write_text("existing-omnibus-data", encoding="utf-8")
            (o_home / "kg_write_queue.json").write_text(
                json.dumps({
                    "schema_version": "1",
                    "entries": [{"entry_id": "q-1", "op": "upsert-node", "status": "approved", "node_id": "svc-billing"}],
                }),
                encoding="utf-8",
            )

            rep = migrator.migrate_brain_home_to_omnibus(
                brain_home=b_home,
                omnibus_home=o_home,
                apply=True,
                run_predump=True,
                refresh_antigravity=True,
                antigravity_plugin_dir=plugin_dst,
            )
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["mode"], "apply")
            self.assertTrue(Path(rep["backup_dir"]).is_dir())

            # company-skills copied; personal-skills preserved without clobbering.
            self.assertTrue((o_home / "tiers" / "company-skills" / "deploy-safe" / "SKILL.md").is_file())
            self.assertEqual((existing_pers / "KEEP_ME.txt").read_text(encoding="utf-8"), "existing-omnibus-data")

            # Safe config copied; secrets excluded.
            self.assertTrue((o_home / "cast-models.json").is_file())
            self.assertFalse((o_home / "oidc-session.json").exists())
            self.assertFalse((o_home / "device.key").exists())
            self.assertFalse((o_home / ".env").exists())
            self.assertFalse((o_home / "config.json").exists())

            # KG write queue merged without duplicating q-1.
            merged_q = json.loads((o_home / "kg_write_queue.json").read_text(encoding="utf-8"))
            self.assertEqual([e["entry_id"] for e in merged_q["entries"]], ["q-1", "q-2"])
            self.assertEqual(merged_q["entries"][0]["status"], "approved")

            # Antigravity plugin refreshed into target dir.
            self.assertTrue(rep["integration"]["ok"])
            self.assertTrue((plugin_dst / "plugin.json").is_file())
            self.assertTrue((plugin_dst / "mcp_config.json").is_file())

            # Legacy ~/.brain was NOT deleted automatically.
            self.assertTrue(b_home.is_dir())
            self.assertGreaterEqual(len(rep["post_cutover_steps"]), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
