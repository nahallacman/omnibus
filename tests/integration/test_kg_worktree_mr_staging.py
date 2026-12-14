# SPDX-License-Identifier: Apache-2.0
"""Integration test for isolated git worktree KG MR staging and passive-diff gating."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from omnibus_engine.kg.mr_stager import (
    clear_staged_preview,
    list_staged_mrs,
    stage_curated_mutation_mr,
)
from omnibus_engine.platform.tier_storage import ToolRepoWriteBlockedError
from omnibus_engine.store.factory import OMNIBUS_ROOT


def _git(cwd: Path, *args: str) -> None:
    res = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr}")


class KgWorktreeMrStagingIntegrationTest(unittest.TestCase):
    def test_stage_curated_mutation_in_isolated_worktree(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git binary not installed in container environment")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "company-kg-repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Test Bot")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "commit.gpgsign", "false")
            (repo / "curated-graph.json").write_text('{"nodes": [], "edges": []}\n', encoding="utf-8", newline="\n")
            _git(repo, "add", "curated-graph.json")
            _git(repo, "commit", "-m", "chore: seed company kg")

            staged = stage_curated_mutation_mr(
                repo_dir=repo,
                relative_target="curated-graph.json",
                payload={"schema_version": "2.0.0", "tier": "company", "nodes": [{"id": "svc:core", "tier": "company"}], "edges": []},
                tier="company",
                commit_subject="chore(kg): add core service node",
                worktrees_root=root / "worktrees",
            )
            self.assertEqual(staged["status"], "staged")
            self.assertFalse(staged["auto_merge_enabled"])
            self.assertEqual(staged["changed_files"], ["curated-graph.json"])
            self.assertTrue(Path(staged["worktree_path"]).is_dir())
            self.assertEqual(len(list_staged_mrs(repo)), 1)

            # Non-passive executable code path must fail closed.
            with self.assertRaises(ValueError):
                stage_curated_mutation_mr(
                    repo_dir=repo,
                    relative_target="scripts/deploy.py",
                    payload={"nodes": [], "edges": []},
                    tier="company",
                    commit_subject="chore(kg): invalid target",
                    worktrees_root=root / "worktrees",
                )

            # Writing inside the Brain tool repo itself must fail closed.
            with self.assertRaises(ToolRepoWriteBlockedError):
                stage_curated_mutation_mr(
                    repo_dir=OMNIBUS_ROOT,
                    relative_target="curated-graph.json",
                    payload={"nodes": [], "edges": []},
                    tier="company",
                    commit_subject="chore(kg): blocked tool repo",
                    worktrees_root=root / "worktrees",
                )

            self.assertTrue(clear_staged_preview(repo, Path(staged["worktree_path"])))


if __name__ == "__main__":
    unittest.main()
