# SPDX-License-Identifier: Apache-2.0
"""Unit tests for vendor-neutral tiered dispatch, T3 gating, worker isolation, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from omnibus_engine.cli.main import main as cli_main
from omnibus_engine.integrations.herdr_client import HerdrClient
from omnibus_engine.store.sqlite_store import SQLiteStore
from omnibus_engine.workflows.dispatch import (
    DISPATCH_TIERS_ENV,
    build_dispatch_plan,
    check_t3_gate,
    load_dispatch_tiers,
    select_dispatch_tier,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_cli(argv: list[str]) -> tuple[int, dict]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli_main(argv)
    out = buf.getvalue().strip()
    return rc, json.loads(out) if out else {}


class DispatchWorkflowTest(unittest.TestCase):
    def test_example_config_is_vendor_neutral_and_complete(self) -> None:
        cfg_path = REPO_ROOT / "config" / "dispatch-tiers.example.json"
        self.assertTrue(cfg_path.is_file())
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(data["default_tier"], "T1")
        expected_models = {
            "T0": "local-free-model",
            "T1": "default-coding-model",
            "T2": "refactor-model",
            "T3": "frontier-model",
        }
        for tier_id, model in expected_models.items():
            self.assertEqual(data["tiers"][tier_id]["model"], model)
        self.assertTrue(data["tiers"]["T3"]["gated"])
        self.assertIn("T2", data["routing_rules"]["t0_docs_config"]["evaluated_before"])
        self.assertEqual(data["routing_rules"]["t2_refactor"]["min_scope_paths"], 5)

    def test_load_precedence_chain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-dispatch-cfg-") as td:
            root = Path(td)
            fake_home = root / "user_home"
            user_omnibus = fake_home / ".omnibus"
            omnibus_home = root / "omnibus_home"
            user_omnibus.mkdir(parents=True, mode=0o700)
            omnibus_home.mkdir(parents=True, mode=0o700)

            def _write_tiers(path: Path, t1_model: str) -> None:
                path.write_text(
                    json.dumps({"tiers": {"T1": {"model": t1_model}}}),
                    encoding="utf-8",
                    newline="\n",
                )

            with patch.object(Path, "home", return_value=fake_home), patch.dict(
                os.environ, {"OMNIBUS_HOME": str(omnibus_home)}, clear=False
            ):
                os.environ.pop(DISPATCH_TIERS_ENV, None)

                # 6. Built-in defaults
                self.assertEqual(load_dispatch_tiers()["tiers"]["T1"]["model"], "default-coding-model")

                # 5. config.json['dispatch_tiers']
                (user_omnibus / "config.json").write_text(
                    json.dumps({"dispatch_tiers": {"tiers": {"T1": {"model": "from-user-cfg"}}}}),
                    encoding="utf-8",
                    newline="\n",
                )
                self.assertEqual(load_dispatch_tiers()["tiers"]["T1"]["model"], "from-user-cfg")

                # 4. ~/.omnibus/dispatch-tiers.json
                _write_tiers(user_omnibus / "dispatch-tiers.json", "from-user-tiers")
                self.assertEqual(load_dispatch_tiers()["tiers"]["T1"]["model"], "from-user-tiers")

                # 3. OMNIBUS_HOME/dispatch-tiers.json
                _write_tiers(omnibus_home / "dispatch-tiers.json", "from-omnibus-home")
                self.assertEqual(load_dispatch_tiers()["tiers"]["T1"]["model"], "from-omnibus-home")

                # 2. OMNIBUS_DISPATCH_TIERS env
                env_cfg = root / "env-tiers.json"
                _write_tiers(env_cfg, "from-env")
                os.environ[DISPATCH_TIERS_ENV] = str(env_cfg)
                self.assertEqual(load_dispatch_tiers()["tiers"]["T1"]["model"], "from-env")

                # 1. Explicit config_path
                exp_cfg = root / "explicit-tiers.json"
                _write_tiers(exp_cfg, "from-explicit")
                self.assertEqual(load_dispatch_tiers(config_path=exp_cfg)["tiers"]["T1"]["model"], "from-explicit")

                with self.assertRaises(ValueError):
                    load_dispatch_tiers(config_path=root / "missing.json")

    def test_tier_selection_t0_before_t2_and_t3_gate_rules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-dispatch-sel-") as td:
            fake_home = Path(td)
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {DISPATCH_TIERS_ENV, "OMNIBUS_HOME", "OMNIBUS_WORKSPACE_MOUNTS"}
            }
            with patch.object(Path, "home", return_value=fake_home), patch.dict(os.environ, clean_env, clear=True):
                self._assert_tier_selection_rules()

    def _assert_tier_selection_rules(self) -> None:
        # 6 docs/config paths would exceed T2 min_scope_paths=5, but T0 evaluates first.
        t0_sel = select_dispatch_tier(
            title="Update documentation and config schemas",
            scope_paths=[f"docs/guide_{i}.md" for i in range(4)] + ["config/a.json", "config/b.yaml"],
        )
        self.assertEqual(t0_sel["tier"], "T0")
        self.assertEqual(t0_sel["model"], "local-free-model")

        # 5 code paths or refactor keyword routes to T2.
        t2_scope = select_dispatch_tier(
            title="Update handlers",
            scope_paths=[f"src/mod_{i}.py" for i in range(5)],
        )
        self.assertEqual(t2_scope["tier"], "T2")
        self.assertEqual(t2_scope["model"], "refactor-model")

        t2_kw = select_dispatch_tier(title="Refactor module interfaces", scope_paths=["src/a.py"])
        self.assertEqual(t2_kw["tier"], "T2")

        # Normal single-file bug fix routes to T1.
        t1_sel = select_dispatch_tier(title="Fix pagination off-by-one", scope_paths=["src/api.py"])
        self.assertEqual(t1_sel["tier"], "T1")

        # T3 is gated by default.
        locked = check_t3_gate(priority="P1", title="Add caching", scope_paths=["src/cache.py"])
        self.assertFalse(locked["allowed"])
        with self.assertRaises(ValueError):
            select_dispatch_tier(requested_tier="T3", priority="P1", title="Add caching")

        # Unlock path 1: explicit escalate reason.
        esc_sel = select_dispatch_tier(title="Hard concurrency bug", escalate="race condition in store")
        self.assertEqual(esc_sel["tier"], "T3")
        self.assertTrue(esc_sel["escalated"])

        # Unlock path 2: P0 security/architecture/kg scope.
        p0_sel = select_dispatch_tier(priority="P0", title="Harden MLS guard", scope_paths=["src/security/mls.py"])
        self.assertEqual(p0_sel["tier"], "T3")
        self.assertIn("p0_scope:security", p0_sel["t3_gate"]["unlock_triggers"])

        # Unlock path 3: prior Phase-1 failure.
        fail_sel = select_dispatch_tier(
            priority="P1",
            title="Retry verification",
            prior_failures=[{"phase": 1, "status": "failed"}],
        )
        self.assertEqual(fail_sel["tier"], "T3")
        self.assertIn("prior_phase1_failure", fail_sel["t3_gate"]["unlock_triggers"])

    def test_build_dispatch_plan_isolation_herdr_worktree_and_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-dispatch-plan-") as td:
            root = Path(td)
            fake_home = root / "isolated_home"
            fake_home.mkdir(mode=0o700)
            clean_env = {
                k: v for k, v in os.environ.items()
                if k not in {DISPATCH_TIERS_ENV, "OMNIBUS_HOME", "OMNIBUS_WORKSPACE_MOUNTS"}
            }
            with patch.object(Path, "home", return_value=fake_home), patch.dict(os.environ, clean_env, clear=True):
                self._run_dispatch_plan_isolation_checks(root)

    def _run_dispatch_plan_isolation_checks(self, root: Path) -> None:
        if True:
            repo = root / "repo"
            repo.mkdir(mode=0o700)
            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init", "--no-gpg-sign"], check=True, capture_output=True)

            db_path = root / "state.db"
            store = SQLiteStore(db_path)
            try:
                store.save_task({
                    "id": "TASK-901",
                    "title": "Review MR diff for auth module",
                    "priority": "P1",
                    "locked_scope": ["src/auth.py"],
                })

                # Dry run: isolates OMNIBUS_DATA_DIR & OMNIBUS_STATE_ROOT and infers worker_review.
                dry = build_dispatch_plan(
                    "TASK-901",
                    store=store,
                    dry_run=True,
                    focus=False,
                    worktree=True,
                    workspace_dir=repo,
                )
                self.assertTrue(dry["ok"])
                self.assertTrue(dry["dry_run"])
                self.assertFalse(dry["launched"])
                self.assertEqual(dry["profile"], "worker_review")
                self.assertEqual(dry["unset_env"], ["OMNIBUS_DATA_DIR", "OMNIBUS_STATE_ROOT"])
                self.assertIn("unset OMNIBUS_DATA_DIR OMNIBUS_STATE_ROOT", dry["shell_preview"])
                self.assertIn("--no-focus", dry["herdr_command"])

                # Live dispatch with fake HerdrClient and launcher creates worktree and records run.
                def _fake_http(url: str, _headers: dict[str, str]) -> tuple[int, bytes]:
                    if url.endswith("/healthz"):
                        return 200, b'{"ok": true}'
                    return 200, b'{"workspaces": []}'

                hc = HerdrClient("http://127.0.0.1:7777", http_fetcher=_fake_http)
                launched_cmds: list[list[str]] = []

                def _fake_launch(cmd: list[str], env: dict[str, str], unset_vars: list[str]) -> dict[str, object]:
                    launched_cmds.append(cmd)
                    self.assertEqual(env["OMNIBUS_SUBAGENT"], "1")
                    self.assertIn("OMNIBUS_DATA_DIR", unset_vars)
                    return {"ok": True, "pane_id": "pane-1"}

                wt_target = root / "wt-901"
                live = build_dispatch_plan(
                    "TASK-901",
                    store=store,
                    dry_run=False,
                    worktree=wt_target,
                    workspace_dir=repo,
                    herdr_client=hc,
                    herdr_launcher=_fake_launch,
                )
                self.assertTrue(live["ok"])
                self.assertTrue(live["launched"])
                self.assertTrue(wt_target.is_dir())
                self.assertEqual(len(launched_cmds), 1)
                self.assertTrue(live["herdr_status"]["ok"])
                runs = store.list_runs()
                self.assertEqual(runs[0]["run_kind"], "dispatch")
                self.assertEqual(runs[0]["status"], "dispatched")
            finally:
                store.close()

            # CLI roundtrip (including gated T3 denial exit 1 and escalated T3 exit 0).
            rc_deny, out_deny = _run_cli([
                "--dsn", str(db_path),
                "dispatch", "TASK-901", "--tier", "T3", "--dry-run", "--workspace-dir", str(repo),
            ])
            self.assertEqual(rc_deny, 1)
            self.assertFalse(out_deny["ok"])
            self.assertIn("T3_GATE_LOCKED", out_deny["error"])

            rc_ok, out_ok = _run_cli([
                "--dsn", str(db_path),
                "dispatch", "TASK-901", "--escalate", "needs deeper audit",
                "--profile", "worker_code", "--worktree", "--dry-run", "--no-focus",
                "--workspace-dir", str(repo),
            ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_ok["ok"])
            self.assertEqual(out_ok["tier"], "T3")
            self.assertEqual(out_ok["profile"], "worker_code")
            self.assertFalse(out_ok["focus"])
