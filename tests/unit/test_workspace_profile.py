# SPDX-License-Identifier: Apache-2.0
"""Unit tests for vendor-neutral workspace mount profiles and worker role inference."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from omnibus_engine.workflows.workspace_profile import (
    DEFAULT_WORKER_UNSET_ENV,
    DEFAULT_WORKSPACE_PROFILES,
    WORKSPACE_MOUNTS_ENV,
    ensure_profile_dirs,
    infer_worker_profile,
    inspect_workspace_profile_config,
    load_workspace_profiles,
    resolve_add_dirs,
    resolve_unset_env,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class WorkspaceProfileTest(unittest.TestCase):
    def test_example_config_is_vendor_neutral_and_complete(self) -> None:
        cfg_path = REPO_ROOT / "config" / "workspace-mounts.example.json"
        self.assertTrue(cfg_path.is_file())
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        profiles = data["profiles"]
        for name in ("orchestrator", "worker_code", "worker_review", "worker_kg"):
            self.assertIn(name, profiles)
        for worker in ("worker_code", "worker_review", "worker_kg"):
            self.assertEqual(profiles[worker]["unset_env"], list(DEFAULT_WORKER_UNSET_ENV))
        self.assertEqual(profiles["orchestrator"]["unset_env"], [])
        self.assertIn("/tmp/mr-reviews", profiles["worker_review"]["add_dirs"])
        self.assertIn("~/.omnibus", profiles["worker_code"]["add_dirs"])

    def test_load_precedence_chain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-prof-") as td:
            root = Path(td)
            fake_home = root / "user_home"
            user_omnibus = fake_home / ".omnibus"
            omnibus_home_dir = root / "omnibus_home"
            user_omnibus.mkdir(parents=True, mode=0o700)
            omnibus_home_dir.mkdir(parents=True, mode=0o700)

            def _write_mounts(path: Path, marker: str, *, wrapped: bool = True) -> None:
                payload = {"worker_code": {"add_dirs": [str(root / marker)], "unset_env": ["OMNIBUS_DATA_DIR"]}}
                body = {"profiles": payload} if wrapped else payload
                path.write_text(json.dumps(body), encoding="utf-8", newline="\n")

            with patch.object(Path, "home", return_value=fake_home), patch.dict(
                os.environ, {"OMNIBUS_HOME": str(omnibus_home_dir)}, clear=False
            ):
                os.environ.pop(WORKSPACE_MOUNTS_ENV, None)

                # 6. Generic defaults when no config exists
                profs = load_workspace_profiles()
                self.assertEqual(profs["worker_code"]["unset_env"], list(DEFAULT_WORKER_UNSET_ENV))

                # 5. workspace_mounts key in config.json
                (user_omnibus / "config.json").write_text(
                    json.dumps({"workspace_mounts": {"worker_code": {"add_dirs": [str(root / "from-user-cfg")], "unset_env": []}}}),
                    encoding="utf-8",
                    newline="\n",
                )
                self.assertEqual(load_workspace_profiles()["worker_code"]["add_dirs"], [str(root / "from-user-cfg")])

                # 4. ~/.omnibus/workspace-mounts.json overrides config.json
                _write_mounts(user_omnibus / "workspace-mounts.json", "from-user-mounts")
                self.assertEqual(load_workspace_profiles()["worker_code"]["add_dirs"], [str(root / "from-user-mounts")])

                # 3. OMNIBUS_HOME/workspace-mounts.json overrides ~/.omnibus/workspace-mounts.json
                _write_mounts(omnibus_home_dir / "workspace-mounts.json", "from-omnibus-home")
                self.assertEqual(load_workspace_profiles()["worker_code"]["add_dirs"], [str(root / "from-omnibus-home")])

                # 2. OMNIBUS_WORKSPACE_MOUNTS env overrides OMNIBUS_HOME/workspace-mounts.json
                env_file = root / "env-mounts.json"
                _write_mounts(env_file, "from-env")
                os.environ[WORKSPACE_MOUNTS_ENV] = str(env_file)
                self.assertEqual(load_workspace_profiles()["worker_code"]["add_dirs"], [str(root / "from-env")])

                # 1. Explicit config_path overrides OMNIBUS_WORKSPACE_MOUNTS
                explicit_file = root / "explicit-mounts.json"
                _write_mounts(explicit_file, "from-explicit", wrapped=False)
                self.assertEqual(
                    load_workspace_profiles(config_path=explicit_file)["worker_code"]["add_dirs"],
                    [str(root / "from-explicit")],
                )

    def test_resolve_add_dirs_unset_env_and_ensure_dirs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-dirs-") as td:
            root = Path(td)
            custom_home = root / "home"
            custom_home.mkdir(mode=0o700)
            ws = root / "ws"
            ws.mkdir(mode=0o700)
            cfg = root / "mounts.json"
            cfg.write_text(
                json.dumps({
                    "profiles": {
                        "custom": {
                            "add_dirs": ["~/.omnibus", "{WORKSPACE}/sub", "{WORKSPACE}/sub", "$CUSTOM_MOUNT_VAR"],
                            "unset_env": ["OMNIBUS_DATA_DIR", "OMNIBUS_STATE_ROOT", "OMNIBUS_DATA_DIR"],
                        }
                    }
                }),
                encoding="utf-8",
                newline="\n",
            )
            with patch.dict(os.environ, {"CUSTOM_MOUNT_VAR": str(root / "env_dir")}, clear=False):
                dirs = resolve_add_dirs("custom", config_path=cfg, home=custom_home, workspace_dir=ws)
                self.assertEqual(dirs, [str(custom_home), str(ws / "sub"), str(root / "env_dir")])
                self.assertEqual(
                    resolve_add_dirs("custom", config_path=cfg, home=custom_home, workspace_dir=ws, existing_only=True),
                    [str(custom_home)],
                )
                self.assertEqual(resolve_unset_env("custom", config_path=cfg), ["OMNIBUS_DATA_DIR", "OMNIBUS_STATE_ROOT"])

                ensured = ensure_profile_dirs("custom", config_path=cfg, home=custom_home, workspace_dir=ws)
                self.assertTrue((ws / "sub").is_dir())
                self.assertTrue((root / "env_dir").is_dir())
                self.assertEqual(len(ensured), 3)
                # Idempotent second call
                ensure_profile_dirs("custom", config_path=cfg, home=custom_home, workspace_dir=ws)

            with self.assertRaises(ValueError):
                resolve_add_dirs("nonexistent_profile", profiles=DEFAULT_WORKSPACE_PROFILES)

    def test_inspect_invalid_configs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omnibus-ws-bad-") as td:
            root = Path(td)
            missing = root / "missing.json"
            rep = inspect_workspace_profile_config(config_path=missing)
            self.assertFalse(rep["ok"])

            bad_json = root / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            rep_bad = inspect_workspace_profile_config(config_path=bad_json)
            self.assertFalse(rep_bad["ok"])

    def test_infer_worker_profile_generic_keywords(self) -> None:
        self.assertEqual(infer_worker_profile("Review MR bundle in /tmp/mr-reviews"), "worker_review")
        self.assertEqual(infer_worker_profile("Perform code review for auth module"), "worker_review")
        self.assertEqual(infer_worker_profile("Curate omnibus knowledge graph nodes"), "worker_kg")
        self.assertEqual(infer_worker_profile("Update kg tier rules"), "worker_kg")
        self.assertEqual(infer_worker_profile("Sync omnibus sources"), "worker_kg")
        self.assertEqual(infer_worker_profile("Fix unit test in parser module"), "worker_code")
        self.assertEqual(infer_worker_profile("", role="orchestrator"), "orchestrator")
        self.assertEqual(infer_worker_profile("review", explicit_profile="worker_code"), "worker_code")
