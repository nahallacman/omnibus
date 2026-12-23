# SPDX-License-Identifier: Apache-2.0
"""Unit tests for release-it configuration, version sync hook, and dynamic runtime version."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import omnibus_engine
from omnibus_engine import __version__, get_runtime_version
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.kg.graph import SPATIAL_SCHEMA_VERSION
from omnibus_engine.kg.opscryer_view import get_opscryer_integration_manifest
from omnibus_engine.store.sqlite_store import SQLiteStore

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_script_module(script_name: str, module_name: str):
    path = REPO_ROOT / "scripts" / script_name
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ReleaseItAndDynamicVersionTest(unittest.TestCase):
    def test_release_it_config_contract_and_public_opsec(self) -> None:
        cfg_path = REPO_ROOT / ".release-it.json"
        self.assertTrue(cfg_path.is_file(), ".release-it.json must exist at repository root")

        raw_bytes = cfg_path.read_bytes()
        self.assertNotIn(b"\r\n", raw_bytes, ".release-it.json must use LF line endings")
        raw_text = raw_bytes.decode("utf-8")

        # Validate zero private/credential leaks using ci_verify generic + local hygiene rules.
        ci_verify = _load_script_module("ci_verify.py", "omnibus_ci_verify_opsec_check")
        self.assertEqual(ci_verify.scan_public_leak_text(".release-it.json", raw_text), [])

        cfg = json.loads(raw_text)
        self.assertEqual(cfg["$schema"], "https://unpkg.com/release-it@20/schema/release-it.json")
        self.assertFalse(cfg["npm"]["publish"])
        self.assertEqual(cfg["git"]["commitMessage"], "chore(release): v${version}")
        self.assertEqual(cfg["git"]["tagName"], "v${version}")
        self.assertEqual(cfg["git"]["tagAnnotation"], "Release v${version}")
        self.assertFalse(cfg["git"]["requireBranch"])
        self.assertTrue(cfg["git"]["requireCommits"])

        self.assertTrue(cfg["gitlab"]["release"])
        self.assertEqual(cfg["gitlab"]["releaseName"], "Release v${version}")
        self.assertTrue(cfg["gitlab"]["useIdsForUrls"])
        self.assertEqual(cfg["gitlab"]["tokenRef"], "GITLAB_TOKEN")
        self.assertEqual(cfg["gitlab"]["certificateAuthorityFileRef"], "CI_SERVER_TLS_CA_FILE")

        bumper = cfg["plugins"]["@release-it/bumper"]
        self.assertEqual(
            bumper["in"],
            {"file": "pyproject.toml", "type": "text/toml", "path": "project.version"},
        )
        self.assertEqual(
            bumper["out"],
            [
                {"file": "pyproject.toml", "type": "text/toml", "path": "project.version"},
                {"file": "plugin/plugin.json", "type": "application/json", "path": "version"},
            ],
        )

        changelog_plugin = cfg["plugins"]["@release-it/conventional-changelog"]
        self.assertEqual(changelog_plugin["preset"], "conventionalcommits")
        self.assertEqual(changelog_plugin["infile"], "CHANGELOG.md")
        self.assertTrue(
            changelog_plugin["header"].startswith("<!-- SPDX-License-Identifier: Apache-2.0 -->"),
            ".release-it.json changelog header must preserve SPDX Apache-2.0 header",
        )
        self.assertIn("# Changelog", changelog_plugin["header"])

        # Pin public GitHub changelog context so private GitLab release runs never leak internal hosts.
        changelog_context = changelog_plugin.get("context")
        self.assertIsInstance(changelog_context, dict)
        self.assertEqual(changelog_context["host"], "https://github.com")
        self.assertEqual(changelog_context["owner"], "nahallacman")
        self.assertEqual(changelog_context["repository"], "omnibus")
        self.assertEqual(changelog_context["repoUrl"], "https://github.com/nahallacman/omnibus")
        self.assertTrue(changelog_context["linkCompare"])
        self.assertTrue(changelog_context["linkReferences"])

        self.assertEqual(cfg["hooks"]["after:bump"], "python3 scripts/sync_release_version.py ${version}")

    def test_repo_version_parity_changelog_and_dockerfile(self) -> None:
        pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pyproject_version = pyproject_data["project"]["version"]
        plugin_version = json.loads((REPO_ROOT / "plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]
        prompt_text = (REPO_ROOT / "docs" / "AI_INTEGRATION_PROMPT.md").read_text(encoding="utf-8")

        self.assertEqual(pyproject_version, __version__)
        self.assertEqual(plugin_version, __version__)
        self.assertIn(f"Omnibus (v{__version__})", prompt_text)
        self.assertIn(f"`omnibus-engine` | `https://github.com/nahallacman/omnibus` | `v{__version__}`", prompt_text)
        self.assertIn(f"### 2. `omnibus` (`omnibus-engine`) `v{__version__}`", prompt_text)
        self.assertIn(f'pip install "git+https://github.com/nahallacman/omnibus.git@v{__version__}"', prompt_text)

        sync_mod = _load_script_module("sync_release_version.py", "omnibus_sync_release_check")
        stdout_buf = io.StringIO()
        with redirect_stdout(stdout_buf):
            rc = sync_mod.main(["--repo-root", str(REPO_ROOT), "--check"])
        self.assertEqual(rc, 0, stdout_buf.getvalue())
        self.assertTrue(json.loads(stdout_buf.getvalue())["ok"])

        changelog_bytes = (REPO_ROOT / "CHANGELOG.md").read_bytes()
        self.assertNotIn(b"\r\n", changelog_bytes)
        changelog_text = changelog_bytes.decode("utf-8")
        release_cfg = json.loads((REPO_ROOT / ".release-it.json").read_text(encoding="utf-8"))
        self.assertTrue(
            changelog_text.startswith(release_cfg["plugins"]["@release-it/conventional-changelog"]["header"]),
            "CHANGELOG.md header must stay in sync with .release-it.json",
        )
        # Stable releases require a matching CHANGELOG.md section; prereleases (X.Y.Z-rc.N) leave CHANGELOG.md untouched until promoted.
        if "-" not in __version__:
            self.assertIn(f"## [{__version__}]", changelog_text)
        else:
            self.assertNotIn(f"## [{__version__}]", changelog_text)
        self.assertIn("## [2.0.0]", changelog_text)

        dockerfile_text = (REPO_ROOT / "containers" / "Dockerfile.api").read_text(encoding="utf-8")
        self.assertIn('ARG OMNIBUS_VERSION=""', dockerfile_text)
        self.assertIn('ENV OMNIBUS_VERSION="${OMNIBUS_VERSION}"', dockerfile_text)

    def test_sync_release_version_updates_only_omnibus_pins_with_strict_lf(self) -> None:
        sync_mod = _load_script_module("sync_release_version.py", "omnibus_sync_release_apply")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for rel in (
                "pyproject.toml",
                "plugin/plugin.json",
                "src/omnibus_engine/__init__.py",
                "docs/AI_INTEGRATION_PROMPT.md",
            ):
                src = REPO_ROOT / rel
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

            # Seed CRLF on prompt file to prove sync normalizes back to strict LF.
            prompt_copy = tmp_root / "docs" / "AI_INTEGRATION_PROMPT.md"
            prompt_copy.write_bytes(prompt_copy.read_text(encoding="utf-8").replace("\n", "\r\n").encode("utf-8"))

            # Dry-run must preview changes without mutating files (use future synthetic version to stay version-agnostic).
            dry_out = io.StringIO()
            with redirect_stdout(dry_out):
                dry_rc = sync_mod.main(["99.0.0", "--repo-root", str(tmp_root), "--dry-run"])
            self.assertEqual(dry_rc, 0)
            dry_payload = json.loads(dry_out.getvalue())
            self.assertEqual(dry_payload["mode"], "dry-run")
            self.assertIn("src/omnibus_engine/__init__.py", dry_payload["updated_files"])
            self.assertIn("docs/AI_INTEGRATION_PROMPT.md", dry_payload["updated_files"])
            self.assertIn(f'__version__ = "{__version__}"', (tmp_root / "src/omnibus_engine/__init__.py").read_text(encoding="utf-8"))

            # Apply bump to 99.0.0-rc.1 and verify companion repo pins remain completely untouched.
            apply_out = io.StringIO()
            with redirect_stdout(apply_out):
                apply_rc = sync_mod.main(["99.0.0-rc.1", "--repo-root", str(tmp_root)])
            self.assertEqual(apply_rc, 0)

            init_bytes = (tmp_root / "src/omnibus_engine/__init__.py").read_bytes()
            prompt_bytes = prompt_copy.read_bytes()
            self.assertNotIn(b"\r\n", init_bytes)
            self.assertNotIn(b"\r\n", prompt_bytes)

            init_text = init_bytes.decode("utf-8")
            prompt_text = prompt_bytes.decode("utf-8")
            self.assertIn('__version__ = "99.0.0-rc.1"', init_text)

            # Omnibus pins updated.
            self.assertIn("Omnibus (v99.0.0-rc.1)", prompt_text)
            self.assertIn("`omnibus-engine` | `https://github.com/nahallacman/omnibus` | `v99.0.0-rc.1`", prompt_text)
            self.assertIn("### 2. `omnibus` (`omnibus-engine`) `v99.0.0-rc.1`", prompt_text)
            self.assertIn('pip install "git+https://github.com/nahallacman/omnibus.git@v99.0.0-rc.1"', prompt_text)

            # Companion pins untouched.
            self.assertIn("Meshworks (v2.0.1)", prompt_text)
            self.assertIn("and OpsCryer (v2.1.0) releases.", prompt_text)
            self.assertIn("`meshworks` | `https://github.com/nahallacman/meshworks` | `v2.0.1`", prompt_text)
            self.assertIn("`opscryer` | `https://github.com/nahallacman/opscryer` | `v2.1.0`", prompt_text)
            self.assertIn("### 1. `meshworks` `v2.0.1`", prompt_text)
            self.assertIn("### 3. `opscryer` `v2.1.0`", prompt_text)
            self.assertIn('pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"', prompt_text)
            self.assertIn('pip install "git+https://github.com/nahallacman/opscryer.git@v2.1.0"', prompt_text)

            # --check fails while pyproject.toml & plugin.json still hold the old version.
            drift_out = io.StringIO()
            with redirect_stdout(drift_out):
                drift_rc = sync_mod.main(["99.0.0-rc.1", "--repo-root", str(tmp_root), "--check"])
            self.assertEqual(drift_rc, 1)
            drift_payload = json.loads(drift_out.getvalue())
            self.assertFalse(drift_payload["ok"])
            self.assertEqual(len(drift_payload["drifted"]), 2)

            # Once bumper files match, --check passes.
            pp_path = tmp_root / "pyproject.toml"
            pp_path.write_text(
                pp_path.read_text(encoding="utf-8").replace(f'version = "{__version__}"', 'version = "99.0.0-rc.1"', 1),
                encoding="utf-8",
                newline="\n",
            )
            pl_path = tmp_root / "plugin" / "plugin.json"
            pl_data = json.loads(pl_path.read_text(encoding="utf-8"))
            pl_data["version"] = "99.0.0-rc.1"
            pl_path.write_text(json.dumps(pl_data, indent=2) + "\n", encoding="utf-8", newline="\n")

            ok_out = io.StringIO()
            with redirect_stdout(ok_out):
                ok_rc = sync_mod.main(["--repo-root", str(tmp_root), "--check"])
            self.assertEqual(ok_rc, 0, ok_out.getvalue())

            # Invalid SemVer inputs must fail closed with exit code 2.
            for bad_ver in ("v2.2.0", "2.2", "2.2.0; echo pwned", ""):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    bad_rc = sync_mod.main([bad_ver, "--repo-root", str(tmp_root)])
                self.assertEqual(bad_rc, 2, f"Expected exit code 2 for invalid version {bad_ver!r}")

    def test_runtime_version_override_and_schema_version_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteStore(Path(tmp) / "version_test.db")
            try:
                svc = OmnibusAPIService(store, replica_id="ver-pod")

                # 1. Fallback to package __version__ when OMNIBUS_VERSION is unset or blank.
                with patch.dict(os.environ, {"OMNIBUS_VERSION": ""}, clear=False):
                    self.assertEqual(get_runtime_version(), omnibus_engine.__version__)
                    self.assertEqual(svc.healthz()["version"], omnibus_engine.__version__)
                    self.assertEqual(svc.status()["version"], omnibus_engine.__version__)
                    manifest = get_opscryer_integration_manifest("http://127.0.0.1:8091")
                    self.assertEqual(manifest["version"], omnibus_engine.__version__)
                    self.assertEqual(manifest["schema_version"], SPATIAL_SCHEMA_VERSION)
                    self.assertEqual(svc._store_graph_payload()["schema_version"], "2.0.0")

                # 2. Override via OMNIBUS_VERSION without mutating wire schema_version fields.
                with patch.dict(os.environ, {"OMNIBUS_VERSION": " 2.9.4-canary.1 "}, clear=False):
                    self.assertEqual(get_runtime_version(), "2.9.4-canary.1")
                    self.assertEqual(svc.healthz()["version"], "2.9.4-canary.1")
                    self.assertEqual(svc.status()["version"], "2.9.4-canary.1")
                    manifest = get_opscryer_integration_manifest("http://127.0.0.1:8091")
                    self.assertEqual(manifest["version"], "2.9.4-canary.1")
                    self.assertEqual(manifest["schema_version"], SPATIAL_SCHEMA_VERSION)
                    self.assertEqual(svc._store_graph_payload()["schema_version"], "2.0.0")

                    if importlib.util.find_spec("fastapi") is not None:
                        from omnibus_engine.api.app import create_app

                        app = create_app(svc, bound_host="127.0.0.1", static_tokens={"tok-ver"})
                        self.assertEqual(app.version, "2.9.4-canary.1")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
