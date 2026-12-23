# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Tier 1 Antigravity plugin wheel bundling, strict validation, and sync."""

from __future__ import annotations

from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import tomllib
import unittest
from unittest import mock

from omnibus_engine.cli import cmd_integrations
from omnibus_engine.cli.cmd_integrations import _resolve_default_plugin_dir, apply_host_integration

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_script_module(script_name: str, module_name: str):
    path = REPO_ROOT / "scripts" / script_name
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PluginPackagingAndTier1Test(unittest.TestCase):
    def test_hooks_manifest_strict_antigravity_protojson_schema(self) -> None:
        ci_verify = _load_script_module("ci_verify.py", "omnibus_ci_verify_plugin_tier1")
        plugin_dir = REPO_ROOT / "plugin"
        tpl_path = plugin_dir / "hooks.template.json"
        live_path = plugin_dir / "hooks.json"

        self.assertTrue(tpl_path.is_file(), "plugin/hooks.template.json must exist")
        tpl_data = json.loads(tpl_path.read_text(encoding="utf-8"))
        self.assertEqual(ci_verify._validate_hooks_manifest(tpl_data, "plugin/hooks.template.json"), [])

        if live_path.is_file():
            live_data = json.loads(live_path.read_text(encoding="utf-8"))
            self.assertEqual(ci_verify._validate_hooks_manifest(live_data, "plugin/hooks.json"), [])
            self.assertEqual(live_data, tpl_data)

        # Negative validation checks matching strict protojson Antigravity hook contract.
        bad_event = {
            "omnibus-governance": {
                "SessionStart": [{"type": "command", "command": "omnibus-hook session-start"}],
                "PreToolUse": [{"matcher": "read_file", "hooks": [{"type": "command", "command": "omnibus-hook pre-tool-use"}]}],
                "UnknownEvent": [{"type": "command", "command": "echo nope"}],
            },
        }
        self.assertTrue(
            any("invalid hook event" in err for err in ci_verify._validate_hooks_manifest(bad_event, "bad_event"))
        )

        grouped_on_flat = {
            "omnibus-governance": {
                "SessionStart": [{"matcher": "*", "hooks": [{"type": "command", "command": "x"}]}],
                "PreToolUse": [{"matcher": "read_file", "hooks": [{"type": "command", "command": "y"}]}],
            },
        }
        self.assertTrue(
            any("flat event handler" in err for err in ci_verify._validate_hooks_manifest(grouped_on_flat, "grouped_on_flat"))
        )

        flat_on_grouped = {
            "omnibus-governance": {
                "SessionStart": [{"type": "command", "command": "x"}],
                "PreToolUse": [{"type": "command", "command": "y"}],
            },
        }
        self.assertTrue(
            any("missing string 'matcher'" in err for err in ci_verify._validate_hooks_manifest(flat_on_grouped, "flat_on_grouped"))
        )

        bad_regex = {
            "omnibus-governance": {
                "SessionStart": [{"type": "command", "command": "x"}],
                "PreToolUse": [{"matcher": "[unclosed", "hooks": [{"type": "command", "command": "y", "timeout": True}]}],
            },
        }
        bad_regex_errs = ci_verify._validate_hooks_manifest(bad_regex, "bad_regex")
        self.assertTrue(any("invalid matcher regex" in err for err in bad_regex_errs))
        self.assertTrue(any("positive integer" in err for err in bad_regex_errs))

    def test_plugin_and_wheel_bundle_byte_for_byte_parity_and_package_data(self) -> None:
        sync_mod = _load_script_module("sync_release_version.py", "omnibus_sync_bundle_parity")
        ci_verify = _load_script_module("ci_verify.py", "omnibus_ci_verify_bundle_parity")

        self.assertEqual(sync_mod.check_plugin_bundle_parity(REPO_ROOT), [])

        hygiene = ci_verify.verify_plugin_and_public_hygiene()
        self.assertTrue(hygiene["ok"], f"Plugin hygiene failed: {hygiene['errors']}")
        self.assertGreaterEqual(int(hygiene["plugin_bundle_files"]), 10)

        pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pkg_data = pyproject_data["tool"]["setuptools"]["package-data"]
        self.assertIn("omnibus_engine.plugin_bundle", pkg_data)
        for glob_pat in ("*.json", "*.md", "assets/*", "rules/*", "agents/*", "skills/*/*"):
            self.assertIn(glob_pat, pkg_data["omnibus_engine.plugin_bundle"])

        manifest_in = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("recursive-include src/omnibus_engine/plugin_bundle *", manifest_in)

        bundle_init = REPO_ROOT / "src" / "omnibus_engine" / "plugin_bundle" / "__init__.py"
        self.assertTrue(bundle_init.is_file())
        self.assertTrue(bundle_init.read_text(encoding="utf-8").startswith("# SPDX-License-Identifier: Apache-2.0"))

    def test_antigravity_integration_wheel_bundle_fallback_excludes_python_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_checkout = root / "simulated_site_packages_root"
            empty_checkout.mkdir()
            install_dst = root / "installed_omnibus_plugin"

            # Simulate a pure wheel / pipx / uvx install where repo-root plugin/ does NOT exist.
            with mock.patch.object(cmd_integrations, "OMNIBUS_ROOT", empty_checkout):
                resolved = _resolve_default_plugin_dir()
                self.assertEqual(resolved.name, "plugin_bundle")
                self.assertTrue((resolved / "plugin.json").is_file())

                res = apply_host_integration("antigravity", target_dir=install_dst, pin_python=True, write=True)
                self.assertTrue(res["ok"])
                self.assertEqual(Path(res["source_plugin_dir"]).name, "plugin_bundle")

            # Verify pure Antigravity plugin files are copied cleanly and Python metadata is excluded.
            for expected in (
                "plugin.json",
                "README.md",
                "mcp_config.json",
                "hooks.json",
                "hooks.template.json",
                "marketplace.template.json",
                "assets/logo.svg",
                "rules/AGENTS.md",
                "agents/omnibus-curator.md",
                "skills/omnibus-kg/SKILL.md",
                "skills/omnibus-obsidian/SKILL.md",
            ):
                self.assertTrue((install_dst / expected).is_file(), f"Missing installed plugin asset: {expected}")

            self.assertFalse((install_dst / "__init__.py").exists(), "__init__.py must not be copied into installed plugin dir")
            self.assertFalse((install_dst / "__pycache__").exists(), "__pycache__ must not be copied into installed plugin dir")
            self.assertEqual(list(install_dst.rglob("*.pyc")), [])

            # Explicit nonexistent source directory still fails closed with FileNotFoundError.
            with self.assertRaises(FileNotFoundError):
                apply_host_integration(
                    "antigravity",
                    target_dir=root / "bad_target",
                    source_plugin_dir=root / "does_not_exist",
                    write=True,
                )

    def test_sync_release_version_mirrors_plugin_bundle_and_marketplace_template(self) -> None:
        sync_mod = _load_script_module("sync_release_version.py", "omnibus_sync_bundle_test")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            for rel in (
                "pyproject.toml",
                "src/omnibus_engine/__init__.py",
                "docs/AI_INTEGRATION_PROMPT.md",
            ):
                src = REPO_ROOT / rel
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

            shutil.copytree(REPO_ROOT / "plugin", tmp_root / "plugin")
            shutil.copytree(
                REPO_ROOT / "src" / "omnibus_engine" / "plugin_bundle",
                tmp_root / "src" / "omnibus_engine" / "plugin_bundle",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )

            # Simulate @release-it/bumper updating pyproject.toml and plugin/plugin.json to a future synthetic semver, plus stale bundle file.
            future_ver = "99.0.0"
            pp_path = tmp_root / "pyproject.toml"
            old_ver = sync_mod.read_pyproject_version(tmp_root)
            pp_path.write_text(
                pp_path.read_text(encoding="utf-8").replace(f'version = "{old_ver}"', f'version = "{future_ver}"', 1),
                encoding="utf-8",
                newline="\n",
            )
            pl_path = tmp_root / "plugin" / "plugin.json"
            pl_data = json.loads(pl_path.read_text(encoding="utf-8"))
            pl_data["version"] = future_ver
            pl_path.write_text(json.dumps(pl_data, indent=2) + "\n", encoding="utf-8", newline="\n")

            stale_file = tmp_root / "src" / "omnibus_engine" / "plugin_bundle" / "stale_orphan.txt"
            stale_file.write_text("stale\n", encoding="utf-8", newline="\n")

            # --check must catch drift in __init__.py, prompt, marketplace.template.json, plugin.json mirror, and stale file.
            chk_out = io.StringIO()
            with redirect_stdout(chk_out):
                chk_rc = sync_mod.main([future_ver, "--repo-root", str(tmp_root), "--check"])
            self.assertEqual(chk_rc, 1)
            chk_payload = json.loads(chk_out.getvalue())
            self.assertFalse(chk_payload["ok"])
            drifted_joined = "\n".join(chk_payload["drifted"])
            self.assertIn("marketplace.template.json", drifted_joined)
            self.assertIn("Byte drift between plugin/plugin.json", drifted_joined)
            self.assertIn("stale_orphan.txt", drifted_joined)

            # --dry-run previews updates without mutating disk.
            dry_out = io.StringIO()
            with redirect_stdout(dry_out):
                dry_rc = sync_mod.main([future_ver, "--repo-root", str(tmp_root), "--dry-run"])
            self.assertEqual(dry_rc, 0)
            self.assertTrue(stale_file.is_file())

            # Apply updates everything with strict LF and prunes stale mirrored files while preserving __init__.py.
            apply_out = io.StringIO()
            with redirect_stdout(apply_out):
                apply_rc = sync_mod.main([future_ver, "--repo-root", str(tmp_root)])
            self.assertEqual(apply_rc, 0, apply_out.getvalue())
            self.assertFalse(stale_file.exists())
            self.assertTrue((tmp_root / "src" / "omnibus_engine" / "plugin_bundle" / "__init__.py").is_file())

            mkt = json.loads((tmp_root / "plugin" / "marketplace.template.json").read_text(encoding="utf-8"))
            self.assertEqual(mkt["plugins"][0]["version"], future_ver)
            self.assertEqual(mkt["plugins"][0]["source"]["ref"], f"v{future_ver}")
            self.assertEqual(
                (tmp_root / "plugin" / "marketplace.template.json").read_bytes(),
                (tmp_root / "src" / "omnibus_engine" / "plugin_bundle" / "marketplace.template.json").read_bytes(),
            )
            self.assertNotIn(b"\r\n", (tmp_root / "src" / "omnibus_engine" / "plugin_bundle" / "plugin.json").read_bytes())

            # --check now passes cleanly.
            ok_out = io.StringIO()
            with redirect_stdout(ok_out):
                ok_rc = sync_mod.main(["--repo-root", str(tmp_root), "--check"])
            self.assertEqual(ok_rc, 0, ok_out.getvalue())

            # Standalone --sync-plugin-bundle restores a deleted mirrored file cleanly without version arg.
            mirrored_logo = tmp_root / "src" / "omnibus_engine" / "plugin_bundle" / "assets" / "logo.svg"
            mirrored_logo.unlink()
            sync_out = io.StringIO()
            with redirect_stdout(sync_out):
                sync_rc = sync_mod.main(["--repo-root", str(tmp_root), "--sync-plugin-bundle"])
            self.assertEqual(sync_rc, 0, sync_out.getvalue())
            self.assertEqual(mirrored_logo.read_bytes(), (tmp_root / "plugin" / "assets" / "logo.svg").read_bytes())

    def test_marketplace_template_and_publishing_roadmap_opsec_and_structure(self) -> None:
        ci_verify = _load_script_module("ci_verify.py", "omnibus_ci_verify_mkt_opsec")

        mkt_path = REPO_ROOT / "plugin" / "marketplace.template.json"
        mkt_bytes = mkt_path.read_bytes()
        self.assertNotIn(b"\r\n", mkt_bytes)
        mkt_text = mkt_bytes.decode("utf-8")
        self.assertEqual(ci_verify.scan_public_leak_text("plugin/marketplace.template.json", mkt_text), [])

        mkt = json.loads(mkt_text)
        self.assertIn("<ORG_GIT_HOST>", mkt["plugins"][0]["source"]["url"])
        self.assertEqual(mkt["plugins"][0]["name"], "omnibus")
        self.assertEqual(mkt["plugins"][0]["source"]["path"], "plugin")
        self.assertEqual(mkt["plugins"][0]["homepage"], "https://github.com/nahallacman/omnibus")

        roadmap_path = REPO_ROOT / "docs" / "PLUGIN_PUBLISHING_ROADMAP.md"
        roadmap_bytes = roadmap_path.read_bytes()
        self.assertNotIn(b"\r\n", roadmap_bytes)
        roadmap_text = roadmap_bytes.decode("utf-8")
        self.assertEqual(ci_verify.scan_public_leak_text("docs/PLUGIN_PUBLISHING_ROADMAP.md", roadmap_text), [])

        for required_section in (
            "Tier 1",
            "Tier 2",
            "Tier 3",
            "Trusted Publishing",
            "id-token: write",
            "$PLUGIN_DATA/venv",
            "OMNIBUS_OFFLINE=1",
            "agy plugin validate --strict",
            "Cross-OS Clean-Machine Verification Matrix",
        ):
            self.assertIn(required_section, roadmap_text)


if __name__ == "__main__":
    unittest.main()
