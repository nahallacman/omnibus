# SPDX-License-Identifier: Apache-2.0
"""Offline unit tests for Obsidian vault browser, wikilink resolution, and Omnibus MCP App HTML."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from omnibus_engine.harvesters.vault_browser import (
    browse_vault_directory,
    discover_obsidian_vaults,
    preview_vault_markdown,
    remember_obsidian_vault,
)
from omnibus_engine.mcp.app_ui import load_app_html


class TestDiscoverObsidianVaults(unittest.TestCase):
    """Verify auto-discovery across Omnibus config, Obsidian Desktop registry, and common folders."""

    def test_discovers_remembered_registry_and_detected_vaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            fake_appdata = root / "appdata"
            omnibus_dir.mkdir(parents=True)
            user_home.mkdir(parents=True)

            # 1. Remembered vault outside user_home persisted in Omnibus config.json.
            remembered_vault = root / "external_remembered"
            remembered_vault.mkdir()
            (remembered_vault / "welcome.md").write_text("# Welcome\n", encoding="utf-8")
            remember_obsidian_vault(remembered_vault, home=omnibus_dir)

            # 2. Vault registered in Obsidian Desktop obsidian.json (with an excluded Private/ note).
            registry_vault = root / "registry_vault"
            (registry_vault / ".obsidian").mkdir(parents=True)
            (registry_vault / "alpha.md").write_text("# Alpha\n", encoding="utf-8")
            (registry_vault / "beta.md").write_text("# Beta\n", encoding="utf-8")
            (registry_vault / "Private").mkdir()
            (registry_vault / "Private" / "hidden.md").write_text("# Secret\n", encoding="utf-8")
            reg_file = fake_appdata / "obsidian" / "obsidian.json"
            reg_file.parent.mkdir(parents=True)
            reg_file.write_text(
                json.dumps({"vaults": {"v1": {"path": str(registry_vault), "ts": 1700000000}}}),
                encoding="utf-8",
            )

            # 3. Vault detected via .obsidian directory under Documents/ (plus a non-vault sibling).
            detected_vault = user_home / "Documents" / "WorkVault"
            (detected_vault / ".obsidian").mkdir(parents=True)
            (detected_vault / "roadmap.md").write_text("# Roadmap\n", encoding="utf-8")
            plain_dir = user_home / "Documents" / "NotAVault"
            plain_dir.mkdir(parents=True)
            (plain_dir / "scratch.md").write_text("# Scratch\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"APPDATA": str(fake_appdata)}, clear=False):
                vaults = discover_obsidian_vaults(home=omnibus_dir, user_home=user_home)

            by_path = {v["path"]: v for v in vaults}
            self.assertEqual(len(vaults), 3)
            self.assertNotIn(str(plain_dir), by_path)

            # Last-used remembered vault sorts first regardless of .obsidian directory presence.
            self.assertEqual(vaults[0]["path"], str(remembered_vault))
            self.assertEqual(vaults[0]["source"], "omnibus_config")
            self.assertTrue(vaults[0]["is_last_used"])
            self.assertEqual(vaults[0]["md_count"], 1)

            reg_entry = by_path[str(registry_vault)]
            self.assertEqual(reg_entry["source"], "obsidian_app")
            self.assertTrue(reg_entry["has_obsidian_dir"])
            self.assertEqual(reg_entry["md_count"], 2)

            det_entry = by_path[str(detected_vault)]
            self.assertEqual(det_entry["source"], "detected")
            self.assertTrue(det_entry["has_obsidian_dir"])
            self.assertEqual(det_entry["md_count"], 1)

    def test_discovers_xdg_config_obsidian_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            omnibus_dir.mkdir(parents=True)
            user_home.mkdir(parents=True)

            xdg_vault = root / "xdg_vault"
            (xdg_vault / ".obsidian").mkdir(parents=True)
            (xdg_vault / "index.md").write_text("# Index\n", encoding="utf-8")

            reg_file = user_home / ".config" / "obsidian" / "obsidian.json"
            reg_file.parent.mkdir(parents=True)
            reg_file.write_text(
                json.dumps({"vaults": {"linux1": {"path": str(xdg_vault)}}}),
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"APPDATA": ""}, clear=False):
                vaults = discover_obsidian_vaults(home=omnibus_dir, user_home=user_home)

            self.assertEqual(len(vaults), 1)
            self.assertEqual(vaults[0]["path"], str(xdg_vault))
            self.assertEqual(vaults[0]["source"], "obsidian_app")


class TestBrowseVaultDirectory(unittest.TestCase):
    """Verify sandboxed folder listing, binary/key filtering, Private flagging, and breadcrumbs."""

    def test_refuses_directory_outside_user_home_and_vaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            outside_dir = root / "outside_sandbox"
            omnibus_dir.mkdir()
            user_home.mkdir()
            outside_dir.mkdir()

            with mock.patch.dict(os.environ, {"APPDATA": ""}, clear=False):
                with self.assertRaises(PermissionError):
                    browse_vault_directory(outside_dir, home=omnibus_dir, user_home=user_home)

    def test_hides_sensitive_files_flags_private_and_builds_breadcrumbs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            vault = user_home / "Documents" / "TestVault"
            omnibus_dir.mkdir()
            (vault / ".obsidian").mkdir(parents=True)
            (vault / "Guides").mkdir()
            (vault / "Private").mkdir()
            (vault / ".hidden_dir").mkdir()

            (vault / "alpha.md").write_text("# Alpha\n", encoding="utf-8")
            (vault / "Beta.MD").write_text("# Beta\n", encoding="utf-8")
            (vault / "secrets.kdbx").write_bytes(b"\x03\xd9\xa2\x9a")
            (vault / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (vault / "key.pem").write_text("placeholder\n", encoding="utf-8")
            (vault / "Guides" / "deploy.md").write_text("# Deploy\n", encoding="utf-8")

            remember_obsidian_vault(vault, home=omnibus_dir)
            with mock.patch.dict(os.environ, {"APPDATA": ""}, clear=False):
                res = browse_vault_directory(vault, home=omnibus_dir, user_home=user_home)
                sub = browse_vault_directory(vault / "Guides", home=omnibus_dir, user_home=user_home)
                with self.assertRaises(PermissionError):
                    browse_vault_directory(user_home, home=omnibus_dir, user_home=user_home)

            self.assertTrue(res["ok"])
            self.assertTrue(res["has_obsidian_dir"])
            self.assertTrue(res["is_vault_candidate"])
            self.assertEqual([f["name"] for f in res["markdown_files"]], ["alpha.md", "Beta.MD"])

            dirs_by_name = {d["name"]: d for d in res["directories"]}
            self.assertEqual(set(dirs_by_name.keys()), {"Guides", "Private"})
            self.assertFalse(dirs_by_name["Guides"]["excluded"])
            self.assertTrue(dirs_by_name["Private"]["excluded"])

            self.assertIsNone(res["parent_path"])
            self.assertEqual(sub["parent_path"], str(vault))
            self.assertEqual(
                [c["name"] for c in sub["breadcrumbs"]],
                ["TestVault", "Guides"],
            )
            self.assertEqual(sub["breadcrumbs"][0]["path"], str(vault))
            self.assertEqual(sub["breadcrumbs"][-1]["path"], str(vault / "Guides"))


class TestPreviewVaultMarkdown(unittest.TestCase):
    """Verify wikilink resolution, secret redaction, Private/symlink refusals, and deep links."""

    def test_resolves_wikilinks_redacts_tokens_and_emits_uris(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            vault = user_home / "Documents" / "LinkVault"
            omnibus_dir.mkdir()
            (vault / ".obsidian").mkdir(parents=True)
            (vault / "guides").mkdir()
            (vault / "Private").mkdir()

            deploy_note = vault / "guides" / "Deploy.md"
            arch_note = vault / "Architecture.md"
            private_note = vault / "Private" / "Diary.md"
            deploy_note.write_text("# Deploy Guide\nRun verification.\n", encoding="utf-8")
            arch_note.write_text("# Architecture\nLayered design.\n", encoding="utf-8")
            private_note.write_text("# Private Diary\nConfidential.\n", encoding="utf-8")

            # Construct synthetic token dynamically below CI OPSEC length floor while exercising DLP redaction.
            fake_token = "glpat-" + "test12345678"
            index_note = vault / "index.md"
            index_note.write_text(
                "---\n"
                "title: Operations Index\n"
                "domain: processes_workflows\n"
                "tags:\n"
                "  - ops\n"
                "---\n"
                "# Operations Index\n"
                "Links: [[guides/Deploy]], [[architecture]], [[MissingNote]], [[Diary]],\n"
                "and duplicate [[guides/Deploy#Steps|Deploy Steps]].\n"
                f"Credential sample: {fake_token}\n",
                encoding="utf-8",
            )

            remember_obsidian_vault(vault, home=omnibus_dir)
            with mock.patch.dict(os.environ, {"APPDATA": "", "OMNIBUS_OPSCRYER_URL": ""}, clear=False):
                res = preview_vault_markdown(index_note, vault_root=vault, home=omnibus_dir, user_home=user_home)

            self.assertTrue(res["ok"])
            self.assertEqual(res["label"], "Operations Index")
            self.assertEqual(res["file_uri"], index_note.as_uri())
            self.assertTrue(res["file_uri"].startswith("file://"))
            self.assertTrue(res["opscryer_url"].startswith("http://127.0.0.1:8088/explore?"))
            self.assertIn("obsidian-note", res["opscryer_url"])
            self.assertTrue(res["obsidian_uri"].startswith("obsidian://open?"))
            self.assertTrue(res["node_id"].startswith("obsidian-note:"))

            self.assertIn("[REDACTED_TOKEN]", res["excerpt"])
            self.assertNotIn(fake_token, res["excerpt"])
            self.assertNotIn(fake_token, res["summary"])

            resolved = res["resolved_wikilinks"]
            self.assertEqual(len(resolved), 4)
            by_target = {item["target"]: item for item in resolved}

            self.assertTrue(by_target["guides/Deploy"]["exists"])
            self.assertEqual(by_target["guides/Deploy"]["path"], str(deploy_note))

            self.assertTrue(by_target["architecture"]["exists"])
            self.assertEqual(by_target["architecture"]["path"], str(arch_note))

            self.assertFalse(by_target["MissingNote"]["exists"])
            self.assertEqual(by_target["MissingNote"]["path"], "")

            # Notes inside Private/ must never be exposed via wikilink resolution.
            self.assertFalse(by_target["Diary"]["exists"])
            self.assertEqual(by_target["Diary"]["path"], "")

    def test_refuses_private_directory_and_non_markdown_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            vault = user_home / "Documents" / "GuardVault"
            omnibus_dir.mkdir()
            (vault / ".obsidian").mkdir(parents=True)
            (vault / "Private").mkdir()
            private_note = vault / "Private" / "secret.md"
            private_note.write_text("# Private\n", encoding="utf-8")
            env_file = vault / ".env"
            env_file.write_text("KEY=value\n", encoding="utf-8")
            outside_note = root / "outside.md"
            outside_note.write_text("# Outside\n", encoding="utf-8")

            remember_obsidian_vault(vault, home=omnibus_dir)
            with mock.patch.dict(os.environ, {"APPDATA": ""}, clear=False):
                with self.assertRaises(PermissionError):
                    preview_vault_markdown(private_note, vault_root=vault, home=omnibus_dir, user_home=user_home)
                with self.assertRaises(ValueError):
                    preview_vault_markdown(env_file, vault_root=vault, home=omnibus_dir, user_home=user_home)
                with self.assertRaises(PermissionError):
                    preview_vault_markdown(outside_note, vault_root=vault, home=omnibus_dir, user_home=user_home)

    def test_refuses_symlink_preview_and_skips_symlink_wikilinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            omnibus_dir = root / "omnibus_home"
            user_home = root / "user_home"
            vault = user_home / "Documents" / "SymVault"
            omnibus_dir.mkdir()
            (vault / ".obsidian").mkdir(parents=True)

            outside_note = root / "outside_target.md"
            outside_note.write_text("# Outside Target\n", encoding="utf-8")
            index_note = vault / "index.md"
            index_note.write_text("# Index\nSee [[SymTarget]].\n", encoding="utf-8")
            sym_note = vault / "SymTarget.md"

            mocked_symlink = False
            try:
                sym_note.symlink_to(outside_note)
            except (OSError, NotImplementedError):
                # Fall back to mocking Path.is_symlink on Windows hosts without symlink privilege.
                sym_note.write_text("# Simulated Symlink\n", encoding="utf-8")
                mocked_symlink = True

            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(self_path: Path) -> bool:
                if self_path == sym_note:
                    return True
                return orig_is_symlink(self_path)

            remember_obsidian_vault(vault, home=omnibus_dir)
            with mock.patch.dict(os.environ, {"APPDATA": "", "OMNIBUS_OPSCRYER_URL": ""}, clear=False):
                if mocked_symlink:
                    with mock.patch.object(Path, "is_symlink", _fake_is_symlink):
                        with self.assertRaises(PermissionError):
                            preview_vault_markdown(sym_note, vault_root=vault, home=omnibus_dir, user_home=user_home)
                        preview = preview_vault_markdown(index_note, vault_root=vault, home=omnibus_dir, user_home=user_home)
                else:
                    with self.assertRaises(PermissionError):
                        preview_vault_markdown(sym_note, vault_root=vault, home=omnibus_dir, user_home=user_home)
                    preview = preview_vault_markdown(index_note, vault_root=vault, home=omnibus_dir, user_home=user_home)

            self.assertEqual(preview["resolved_wikilinks"], [{"target": "SymTarget", "path": "", "exists": False}])


class TestOmnibusAppHtmlContract(unittest.TestCase):
    """Static security, air-gap CSP, and UX contract checks on bundled omnibus-app.html."""

    def test_app_html_enforces_airgap_xss_and_ux_contracts(self) -> None:
        with mock.patch.dict(os.environ, {"OMNIBUS_APP_HTML": ""}, clear=False):
            html = load_app_html()

        # Required MCP Apps protocol hooks and interactive UX elements.
        self.assertIn("<!-- SPDX-License-Identifier: Apache-2.0 -->", html)
        self.assertIn("ui/open-link", html)
        self.assertIn("com.google.antigravity/toggle-aux-pane", html)
        self.assertIn("errorBanner", html)
        self.assertIn("resolved_wikilinks", html)
        self.assertIn("MCP Connected", html)
        self.assertIn("Preview Mode", html)
        self.assertIn("Filter current folder...", html)
        self.assertIn("Escape", html)
        self.assertIn("Enter", html)
        self.assertIn("workspaceInput", html)
        self.assertIn("queryInput", html)
        self.assertIn("vaultInput", html)

        # Air-gap CSP and safe DOM construction invariants (zero external URLs, zero innerHTML).
        self.assertEqual(html.count("http://"), 0)
        self.assertEqual(html.count("https://"), 0)
        self.assertEqual(html.count("innerHTML"), 0)


if __name__ == "__main__":
    unittest.main()
