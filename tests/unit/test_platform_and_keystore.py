# SPDX-License-Identifier: Apache-2.0
"""Unit tests for OOP PlatformAdapter, local keystore, and tier storage isolation."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from omnibus_engine.platform.adapter import (
    PosixPlatformAdapter,
    WindowsPlatformAdapter,
    get_platform_adapter,
    platform_adapter_override,
)
from omnibus_engine.platform.keystore import (
    load_local_key,
    load_secret_json,
    save_secret_json,
)
from omnibus_engine.platform.tier_storage import (
    ToolRepoWriteBlockedError,
    assert_external_kg_write_target,
    is_inside_tool_repository,
    resolve_tier_kg_file,
)
from omnibus_engine.store.factory import OMNIBUS_ROOT


class PlatformAndKeystoreTest(unittest.TestCase):
    def test_platform_adapter_override_isolated(self) -> None:
        original = get_platform_adapter()
        with platform_adapter_override(PosixPlatformAdapter()):
            self.assertEqual(get_platform_adapter().platform_name, "posix")
        with platform_adapter_override(WindowsPlatformAdapter()):
            self.assertEqual(get_platform_adapter().platform_name, "windows")
        self.assertIs(get_platform_adapter(), original)

    def test_keystore_encrypt_decrypt_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "omnibus_home"
            key = load_local_key(home=home, create=True)
            self.assertEqual(len(key), 32)
            secret_path = home / "tokens.enc.json"
            save_secret_json(secret_path, {"provider": "demo", "expires": 12345}, key, purpose="test-tokens")
            loaded = load_secret_json(secret_path, key, purpose="test-tokens")
            self.assertEqual(loaded, {"provider": "demo", "expires": 12345})

    def test_tool_repo_write_blocked(self) -> None:
        inside_target = OMNIBUS_ROOT / "data" / "curated-graph.json"
        self.assertTrue(is_inside_tool_repository(inside_target))
        with self.assertRaises(ToolRepoWriteBlockedError):
            assert_external_kg_write_target(inside_target)

        with tempfile.TemporaryDirectory() as tmp:
            external = Path(tmp) / "tiers" / "personal-skills" / "curated-graph.json"
            resolved = assert_external_kg_write_target(external)
            self.assertEqual(resolved, external.resolve())
            kg_path = resolve_tier_kg_file("personal", home=Path(tmp) / "home")
            self.assertTrue(str(kg_path).endswith("curated-graph.json"))


if __name__ == "__main__":
    unittest.main()
