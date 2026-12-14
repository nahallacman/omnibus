# SPDX-License-Identifier: Apache-2.0
"""Platform abstraction, cryptographic primitives, keystore, and tier storage isolation."""

from __future__ import annotations

from omnibus_engine.platform.adapter import (
    PlatformAdapter,
    PosixPlatformAdapter,
    WindowsPlatformAdapter,
    get_platform_adapter,
    platform_adapter_override,
)
from omnibus_engine.platform.keystore import (
    OMNIBUS_HOME_ENV,
    LOCAL_KEY_ENV,
    OmnibusHomeSecurityError,
    omnibus_home,
    ensure_private_dir,
    key_source,
    load_local_key,
    load_secret_json,
    save_secret_json,
    validate_omnibus_home_path,
)
from omnibus_engine.platform.tier_storage import (
    ToolRepoWriteBlockedError,
    assert_external_kg_write_target,
    bind_external_tier_repo,
    find_enclosing_tool_repo,
    is_inside_tool_repository,
    provision_external_tiers,
    resolve_runtime_data_dir,
    resolve_tier_kg_file,
    resolve_workstation_tier_dirs,
)

__all__ = [
    "OMNIBUS_HOME_ENV",
    "OmnibusHomeSecurityError",
    "LOCAL_KEY_ENV",
    "PlatformAdapter",
    "PosixPlatformAdapter",
    "ToolRepoWriteBlockedError",
    "WindowsPlatformAdapter",
    "assert_external_kg_write_target",
    "bind_external_tier_repo",
    "omnibus_home",
    "ensure_private_dir",
    "find_enclosing_tool_repo",
    "get_platform_adapter",
    "is_inside_tool_repository",
    "key_source",
    "load_local_key",
    "load_secret_json",
    "platform_adapter_override",
    "provision_external_tiers",
    "resolve_runtime_data_dir",
    "resolve_workstation_tier_dirs",
    "save_secret_json",
    "validate_omnibus_home_path",
]
