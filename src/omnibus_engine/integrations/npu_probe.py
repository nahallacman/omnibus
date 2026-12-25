# SPDX-License-Identifier: Apache-2.0
"""Cross-platform local NPU / GPU / CPU inference capability probe."""

from __future__ import annotations

import os
import platform
from typing import Any

from omnibus_engine.integrations import meshworks_client
from omnibus_engine.platform.adapter import get_platform_adapter


def probe_local_accelerators() -> dict[str, Any]:
    """Report deterministic host architecture, CPU count, and recommended local tier."""
    if meshworks_client.has_meshworks_submodule("mw_npu_probe"):
        return meshworks_client.probe_local_accelerators()
    adapter = get_platform_adapter()
    arch = platform.machine().lower() or "unknown"
    cpu_count = os.cpu_count() or 1
    npu_hint = os.environ.get("OMNIBUS_NPU_BACKEND", "").strip().lower()

    if npu_hint:
        accelerator = npu_hint
        recommended_tier = "local_npu"
    elif cpu_count >= 8:
        accelerator = "cpu_avx_multi"
        recommended_tier = "small_local"
    else:
        accelerator = "cpu_compact"
        recommended_tier = "micro_local"

    return {
        "platform": adapter.platform_name,
        "arch": arch,
        "cpu_count": cpu_count,
        "accelerator": accelerator,
        "recommended_local_tier": recommended_tier,
    }
