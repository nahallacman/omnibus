# SPDX-License-Identifier: Apache-2.0
"""Workstation bootstrapper (``omnibus init``) for external tier isolation and key provisioning."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omnibus_engine.kg.curator import VALID_TIERS
from omnibus_engine.platform.keystore import omnibus_home, ensure_private_dir, key_source, load_local_key
from omnibus_engine.platform.tier_storage import resolve_tier_kg_file
from omnibus_engine.store.factory import read_json_safe, write_json_atomic


def bootstrap_workstation(
    *,
    home: Path | None = None,
    tiers_dir: Path | None = None,
    mode: str = "local",
    central_url: str | None = None,
    opscryer_url: str | None = None,
) -> dict[str, Any]:
    """Provision private ``OMNIBUS_HOME``, local encryption key, and external tier KG skeletons."""
    norm_mode = str(mode or "local").strip().lower()
    if norm_mode not in {"local", "central"}:
        raise ValueError(f"Unsupported init mode '{mode}'. Choose 'local' or 'central'.")

    eff_home = ensure_private_dir(Path(home) if home is not None else omnibus_home())
    load_local_key(home=eff_home, create=True)
    backend_name = key_source(home=eff_home)

    cfg_path = eff_home / "config.json"
    cfg = read_json_safe(cfg_path, {})
    if not isinstance(cfg, dict):
        cfg = {}
    eff_tiers = Path(tiers_dir) if tiers_dir is not None else (eff_home / "tiers")
    eff_tiers.mkdir(parents=True, exist_ok=True)
    cfg["schema_version"] = "2.0.0"
    cfg["mode"] = norm_mode
    cfg["tiers_dir"] = str(eff_tiers)
    if central_url and str(central_url).strip():
        cfg["central_url"] = str(central_url).strip()
    if opscryer_url and str(opscryer_url).strip():
        cfg["opscryer_url"] = str(opscryer_url).strip().rstrip("/")
    cfg["initialized_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json_atomic(cfg_path, cfg)

    tier_files: dict[str, str] = {}
    for tier in VALID_TIERS:
        kg_path = resolve_tier_kg_file(tier, home=eff_home)
        if not kg_path.is_file():
            write_json_atomic(
                kg_path,
                {
                    "schema_version": "2.0.0",
                    "tier": tier,
                    "updated_at": cfg["initialized_at"],
                    "nodes": [],
                    "edges": [],
                    "observations": [],
                },
            )
        tier_files[tier] = str(kg_path)

    result: dict[str, Any] = {
        "status": "initialized",
        "mode": norm_mode,
        "omnibus_home": str(eff_home),
        "config_path": str(cfg_path),
        "key_backend": backend_name,
        "tier_files": tier_files,
    }
    if cfg.get("central_url"):
        result["central_url"] = cfg["central_url"]
    if cfg.get("opscryer_url"):
        result["opscryer_url"] = cfg["opscryer_url"]
    return result
