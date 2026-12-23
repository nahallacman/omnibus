# SPDX-License-Identifier: Apache-2.0
"""Workstation bootstrapper (``omnibus init``) and Central OIDC login/logout lifecycle."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import ssl
import sys
from typing import Any

from omnibus_engine.api.central_sync import (
    CentralSyncClient,
    purge_aead_local_cache,
    sync_aead_local_cache,
)
from omnibus_engine.kg.central_mode import (
    fetch_central_public_config,
    load_central_mode_settings,
    resolve_local_cache_key,
)
from omnibus_engine.kg.curator import VALID_TIERS
from omnibus_engine.kg.opscryer_view import _validate_http_base_url
from omnibus_engine.platform.keystore import ensure_private_dir, key_source, load_local_key, omnibus_home
from omnibus_engine.platform.tier_storage import resolve_tier_kg_file
from omnibus_engine.store.factory import read_json_safe, write_json_atomic
from omnibus_engine.workflows.oidc_login import (
    DEFAULT_SCOPE,
    OIDCClientConfig,
    clear_device_session,
    interactive_login,
    jwt_unverified_claims,
)


def login_to_central(
    *,
    central_url: str = "",
    issuer: str = "",
    client_id: str = "",
    ca_file: str = "",
    allow_insecure_http: bool = False,
    open_browser: bool = True,
    login_hint: str = "",
    home: Path | None = None,
) -> dict[str, Any]:
    """Run RFC 8628 OIDC device-code login against Central Omnibus and sync initial AEAD cache."""
    eff_home = ensure_private_dir(Path(home) if home is not None else omnibus_home())
    key = load_local_key(home=eff_home, create=True)
    if key is None:
        raise RuntimeError("Failed to initialize local encryption key.")

    existing_cfg = load_central_mode_settings(home=eff_home)
    eff_url = str(central_url or (existing_cfg.url if existing_cfg else "")).strip().rstrip("/")
    eff_ca = str(ca_file or (existing_cfg.ca_file if existing_cfg else "")).strip()
    eff_allow_http = bool(allow_insecure_http or (existing_cfg.allow_insecure_http if existing_cfg else False))

    eff_issuer = str(issuer or (existing_cfg.oidc_issuer if existing_cfg else "")).strip()
    eff_client_id = str(client_id or (existing_cfg.oidc_client_id if existing_cfg else "")).strip()
    eff_scope = (existing_cfg.oidc_scope if existing_cfg else DEFAULT_SCOPE) or DEFAULT_SCOPE

    if eff_url and (not eff_issuer or not eff_client_id):
        pub = fetch_central_public_config(eff_url, ca_file=eff_ca, allow_insecure_http=eff_allow_http)
        eff_issuer = eff_issuer or str(pub.get("issuer") or "").strip()
        eff_client_id = eff_client_id or str(pub.get("client_id") or pub.get("audience") or "").strip()
        eff_scope = str(pub.get("scope") or eff_scope).strip()

    if not eff_issuer or not eff_client_id:
        raise ValueError("Unable to determine OIDC issuer and client_id; pass --url or --issuer/--client-id.")

    ssl_ctx = ssl.create_default_context(cafile=eff_ca) if eff_ca else None
    oidc_cfg = OIDCClientConfig(
        issuer=eff_issuer,
        client_id=eff_client_id,
        scope=eff_scope,
        allow_insecure_http=eff_allow_http,
        ssl_context=ssl_ctx,
    )
    session = interactive_login(
        oidc_cfg,
        eff_home,
        key,
        say=lambda msg: print(msg, file=sys.stderr),
        open_browser=open_browser,
        login_hint=login_hint,
    )
    claims = jwt_unverified_claims(session["id_token"])

    cache_dir = existing_cfg.cache_dir if existing_cfg else (eff_home / "central-cache")
    machine_id = existing_cfg.machine_id if existing_cfg else "workstation"
    manifest: dict[str, Any] | None = None
    if eff_url:
        client = CentralSyncClient(
            eff_url,
            session["id_token"],
            ssl_context=ssl_ctx,
            allow_insecure_http=eff_allow_http,
        )
        sync_res = sync_aead_local_cache(client, cache_dir, key, machine_id=machine_id)
        manifest = sync_res["manifest"]

        # Persist non-secret Central connection metadata while preserving local personal/Obsidian settings.
        cfg_path = eff_home / "config.json"
        cfg_doc = read_json_safe(cfg_path, {})
        if not isinstance(cfg_doc, dict):
            cfg_doc = {}
        cfg_doc["schema_version"] = str(cfg_doc.get("schema_version") or "2.0.0")
        cfg_doc["mode"] = "central"
        cfg_doc["central"] = {
            "url": eff_url,
            "oidc_issuer": eff_issuer,
            "oidc_client_id": eff_client_id,
            "oidc_scope": eff_scope,
            "ca_file": eff_ca,
            "allow_insecure_http": eff_allow_http,
            "machine_id": machine_id,
            "cache_dir": str(cache_dir),
        }
        write_json_atomic(cfg_path, cfg_doc)

    return {
        "authenticated": True,
        "subject": claims.get("sub") or claims.get("preferred_username") or "",
        "issuer": eff_issuer,
        "client_id": eff_client_id,
        "central_url": eff_url,
        "cache_manifest": manifest,
    }


def logout_from_central(*, purge_cache: bool = True, home: Path | None = None) -> dict[str, Any]:
    """Remove encrypted OIDC session and optionally purge local encrypted central cache."""
    eff_home = Path(home) if home is not None else omnibus_home()
    session_removed = clear_device_session(eff_home)
    purged_files: list[str] = []
    if purge_cache:
        cfg = load_central_mode_settings(home=eff_home)
        cache_dir = cfg.cache_dir if cfg else (eff_home / "central-cache")
        purged_files = purge_aead_local_cache(cache_dir)
    return {
        "logged_out": True,
        "session_removed": session_removed,
        "purged_files": purged_files,
    }


def bootstrap_workstation(
    *,
    home: Path | None = None,
    tiers_dir: Path | None = None,
    mode: str | None = None,
    central_url: str | None = None,
    opscryer_url: str | None = None,
    ca_file: str = "",
    allow_insecure_http: bool = False,
    login_hint: str = "",
    open_browser: bool = True,
) -> dict[str, Any]:
    """Provision private ``OMNIBUS_HOME``, local encryption key, tier skeletons, and optional remote OIDC sync."""
    clean_url = str(central_url or "").strip().rstrip("/")
    if mode is None:
        norm_mode = "remote" if clean_url else "local"
    else:
        norm_mode = str(mode).strip().lower()
        if clean_url and norm_mode == "local":
            norm_mode = "remote"
    if norm_mode not in {"local", "central", "remote"}:
        raise ValueError(f"Unsupported init mode '{mode}'. Choose 'local', 'central', or 'remote'.")

    eff_home = ensure_private_dir(Path(home) if home is not None else omnibus_home())
    load_local_key(home=eff_home, create=True)
    backend_name = key_source(home=eff_home)

    cfg_path = eff_home / "config.json"
    cfg = read_json_safe(cfg_path, {})
    if not isinstance(cfg, dict):
        cfg = {}
    eff_tiers = Path(tiers_dir) if tiers_dir is not None else (eff_home / "tiers")
    eff_tiers.mkdir(parents=True, exist_ok=True)
    raw_cfg_data = str(cfg.get("data_dir") or "").strip()
    eff_data = Path(raw_cfg_data) if raw_cfg_data else (eff_home / "data")
    eff_data.mkdir(parents=True, exist_ok=True)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cfg["schema_version"] = "2.0.0"
    cfg["mode"] = norm_mode
    cfg["tiers_dir"] = str(eff_tiers)
    cfg["data_dir"] = str(eff_data)
    if central_url and str(central_url).strip():
        clean_url = _validate_http_base_url(str(central_url))
        cfg["central_url"] = clean_url
    if opscryer_url and str(opscryer_url).strip():
        cfg["opscryer_url"] = _validate_http_base_url(str(opscryer_url))
    cfg["initialized_at"] = now_iso

    tier_files: dict[str, str] = {}
    for tier in VALID_TIERS:
        kg_path = resolve_tier_kg_file(tier, home=eff_home)
        if not kg_path.is_file():
            write_json_atomic(
                kg_path,
                {
                    "schema_version": "2.0.0",
                    "tier": tier,
                    "updated_at": now_iso,
                    "nodes": [],
                    "edges": [],
                    "observations": [],
                },
            )
        tier_files[tier] = str(kg_path)

    authenticated = False
    login_receipt: dict[str, Any] | None = None
    if clean_url and norm_mode in {"remote", "central"}:
        pub = fetch_central_public_config(clean_url, ca_file=ca_file, allow_insecure_http=allow_insecure_http)
        cache_dir = eff_home / "central-cache"
        cfg["central"] = {
            "url": clean_url,
            "cache_dir": str(cache_dir),
            "ca_file": ca_file,
            "allow_insecure_http": bool(allow_insecure_http),
            "oidc_issuer": str(pub.get("issuer") or ""),
            "oidc_client_id": str(pub.get("client_id") or pub.get("audience") or ""),
            "oidc_scope": str(pub.get("scope") or DEFAULT_SCOPE),
        }
        write_json_atomic(cfg_path, cfg)
        login_receipt = login_to_central(
            central_url=clean_url,
            issuer=cfg["central"]["oidc_issuer"],
            client_id=cfg["central"]["oidc_client_id"],
            ca_file=ca_file,
            allow_insecure_http=allow_insecure_http,
            open_browser=open_browser,
            login_hint=login_hint,
            home=eff_home,
        )
        authenticated = bool(login_receipt.get("authenticated"))
    else:
        write_json_atomic(cfg_path, cfg)

    result: dict[str, Any] = {
        "ready": True,
        "status": "initialized",
        "mode": norm_mode,
        "authenticated": authenticated,
        "omnibus_home": str(eff_home),
        "data_dir": str(eff_data),
        "config_path": str(cfg_path),
        "key_backend": backend_name,
        "tier_files": tier_files,
    }
    if cfg.get("central_url"):
        result["central_url"] = cfg["central_url"]
    if cfg.get("opscryer_url"):
        result["opscryer_url"] = cfg["opscryer_url"]
    if login_receipt is not None:
        result["login"] = login_receipt
    return result
