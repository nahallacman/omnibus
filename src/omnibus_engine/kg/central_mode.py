# SPDX-License-Identifier: Apache-2.0
"""Central Omnibus mode configuration, silent OIDC token resolution, and AEAD+live graph loader."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import ssl
import sys
from typing import Any, Mapping
from urllib.parse import urlparse
from urllib.request import Request

from omnibus_engine.platform.keystore import ensure_private_dir, load_local_key, omnibus_home
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel
from omnibus_engine.store.factory import read_json_safe

DEFAULT_SCOPE = "openid profile offline_access"
DEFAULT_TOKEN_ENV = "OMNIBUS_OIDC_TOKEN"
LOCAL_CACHE_KEY_ENV = "OMNIBUS_LOCAL_CACHE_KEY"
_POLICY_REGISTRY = ClassificationPolicyRegistry()
_MLS_CARRIER_KEYS: tuple[str, ...] = ("security_label", "mls_label", "mls", "classification")
_CLOUD_ENCLAVE_MIN_RANK = 20


def _is_loopback_url(url: str) -> bool:
    parsed = urlparse(str(url or "").strip())
    host = (parsed.hostname or "").strip().lower().strip("[]")
    return host in {"127.0.0.1", "::1", "localhost"}


def _assert_insecure_http_loopback_only(url: str, allow_insecure_http: bool) -> None:
    if allow_insecure_http and not _is_loopback_url(url):
        raise ValueError(
            "INSECURE_HTTP_NON_LOOPBACK_DENIED: allow_insecure_http=True is only permitted "
            f"for loopback hosts (127.0.0.1, ::1, localhost), got '{url}'."
        )


def _resolve_item_rank_fail_closed(item: Mapping[str, Any]) -> int:
    label = SecurityLabel(0)
    for key in _MLS_CARRIER_KEYS:
        if key not in item or item.get(key) is None:
            continue
        try:
            label = label.join(_POLICY_REGISTRY.resolve_label(item.get(key)))
        except (ValueError, TypeError):
            # Fail closed on malformed MLS carrier values so they are stripped on cloud hosts.
            return 100
    return label.rank


@dataclass(frozen=True)
class CentralModeSettings:
    """Resolved client settings for connecting to an authoritative Central Omnibus server."""

    url: str
    cache_dir: Path
    machine_id: str
    ca_file: str = ""
    allow_insecure_http: bool = False
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_scope: str = DEFAULT_SCOPE
    home: Path | None = None

    def __post_init__(self) -> None:
        if self.allow_insecure_http:
            _assert_insecure_http_loopback_only(self.url, self.allow_insecure_http)

    def ssl_context(self) -> ssl.SSLContext | None:
        return ssl.create_default_context(cafile=self.ca_file) if self.ca_file else None

    def oidc_config(self) -> Any:
        if not self.oidc_issuer or not self.oidc_client_id:
            return None
        from omnibus_engine.workflows.oidc_login import OIDCClientConfig

        return OIDCClientConfig(
            issuer=self.oidc_issuer,
            client_id=self.oidc_client_id,
            scope=self.oidc_scope or DEFAULT_SCOPE,
            allow_insecure_http=self.allow_insecure_http,
            ssl_context=self.ssl_context(),
        )


def _default_machine_id(env: Mapping[str, str]) -> str:
    return str(env.get("COMPUTERNAME") or env.get("HOSTNAME") or "workstation").strip() or "workstation"


def _is_truthy(val: Any) -> bool:
    return str(val or "").strip().lower() in {"1", "true", "yes", "on"}


def load_central_mode_settings(
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> CentralModeSettings | None:
    """Resolve active Central Mode settings from env vars and ``<OMNIBUS_HOME>/config.json``."""
    src = os.environ if env is None else env
    env_url = str(src.get("OMNIBUS_CENTRAL_URL") or "").strip()
    if env_url.lower() == "local":
        return None
    try:
        eff_home = Path(home) if home is not None else omnibus_home()
    except ValueError:
        if not env_url:
            return None
        eff_home = Path.home() / ".omnibus"

    cfg_doc = read_json_safe(eff_home / "config.json", {})
    cfg_doc = cfg_doc if isinstance(cfg_doc, dict) else {}
    central_block = cfg_doc.get("central") if isinstance(cfg_doc.get("central"), dict) else {}

    url = env_url or str(central_block.get("url") or cfg_doc.get("central_url") or "").strip()
    mode = str(cfg_doc.get("mode") or "").strip().lower()
    if not url or (not env_url and mode == "local"):
        return None

    cache_raw = str(
        src.get("OMNIBUS_CENTRAL_CACHE_DIR")
        or central_block.get("cache_dir")
        or (eff_home / "central-cache")
    ).strip()
    ca_file = str(src.get("OMNIBUS_CENTRAL_CA_FILE") or central_block.get("ca_file") or "").strip()
    allow_http = _is_truthy(src.get("OMNIBUS_CENTRAL_ALLOW_INSECURE_HTTP")) or bool(
        central_block.get("allow_insecure_http", False)
    )
    oidc_issuer = str(central_block.get("oidc_issuer") or "").strip()
    oidc_client_id = str(central_block.get("oidc_client_id") or "").strip()
    oidc_scope = str(central_block.get("oidc_scope") or DEFAULT_SCOPE).strip()
    machine_id = str(central_block.get("machine_id") or _default_machine_id(src)).strip()

    return CentralModeSettings(
        url=url.rstrip("/"),
        cache_dir=Path(cache_raw),
        machine_id=machine_id,
        ca_file=ca_file,
        allow_insecure_http=allow_http,
        oidc_issuer=oidc_issuer,
        oidc_client_id=oidc_client_id,
        oidc_scope=oidc_scope,
        home=eff_home,
    )


def resolve_local_cache_key(cfg: CentralModeSettings | None = None, *, env: Mapping[str, str] | None = None) -> bytes:
    """Resolve the 32-byte client AEAD cache key from env or ``<OMNIBUS_HOME>/local.key``."""
    src = os.environ if env is None else env
    raw_hex = str(src.get(LOCAL_CACHE_KEY_ENV) or src.get("BRAIN_LOCAL_CACHE_KEY") or "").strip()
    if raw_hex:
        key = bytes.fromhex(raw_hex)
        if len(key) < 32:
            raise ValueError("Local cache key must be at least 32 bytes (64 hex chars).")
        return key
    eff_home = ensure_private_dir(cfg.home if (cfg and cfg.home is not None) else omnibus_home())
    key = load_local_key(home=eff_home, create=True)
    if key is None:
        raise RuntimeError("Failed to load or create local keystore key.")
    return key


def fetch_central_public_config(
    central_url: str,
    *,
    ca_file: str = "",
    allow_insecure_http: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Fetch public OIDC client discovery settings from ``<central_url>/api/v1/config``."""
    from omnibus_engine.api.central_sync import build_no_redirect_opener, require_secure_url

    if allow_insecure_http:
        _assert_insecure_http_loopback_only(central_url, allow_insecure_http)
    base = require_secure_url(central_url, allow_insecure_http).rstrip("/")
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
    req = Request(f"{base}/api/v1/config", headers={"Accept": "application/json"})
    opener = build_no_redirect_opener(ctx)
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310
        doc = json.loads(resp.read().decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Central /api/v1/config did not return a JSON object.")
    return doc


def resolve_id_token(
    cfg: CentralModeSettings,
    *,
    env: Mapping[str, str] | None = None,
    allow_interactive_auto_login: bool = True,
) -> str:
    """Resolve a fresh OIDC ID token from env, file, encrypted session (with silent refresh), or auto-login."""
    from omnibus_engine.workflows.oidc_login import interactive_login, session_id_token

    src = os.environ if env is None else env
    token_file = str(src.get("OMNIBUS_OIDC_TOKEN_FILE") or src.get("BRAIN_OIDC_TOKEN_FILE") or "").strip()
    if token_file and Path(token_file).is_file():
        tok = Path(token_file).read_text(encoding="utf-8").strip()
        if tok:
            return tok
    for env_name in (DEFAULT_TOKEN_ENV, "BRAIN_OIDC_TOKEN", "OMNIBUS_CENTRAL_TOKEN"):
        tok = str(src.get(env_name) or "").strip()
        if tok:
            return tok

    oidc_cfg = cfg.oidc_config()
    eff_home = cfg.home or omnibus_home()
    if oidc_cfg is not None:
        key = resolve_local_cache_key(cfg, env=src)
        tok = session_id_token(eff_home, key, oidc_cfg, min_validity=5.0)
        if tok:
            return tok
        if allow_interactive_auto_login and _is_truthy(src.get("OMNIBUS_AUTO_LOGIN")):
            sess = interactive_login(
                oidc_cfg,
                eff_home,
                key,
                say=lambda m: print(m, file=sys.stderr),
                open_browser=False,
                login_hint=str(src.get("OMNIBUS_LOGIN_HINT") or "").strip(),
            )
            return str(sess["id_token"])
    return ""


def _build_client(cfg: CentralModeSettings, *, token: str | None = None) -> Any:
    from omnibus_engine.api.central_sync import CentralSyncClient, CentralSyncError

    eff_tok = token if token is not None else resolve_id_token(cfg)
    if not eff_tok:
        raise CentralSyncError("Not authenticated for central mode. Run `omnibus login` first.", status=401)
    return CentralSyncClient(
        cfg.url,
        eff_tok,
        ssl_context=cfg.ssl_context(),
        allow_insecure_http=cfg.allow_insecure_http,
    )


def load_central_graph_view(
    cfg: CentralModeSettings,
    *,
    include_live: bool = True,
    is_cloud_host: bool = False,
) -> dict[str, Any]:
    """Load AEAD-encrypted local cache and optionally overlay live stream-only enclave nodes in memory."""
    from omnibus_engine.api.central_sync import (
        CentralSyncError,
        load_aead_local_cache,
        purge_aead_local_cache,
        split_central_slice,
    )

    key = resolve_local_cache_key(cfg)
    cached = load_aead_local_cache(cfg.cache_dir, key)
    nodes: dict[str, dict[str, Any]] = {}
    stripped_ids: set[str] = set()
    for nid, attrs in (cached.get("nodes") or {}).items():
        if isinstance(attrs, dict):
            entry = dict(attrs)
            entry["id"] = str(nid)
            if is_cloud_host and _resolve_item_rank_fail_closed(entry) >= _CLOUD_ENCLAVE_MIN_RANK:
                stripped_ids.add(str(nid))
                continue
            nodes[str(nid)] = entry
    edges: list[dict[str, Any]] = []
    for edge in cached.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if is_cloud_host:
            src = str(edge.get("source") or edge.get("from") or "")
            dst = str(edge.get("target") or edge.get("to") or "")
            if (
                src in stripped_ids
                or dst in stripped_ids
                or _resolve_item_rank_fail_closed(edge) >= _CLOUD_ENCLAVE_MIN_RANK
            ):
                continue
        edges.append(dict(edge))

    stream_only_included = False
    if include_live and not is_cloud_host:
        tok = resolve_id_token(cfg)
        if tok:
            client = _build_client(cfg, token=tok)
            try:
                lease = client.request_lease(machine_id=cfg.machine_id)
                live_slice = client.fetch_slice(lease)
            except CentralSyncError as exc:
                if exc.status in (401, 403):
                    purge_aead_local_cache(cfg.cache_dir)
                raise
            _, stream_only = split_central_slice(live_slice)
            for nid, attrs in (stream_only.get("nodes") or {}).items():
                if isinstance(attrs, dict):
                    entry = dict(attrs)
                    entry["id"] = str(nid)
                    nodes[str(nid)] = entry
            for edge in stream_only.get("edges") or []:
                if isinstance(edge, dict) and edge not in edges:
                    edges.append(dict(edge))
            stream_only_included = True

    return {
        "nodes": nodes,
        "edges": edges,
        "shared_source": "central",
        "stream_only_included": stream_only_included,
    }


def _resync_after_write(cfg: CentralModeSettings, client: Any) -> None:
    from omnibus_engine.api.central_sync import sync_aead_local_cache

    key = resolve_local_cache_key(cfg)
    sync_aead_local_cache(client, cfg.cache_dir, key, machine_id=cfg.machine_id)


def central_upsert_node(
    cfg: CentralModeSettings,
    *,
    node_id: str,
    tier: str,
    attrs: dict[str, Any],
    classification: SecurityLabel | None = None,
    edges: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    client = _build_client(cfg)
    lease = client.request_lease(machine_id=cfg.machine_id)
    body: dict[str, Any] = {"node_id": node_id, "tier": tier, "attrs": dict(attrs)}
    if classification is not None:
        body["classification"] = classification.to_dict()
    if edges:
        body["edges"] = list(edges)
    res = client.upsert_node(lease, body)
    _resync_after_write(cfg, client)
    return {"central": True, **res}


def central_add_edge(cfg: CentralModeSettings, *, source: str, target: str, relation: str) -> dict[str, Any]:
    client = _build_client(cfg)
    lease = client.request_lease(machine_id=cfg.machine_id)
    res = client.add_edge(lease, {"source": source, "target": target, "relation": relation})
    _resync_after_write(cfg, client)
    return {"central": True, **res}


def central_remove_node(cfg: CentralModeSettings, *, node_id: str) -> dict[str, Any]:
    client = _build_client(cfg)
    lease = client.request_lease(machine_id=cfg.machine_id)
    res = client.remove_node(lease, {"node_id": node_id})
    _resync_after_write(cfg, client)
    return {"central": True, **res}
