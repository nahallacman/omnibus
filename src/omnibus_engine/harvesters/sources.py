# SPDX-License-Identifier: Apache-2.0
"""Declarative multi-source registry, idempotent tier sync, and corpus byte tracking."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import os
from pathlib import Path
import re
import time
from typing import Any, Callable
from urllib.parse import urlparse

from omnibus_engine.harvesters.registry import (
    ConnectorEgressCapability,
    HarvestContext,
    HarvesterRegistry,
    HarvestResult,
    load_harvester_pipeline,
)
from omnibus_engine.kg.curator import VALID_TIERS, load_tier_graph, resolve_tier_graph_path
from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.mcp.metrics import MetricsLedger, resolve_metrics_path
from omnibus_engine.platform.keystore import omnibus_home
from omnibus_engine.platform.tier_storage import assert_external_kg_write_target
from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate
from omnibus_engine.security.harness_guard import GitAndEgressGuard
from omnibus_engine.security.path_and_dlp_guards import (
    is_junction_path_compat,
    redact_sensitive_text,
    reject_unc_or_device_path,
)
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

SOURCES_ENV = "OMNIBUS_SOURCES_FILE"
_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")
_TOKEN_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_ALLOWED_TOKEN_ENV_RE = re.compile(
    r"^(?:OMNIBUS_|DEMO_)?(?:GITLAB|GL|K8S|KUBERNETES|HARBOR|BACKSTAGE|PROMETHEUS)_[A-Z0-9_]*(?:TOKEN|PAT|TOK|API_KEY)$"
)
_FORBIDDEN_TOKEN_ENV_EXACT = frozenset({
    "HOME", "PATH", "USER", "USERNAME", "USERPROFILE", "DATABASE_URL", "REDIS_URL",
    "SECRET_KEY", "PRIVATE_KEY", "OMNIBUS_API_TOKEN", "OMNIBUS_LIVE_API_TOKEN",
    "OMNIBUS_JWT_SECRET", "OMNIBUS_DATABASE_URL", "OMNIBUS_STORE_DSN",
    "OMNIBUS_MASTER_KEY", "OMNIBUS_LEASE_KEY",
})
_FORBIDDEN_TOKEN_ENV_PREFIXES: tuple[str, ...] = (
    "AWS_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "GOOGLE_", "AZURE_", "GCP_",
    "GITHUB_", "GH_", "STRIPE_", "NPM_", "PYPI_", "HF_", "HUGGINGFACE_", "SLACK_",
    "DATABASE_", "POSTGRES_", "PG_", "PGPASSWORD", "REDIS_", "SSH_", "VAULT_",
    "DOCKER_", "CLOUDFLARE_", "KUBECONFIG", "OMNIBUS_CENTRAL_", "OMNIBUS_OIDC_",
)
_FORBIDDEN_SECRET_KEYS = frozenset({
    "token", "password", "passwd", "secret", "api_key", "apikey", "private_key",
    "private_key_pem", "bearer", "client_secret", "gitlab_token", "k8s_token",
    "harbor_token", "prometheus_token", "backstage_token", "access_token",
    "refresh_token", "authorization", "ssh_key", "cookie", "x-api-key", "x_api_key",
    "private-token", "private_token", "basic_auth",
})
_SOURCE_TYPE_TO_TOKEN_PROVIDER: dict[str, str] = {
    "gitlab_direct": "gitlab", "backstage_gitlab": "gitlab",
    "kubernetes_live": "kubernetes", "harbor_registry": "harbor",
    "backstage_catalog": "backstage", "prometheus_metrics": "prometheus",
}
_SOURCE_TYPE_TO_URL_KEYS: dict[str, tuple[str, ...]] = {
    "gitlab_direct": ("gitlab_url",), "backstage_gitlab": ("gitlab_url",),
    "kubernetes_live": ("k8s_api_server",), "harbor_registry": ("harbor_url",),
    "prometheus_metrics": ("prometheus_url",), "backstage_catalog": ("url", "base_url", "api_url"),
}
_SOURCE_TYPE_TO_TOKEN_ENV_PREFIXES: dict[str, tuple[str, ...]] = {
    "gitlab_direct": ("GITLAB_", "GL_", "OMNIBUS_GITLAB_", "OMNIBUS_GL_", "DEMO_GITLAB_", "DEMO_GL_"),
    "backstage_gitlab": ("GITLAB_", "GL_", "OMNIBUS_GITLAB_", "OMNIBUS_GL_", "DEMO_GITLAB_", "DEMO_GL_"),
    "kubernetes_live": ("K8S_", "KUBERNETES_", "OMNIBUS_K8S_", "OMNIBUS_KUBERNETES_", "DEMO_K8S_", "DEMO_KUBERNETES_"),
    "harbor_registry": ("HARBOR_", "OMNIBUS_HARBOR_", "DEMO_HARBOR_"),
    "prometheus_metrics": ("PROMETHEUS_", "OMNIBUS_PROMETHEUS_", "DEMO_PROMETHEUS_"),
    "backstage_catalog": ("BACKSTAGE_", "OMNIBUS_BACKSTAGE_", "DEMO_BACKSTAGE_"),
}
_CONNECTOR_URL_KEYS: tuple[str, ...] = (
    "gitlab_url", "k8s_api_server", "harbor_url", "prometheus_url", "api_url", "base_url", "url",
)
_SOURCE_PATH_KEYS: frozenset[str] = frozenset({
    "path", "vault", "vault_path", "obsidian_vault", "repo_path", "root", "docs_path", "workspace_root",
})
_GIT_LAYER_PATH_KEYS: tuple[str, ...] = ("company", "group", "personal", "project")


def resolve_sources_file(home: Path | None = None) -> Path:
    """Resolve the persistent per-workstation ``sources.json`` registry path."""
    env_path = os.environ.get(SOURCES_ENV, "").strip()
    if env_path:
        return Path(env_path)
    base = Path(home) if home is not None else omnibus_home()
    return base / "sources.json"


def _validate_token_env_name(raw_val: Any, dotted: str = "token_env", *, source_type: str = "") -> str:
    """Restrict ``token_env`` to strictly allowlisted, provider-pinned connector token env var names."""
    if raw_val is None:
        return ""
    if not isinstance(raw_val, str):
        raise ValueError(f"SOURCE_TOKEN_ENV_REJECTED: '{dotted}' must be a string environment variable name.")
    name = raw_val.strip()
    if not name:
        return ""
    # Require strict uppercase syntax, deny ambient/central/OIDC/reviewer vars, and enforce connector allowlist.
    if (
        not _TOKEN_ENV_RE.fullmatch(name)
        or name in _FORBIDDEN_TOKEN_ENV_EXACT
        or name.startswith(_FORBIDDEN_TOKEN_ENV_PREFIXES)
        or "_REVIEWER_" in name
        or name.startswith("REVIEWER_")
        or name.endswith("_REVIEWER")
        or not _ALLOWED_TOKEN_ENV_RE.fullmatch(name)
    ):
        raise ValueError(
            f"SOURCE_TOKEN_ENV_REJECTED: '{name}' in '{dotted}' is not an allowed connector token env var name "
            "(use OMNIBUS_<PROVIDER>_TOKEN or explicit provider tokens like GITLAB_TOKEN / K8S_TOKEN)."
        )
    stype_norm = str(source_type or "").strip().lower()
    allowed_prefixes = _SOURCE_TYPE_TO_TOKEN_ENV_PREFIXES.get(stype_norm)
    if allowed_prefixes and not name.startswith(allowed_prefixes):
        raise ValueError(
            f"SOURCE_TOKEN_ENV_REJECTED: '{name}' in '{dotted}' is not allowed for source type '{stype_norm}' "
            f"(expected prefix in {allowed_prefixes})."
        )
    return name


def _present_connector_url_keys(cfg: dict[str, Any]) -> list[str]:
    """Return all connector URL keys in ``cfg`` that carry a non-empty value."""
    present: list[str] = []
    for key in _CONNECTOR_URL_KEYS:
        raw = cfg.get(key)
        # Count both non-empty strings and any truthy non-string decoy values on URL keys.
        if (isinstance(raw, str) and raw.strip()) or (raw is not None and not isinstance(raw, str) and bool(raw)):
            present.append(key)
    return present


def _assert_single_connector_url_key(cfg: dict[str, Any]) -> list[str]:
    """Fail closed if more than one connector URL key is populated (prevents decoy-URL egress bypass)."""
    present = _present_connector_url_keys(cfg)
    if len(present) > 1:
        raise PermissionError(
            f"SOURCE_AMBIGUOUS_URL_KEYS: Multiple connector URL keys set ({', '.join(present)}); "
            "specify only the single expected URL key for this source."
        )
    return present


def _validate_source_config_no_secrets(config: Any, prefix: str = "", *, source_type: str = "") -> None:
    """Fail closed if a source config embeds raw credentials, decoy URL keys, DLP tokens, or unsafe token_env."""
    if isinstance(config, dict):
        _assert_single_connector_url_key(config)
        for key, val in config.items():
            low = str(key).strip().lower()
            dotted = f"{prefix}.{key}" if prefix else str(key)
            # Allow *_env indirection keys while blocking literal secret/token fields in sources.json.
            if low in _FORBIDDEN_SECRET_KEYS and not low.endswith("_env"):
                raise ValueError(
                    f"SOURCE_SECRET_REJECTED: Do not store raw credentials in '{dotted}'; "
                    "use a 'token_env' environment variable reference instead."
                )
            if low == "token_env" or low.endswith("_token_env"):
                _validate_token_env_name(val, dotted=dotted, source_type=source_type)
                continue
            _validate_source_config_no_secrets(val, prefix=dotted, source_type=source_type)
    elif isinstance(config, (list, tuple)):
        for idx, item in enumerate(config):
            _validate_source_config_no_secrets(item, prefix=f"{prefix}[{idx}]", source_type=source_type)
    elif isinstance(config, str):
        _, hits = redact_sensitive_text(config)
        if hits > 0:
            raise ValueError(
                f"SOURCE_SECRET_REJECTED: Embedded credential or secret token detected in '{prefix or 'config'}'; "
                "use a 'token_env' environment variable reference instead."
            )


def _normalize_source_id(raw_id: str) -> str:
    cleaned = str(raw_id or "").strip().lower()
    if not _SOURCE_ID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid source id '{raw_id}'. Use lowercase letters, digits, '.', '_', or '-'.")
    return cleaned


def list_harvester_types(registry: HarvesterRegistry | None = None) -> list[dict[str, Any]]:
    """List all built-in and entry-point extensible harvester plugin types."""
    reg = registry or load_harvester_pipeline(include_connectors=True, include_entry_points=True)
    items = reg.list_plugins()
    items.sort(key=lambda item: (0 if item.get("stage") == "core" else 1, str(item.get("plugin_id") or "")))
    return items


def load_sources_registry(*, home: Path | None = None) -> dict[str, Any]:
    """Load the workstation multi-source registry document."""
    path = resolve_sources_file(home=home)
    raw = read_json_safe(path, None)
    if not isinstance(raw, dict):
        return {"schema_version": "2.0.0", "path": str(path), "sources": []}
    sources = [dict(s) for s in (raw.get("sources") or []) if isinstance(s, dict) and s.get("id")]
    return {
        "schema_version": str(raw.get("schema_version") or "2.0.0"),
        "path": str(path),
        "updated_at": str(raw.get("updated_at") or ""),
        "sources": sources,
    }


def _save_sources_registry(sources: list[dict[str, Any]], *, home: Path | None = None) -> Path:
    path = resolve_sources_file(home=home)
    payload = {
        "schema_version": "2.0.0",
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": sorted(sources, key=lambda item: str(item.get("id") or "")),
    }
    write_json_atomic(path, payload)
    return path


def register_source(
    *,
    source_id: str,
    source_type: str,
    config: dict[str, Any] | None = None,
    tier: str | None = None,
    enabled: bool = True,
    home: Path | None = None,
    registry: HarvesterRegistry | None = None,
) -> dict[str, Any]:
    """Register or update an extensible data source in ``sources.json`` (no plaintext secrets)."""
    sid = _normalize_source_id(source_id)
    stype = str(source_type or "").strip().lower()
    reg = registry or load_harvester_pipeline(include_connectors=True, include_entry_points=True)
    known = {item["plugin_id"]: item for item in reg.list_plugins()}
    if stype not in known:
        raise ValueError(f"Unknown harvester type '{source_type}'. Registered types: {sorted(known.keys())}.")

    cfg = dict(config or {})
    _validate_source_config_no_secrets(cfg, source_type=stype)

    default_tier = str(known[stype].get("default_tier") or "company")
    eff_tier = "personal" if stype == "obsidian_vault" else str(tier or default_tier).strip().lower()
    if eff_tier not in VALID_TIERS:
        raise ValueError(f"Unsupported tier '{eff_tier}'. Expected one of {VALID_TIERS}.")

    doc = load_sources_registry(home=home)
    sources = list(doc["sources"])
    existing = next((s for s in sources if str(s.get("id")) == sid), None)
    entry: dict[str, Any] = {
        "id": sid,
        "type": stype,
        "tier": eff_tier,
        "stage": str(known[stype].get("stage") or "core"),
        "requires_auth": bool(known[stype].get("requires_auth", False)),
        "enabled": bool(enabled),
        "config": cfg,
        "last_sync_at": str((existing or {}).get("last_sync_at") or ""),
        "last_status": str((existing or {}).get("last_status") or "pending"),
        "last_stats": dict((existing or {}).get("last_stats") or {}),
    }
    updated = [s for s in sources if str(s.get("id")) != sid]
    updated.append(entry)
    path = _save_sources_registry(updated, home=home)
    return {"ok": True, "action": "updated" if existing else "registered", "path": str(path), "source": entry}


def remove_source(source_id: str, *, home: Path | None = None) -> dict[str, Any]:
    """Remove a registered source from ``sources.json``."""
    sid = _normalize_source_id(source_id)
    doc = load_sources_registry(home=home)
    before = len(doc["sources"])
    remaining = [s for s in doc["sources"] if str(s.get("id")) != sid]
    path = _save_sources_registry(remaining, home=home)
    return {"ok": True, "removed": len(remaining) < before, "id": sid, "path": str(path)}


def merge_source_result_into_tiers(
    source_id: str,
    result: HarvestResult,
    *,
    source_type: str,
    default_tier: str = "company",
    home: Path | None = None,
) -> dict[str, Any]:
    """Idempotently merge a source's harvested nodes/edges into external tier KG files."""
    by_tier_nodes: dict[str, list[dict[str, Any]]] = {}
    by_tier_edges: dict[str, list[dict[str, Any]]] = {}

    for raw_node in result.nodes:
        if not isinstance(raw_node, dict) or not raw_node.get("id"):
            continue
        node = dict(raw_node)
        raw_tier = "personal" if source_type == "obsidian_vault" else str(node.get("tier") or default_tier).strip().lower()
        target_tier = raw_tier if raw_tier in VALID_TIERS else "personal"
        node["tier"] = target_tier
        node.setdefault("provenance_tier", target_tier)
        meta = dict(node.get("metadata") or {}) if isinstance(node.get("metadata"), dict) else {}
        meta["source_id"] = source_id
        meta.setdefault("source_type", source_type)
        node["metadata"] = meta
        by_tier_nodes.setdefault(target_tier, []).append(node)

    for raw_edge in result.edges:
        if not isinstance(raw_edge, dict):
            continue
        edge = dict(raw_edge)
        raw_tier = "personal" if source_type == "obsidian_vault" else str(edge.get("tier") or default_tier).strip().lower()
        target_tier = raw_tier if raw_tier in VALID_TIERS else "personal"
        edge["tier"] = target_tier
        meta = dict(edge.get("metadata") or {}) if isinstance(edge.get("metadata"), dict) else {}
        meta["source_id"] = source_id
        edge["metadata"] = meta
        by_tier_edges.setdefault(target_tier, []).append(edge)

    touched_tiers = sorted(set(by_tier_nodes.keys()) | set(by_tier_edges.keys()))
    receipts: dict[str, Any] = {}
    for tier in touched_tiers:
        kg_path = resolve_tier_graph_path(tier, home=home)
        assert_external_kg_write_target(kg_path)
        doc = load_tier_graph(tier, explicit_path=kg_path, home=home)
        kept_nodes = [
            n
            for n in doc.get("nodes", [])
            if isinstance(n, dict) and str((n.get("metadata") or {}).get("source_id") or "") != source_id
        ]
        kept_nodes.extend(by_tier_nodes.get(tier, []))
        kept_edges = [
            e
            for e in doc.get("edges", [])
            if isinstance(e, dict) and str((e.get("metadata") or {}).get("source_id") or "") != source_id
        ]
        kept_edges.extend(by_tier_edges.get(tier, []))
        doc["nodes"] = sorted(kept_nodes, key=lambda item: str(item.get("id") or ""))
        doc["edges"] = kept_edges
        enforce_graph_boundary_gate(doc, target_tier=tier)
        doc["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc["graph_revision"] = compute_graph_revision(doc["nodes"], doc["edges"])
        write_json_atomic(kg_path, doc)
        receipts[tier] = {
            "path": str(kg_path),
            "nodes_written": len(by_tier_nodes.get(tier, [])),
            "edges_written": len(by_tier_edges.get(tier, [])),
            "graph_revision": doc["graph_revision"],
        }
    return receipts


def _is_loopback_host(host: str) -> bool:
    low = host.strip().lower().strip("[]").rstrip(".")
    if low in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return bool(ipaddress.ip_address(low).is_loopback)
    except ValueError:
        return False


def _validate_token_egress_target(cfg: dict[str, Any], token_env: str, *, source_type: str = "") -> tuple[str, str]:
    """Validate unambiguous provider URL and return ``(approved_host, target_url)``."""
    _assert_single_connector_url_key(cfg)
    stype_norm = str(source_type or "").strip().lower()
    expected_keys = _SOURCE_TYPE_TO_URL_KEYS.get(stype_norm, _CONNECTOR_URL_KEYS)
    target_url = ""
    for key in expected_keys:
        raw = cfg.get(key)
        if isinstance(raw, str) and raw.strip():
            target_url = raw.strip()
            break
    if not target_url:
        raise PermissionError(
            f"SOURCE_EGRESS_NOT_ALLOWED: Cannot attach '{token_env}' without expected connector URL key "
            f"{list(expected_keys)}."
        )
    GitAndEgressGuard().validate_outbound_url(target_url)
    host = (urlparse(target_url).hostname or "").strip().lower().rstrip(".")
    if _is_loopback_host(host):
        return host, target_url
    allowed_raw = os.environ.get("OMNIBUS_ALLOWED_EGRESS_HOSTS", "")
    allowed_hosts = {h.strip().lower().rstrip(".") for h in allowed_raw.split(",") if h.strip()}
    if host not in allowed_hosts:
        raise PermissionError(
            f"SOURCE_EGRESS_NOT_ALLOWED: Refused to attach '{token_env}' to unapproved host '{host}'; "
            "add the host to OMNIBUS_ALLOWED_EGRESS_HOSTS or use a loopback endpoint."
        )
    return host, target_url


def _assert_token_egress_allowed(cfg: dict[str, Any], token_env: str, *, source_type: str = "") -> str:
    """Require unambiguous provider URL and loopback or OMNIBUS_ALLOWED_EGRESS_HOSTS before binding a token."""
    host, _ = _validate_token_egress_target(cfg, token_env, source_type=source_type)
    return host


def _validate_single_source_path(raw_val: Any, key: str) -> None:
    """Reject UNC, Windows device, NUL, symlink, and NTFS junction paths before any filesystem call."""
    if raw_val is None:
        return
    if isinstance(raw_val, (list, tuple)):
        for idx, item in enumerate(raw_val):
            _validate_single_source_path(item, f"{key}[{idx}]")
        return
    if not isinstance(raw_val, (str, Path)):
        return
    p_str = str(raw_val).strip()
    if not p_str:
        return
    reject_unc_or_device_path(p_str)
    cand = Path(p_str)
    if cand.is_symlink() or is_junction_path_compat(cand):
        raise ValueError(f"SOURCE_PATH_REJECTED: Refused symlink or junction path in '{key}': {p_str}")


def _validate_source_paths(scfg: dict[str, Any], *, source_type: str = "") -> None:
    """Validate all local filesystem path keys in a source config before plugin harvest or Path.is_dir()."""
    for key in _SOURCE_PATH_KEYS:
        if key in scfg:
            _validate_single_source_path(scfg.get(key), key)
    if str(source_type or "").strip().lower() == "git_layers":
        for layer_key in _GIT_LAYER_PATH_KEYS:
            if layer_key in scfg:
                _validate_single_source_path(scfg.get(layer_key), layer_key)
        explicit_layers = scfg.get("layers")
        if isinstance(explicit_layers, dict):
            for layer_key, layer_val in explicit_layers.items():
                _validate_single_source_path(layer_val, f"layers.{layer_key}")


def _resolve_egress_capability(
    cfg: dict[str, Any],
    explicit: dict[str, str] | None,
    *,
    source_type: str = "",
) -> tuple[dict[str, str], str, ConnectorEgressCapability | None]:
    """Resolve single-provider token, approved host, and immutable ``ConnectorEgressCapability``."""
    stype_norm = str(source_type or "").strip().lower()
    provider = _SOURCE_TYPE_TO_TOKEN_PROVIDER.get(stype_norm, stype_norm)
    if provider:
        tokens: dict[str, str] = {}
        # Bind only the caller-supplied delegated token matching this source's single provider.
        if explicit and provider in explicit and str(explicit[provider]).strip():
            tokens[provider] = str(explicit[provider]).strip()
    else:
        tokens = dict(explicit or {})

    token_env = _validate_token_env_name(cfg.get("token_env"), dotted="token_env", source_type=stype_norm)
    approved_host = ""
    target_url = ""
    if token_env:
        env_val = os.environ.get(token_env, "").strip()
        if env_val:
            approved_host, target_url = _validate_token_egress_target(cfg, token_env, source_type=stype_norm)
            target_provider = provider or "default"
            # Bind resolved token exclusively to the matching connector provider (never broadcast).
            tokens.setdefault(target_provider, env_val)

    # Validate egress host for caller-supplied delegated_tokens whenever any token is bound.
    if tokens and not approved_host:
        approved_host, target_url = _validate_token_egress_target(
            cfg,
            token_env or f"delegated:{provider or 'default'}",
            source_type=stype_norm,
        )

    capability: ConnectorEgressCapability | None = None
    # Mint an immutable egress capability whenever a provider token and approved host are bound.
    if approved_host and tokens and provider:
        capability = ConnectorEgressCapability(
            provider=provider,
            approved_host=approved_host,
            base_url=target_url,
            token=tokens.get(provider, ""),
        )
    return tokens, approved_host, capability


def _resolve_tokens_and_egress_host(
    cfg: dict[str, Any],
    explicit: dict[str, str] | None,
    *,
    source_type: str = "",
) -> tuple[dict[str, str], str]:
    """Resolve single-provider token and return ``(tokens, approved_egress_host)`` after strict egress validation."""
    tokens, approved_host, _ = _resolve_egress_capability(cfg, explicit, source_type=source_type)
    return tokens, approved_host


def _resolve_delegated_tokens(
    cfg: dict[str, Any],
    explicit: dict[str, str] | None,
    *,
    source_type: str = "",
) -> dict[str, str]:
    """Resolve and bind a connector token strictly to the single provider matching ``source_type``."""
    tokens, _ = _resolve_tokens_and_egress_host(cfg, explicit, source_type=source_type)
    return tokens


def sync_sources(
    *,
    source_id: str | None = None,
    home: Path | None = None,
    data_dir: Path | str | None = None,
    registry: HarvesterRegistry | None = None,
    delegated_tokens: dict[str, str] | None = None,
    http_fetcher: Callable[[str, dict[str, str]], tuple[int, bytes]] | None = None,
) -> dict[str, Any]:
    """Run deterministic Zero-AI harvest across one or all enabled sources and persist into tiers."""
    started_all = time.perf_counter()
    reg = registry or load_harvester_pipeline(include_connectors=True, include_entry_points=True)
    doc = load_sources_registry(home=home)
    sources = list(doc["sources"])

    target_id = _normalize_source_id(source_id) if source_id else None
    selected = [
        s for s in sources
        if (target_id is None and bool(s.get("enabled", True))) or (target_id is not None and str(s.get("id")) == target_id)
    ]
    if target_id is not None and not selected:
        raise KeyError(f"Source '{source_id}' is not registered in {doc['path']}.")

    ledger = MetricsLedger(resolve_metrics_path(data_dir if data_dir is not None else (Path(home) / "data" if home else None)))
    results_out: list[dict[str, Any]] = []
    updated_by_id = {str(s["id"]): dict(s) for s in sources}

    for src in selected:
        sid = str(src["id"])
        stype = str(src["type"])
        stier = str(src.get("tier") or "company")
        scfg = dict(src.get("config") or {})
        t0 = time.perf_counter()

        plugin = reg.get(stype)
        if plugin is None:
            results_out.append({"id": sid, "type": stype, "status": "error", "warnings": [f"Plugin '{stype}' not loaded."]})
            continue

        options = dict(scfg)
        options.pop("_approved_egress_host", None)
        options["source_id"] = sid
        options["tier"] = stier
        if home is not None:
            options["home"] = home
        tier_receipts: dict[str, Any] = {}
        try:
            _validate_source_config_no_secrets(scfg, source_type=stype)
            _validate_source_paths(scfg, source_type=stype)
            bound_tokens, approved_host, capability = _resolve_egress_capability(
                scfg, delegated_tokens, source_type=stype
            )
            if approved_host:
                options["_approved_egress_host"] = approved_host
            ws_root = Path(str(scfg["path"])) if stype in {"workspace_ast", "backstage_catalog"} and scfg.get("path") else None
            ctx = HarvestContext(
                workspace_root=ws_root,
                delegated_tokens=bound_tokens,
                options=options,
                http_fetcher=http_fetcher,
                egress_capability=capability,
            )
            res = plugin.harvest(ctx)
            # Keep tier merge inside per-source isolation so one poisoned source never aborts subsequent sources.
            if res.status == "ok" and (res.nodes or res.edges):
                tier_receipts = merge_source_result_into_tiers(
                    sid,
                    res,
                    source_type=stype,
                    default_tier=stier,
                    home=home,
                )
        except Exception as exc:  # noqa: BLE001
            tier_receipts = {}
            safe_err, _ = redact_sensitive_text(str(exc))
            res = HarvestResult(plugin_id=stype, status="error", warnings=[safe_err])

        raw_stats = dict((res.metadata or {}).get("stats") or {})
        files_scanned = int(raw_stats.get("files_scanned", len(res.nodes)) or 0)
        bytes_scanned = int(raw_stats.get("source_bytes_scanned", 0) or 0)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        stats_summary = {
            "nodes": len(res.nodes),
            "edges": len(res.edges),
            "files_scanned": files_scanned,
            "source_bytes_scanned": bytes_scanned,
            "latency_ms": elapsed_ms,
        }
        entry = updated_by_id[sid]
        entry["last_sync_at"] = now_iso
        entry["last_status"] = res.status
        entry["last_stats"] = stats_summary

        ledger.record(
            "source_sync",
            source_id=sid,
            source_type=stype,
            tier=stier,
            status=res.status,
            nodes_indexed=len(res.nodes),
            edges_indexed=len(res.edges),
            files_scanned=files_scanned,
            source_bytes_scanned=bytes_scanned,
            latency_ms=elapsed_ms,
        )
        results_out.append({
            "id": sid,
            "type": stype,
            "tier": stier,
            "status": res.status,
            "stats": stats_summary,
            "tiers": tier_receipts,
            "warnings": list(res.warnings),
        })

    _save_sources_registry(list(updated_by_id.values()), home=home)
    corpus = summarize_indexed_corpus(home=home)
    return {
        "ok": all(r["status"] in {"ok", "auth_required"} for r in results_out),
        "synced_count": len(results_out),
        "elapsed_ms": round((time.perf_counter() - started_all) * 1000.0, 2),
        "results": results_out,
        "corpus": corpus,
    }


def summarize_indexed_corpus(*, home: Path | None = None) -> dict[str, Any]:
    """Summarize total files and raw corpus bytes indexed across all registered sources."""
    doc = load_sources_registry(home=home)
    sources = doc["sources"]
    total_files = 0
    total_bytes = 0
    total_nodes = 0
    synced = 0
    types_active: set[str] = set()
    for src in sources:
        if not bool(src.get("enabled", True)):
            continue
        st = src.get("last_stats") if isinstance(src.get("last_stats"), dict) else {}
        if src.get("last_status") == "ok":
            synced += 1
            types_active.add(str(src.get("type") or ""))
        total_files += int(st.get("files_scanned", 0) or 0)
        total_bytes += int(st.get("source_bytes_scanned", 0) or 0)
        total_nodes += int(st.get("nodes", 0) or 0)
    return {
        "sources_file": doc["path"],
        "sources_registered": len(sources),
        "sources_synced": synced,
        "types_active": sorted(t for t in types_active if t),
        "files_indexed": total_files,
        "corpus_bytes_indexed": total_bytes,
        "estimated_corpus_tokens": total_bytes // 4,
        "nodes_indexed": total_nodes,
    }
