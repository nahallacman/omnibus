# SPDX-License-Identifier: Apache-2.0
"""Ordered local-first GPU/NPU endpoint resolution, cooldown health cache, and SSRF-safe failover."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.error import URLError
from urllib.parse import urlsplit

ALLOWED_PRIVATE_LLM_HOSTS_ENV = "OMNIBUS_ALLOWED_PRIVATE_LLM_HOSTS"
DEFAULT_LOCAL_LLM_URL_ENV = "OMNIBUS_LOCAL_LLM_URL"
DEFAULT_LOCAL_LLM_MODEL_ENV = "OMNIBUS_LOCAL_LLM_MODEL"
LOCAL_LLM_TOKEN_ENV_VAR = "OMNIBUS_LOCAL_LLM_TOKEN_ENV"
LOCAL_LLM_CA_FILE_ENV = "OMNIBUS_LOCAL_LLM_CA_FILE"
FALLBACK_LLM_URLS_ENV = "OMNIBUS_LOCAL_LLM_FALLBACK_URLS"
FALLBACK_LLM_MODELS_ENV = "OMNIBUS_LOCAL_LLM_FALLBACK_MODELS"
FALLBACK_LLM_TOKEN_ENVS_ENV = "OMNIBUS_LOCAL_LLM_FALLBACK_TOKEN_ENVS"
PREFER_LOOPBACK_LLM_ENV = "OMNIBUS_LOCAL_LLM_PREFER_LOOPBACK"
LOOPBACK_LLM_MODEL_ENV = "OMNIBUS_LOCAL_LLM_LOOPBACK_MODEL"

DEFAULT_LOCAL_LLM_URL = "http://127.0.0.1:11434"
DEFAULT_COOLDOWN_SECONDS = 30.0
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_TRANSIENT_FAILOVER_ERRORS = (URLError, OSError, TimeoutError, ValueError, TypeError, KeyError, IndexError)


@dataclass(frozen=True)
class LocalLlmEndpoint:
    """Validated local or private-cluster LLM inference endpoint descriptor."""

    url: str
    model: str
    token_env: str = ""
    is_loopback: bool = False


def _is_truthy(raw: str | None) -> bool:
    return str(raw or "").strip().lower() in _TRUTHY_VALUES


def _norm_url(url: str) -> str:
    return str(url or "").strip().rstrip("/")


def is_loopback_llm_url(url: str) -> bool:
    """Return True iff ``url`` targets a loopback address."""
    host = (urlsplit(str(url or "").strip()).hostname or "").strip().lower()
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return bool(ipaddress.ip_address(host.strip("[]")).is_loopback)
    except ValueError:
        return False


def has_failover_config(
    local_llm_url: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when multi-endpoint failover or prefer-loopback ordering is configured."""
    source = os.environ if env is None else env
    raw_arg = str(local_llm_url or "").strip()
    env_url = str(source.get(DEFAULT_LOCAL_LLM_URL_ENV) or "").strip()
    env_fallbacks = str(source.get(FALLBACK_LLM_URLS_ENV) or "").strip()
    if any(part.strip() for part in env_fallbacks.split(",")):
        return True
    primary_source = env_url if (not raw_arg or raw_arg.lower() == "auto") else raw_arg
    if len([part.strip() for part in primary_source.split(",") if part.strip()]) > 1:
        return True
    # Only activate prefer-loopback when an explicit/env LLM endpoint or 'auto' mode is active.
    if _is_truthy(source.get(PREFER_LOOPBACK_LLM_ENV)) and (raw_arg.lower() == "auto" or bool(raw_arg) or bool(env_url)):
        return True
    return False


class LocalLlmHealthCache:
    """Thread-safe monotonic cooldown cache for transient local/private LLM outages."""

    def __init__(
        self,
        *,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._unhealthy_until: dict[str, float] = {}

    def mark_unhealthy(self, url: str) -> None:
        key = _norm_url(url)
        if self.cooldown_seconds <= 0.0 or not key:
            return
        with self._lock:
            self._unhealthy_until[key] = self._clock() + self.cooldown_seconds

    def mark_healthy(self, url: str) -> None:
        key = _norm_url(url)
        if key:
            with self._lock:
                self._unhealthy_until.pop(key, None)

    def is_healthy(self, url: str) -> bool:
        key = _norm_url(url)
        if not key:
            return False
        with self._lock:
            expiry = self._unhealthy_until.get(key)
            if expiry is None:
                return True
            if self._clock() >= expiry:
                self._unhealthy_until.pop(key, None)
                return True
            return False

    def select_candidates(self, endpoints: Sequence[LocalLlmEndpoint]) -> list[LocalLlmEndpoint]:
        """Return healthy endpoints in order, or probe the full ordered list if all are in cooldown."""
        if not endpoints:
            return []
        with self._lock:
            now = self._clock()
            expired = [key for key, expiry in self._unhealthy_until.items() if now >= expiry]
            for key in expired:
                self._unhealthy_until.pop(key, None)
            healthy = [ep for ep in endpoints if _norm_url(ep.url) not in self._unhealthy_until]
        return healthy if healthy else list(endpoints)

    def clear(self) -> None:
        with self._lock:
            self._unhealthy_until.clear()


_DEFAULT_HEALTH_CACHE = LocalLlmHealthCache()


def get_default_health_cache() -> LocalLlmHealthCache:
    """Return the process-wide default LLM endpoint health cache."""
    return _DEFAULT_HEALTH_CACHE


def reset_local_llm_health_cache() -> None:
    """Clear the process-wide default LLM endpoint health cache."""
    _DEFAULT_HEALTH_CACHE.clear()


def resolve_local_llm_endpoints(
    local_llm_url: str | None = None,
    local_llm_model: str | None = None,
    *,
    default_model: str = "phi4-mini:3.8b",
    env: Mapping[str, str] | None = None,
    validate_llm_url_fn: Callable[[str], str] | None = None,
) -> list[LocalLlmEndpoint]:
    """Resolve and validate ordered local/private LLM endpoints upfront (fail-closed on SSRF)."""
    source = os.environ if env is None else env
    raw_arg = str(local_llm_url or "").strip()
    env_url = str(source.get(DEFAULT_LOCAL_LLM_URL_ENV) or "").strip()
    env_fallbacks_raw = str(source.get(FALLBACK_LLM_URLS_ENV) or "").strip()

    if raw_arg.lower() == "auto":
        primary_source = env_url or DEFAULT_LOCAL_LLM_URL
        active = True
    elif raw_arg:
        primary_source = raw_arg
        active = True
    else:
        primary_source = env_url
        active = bool(env_url or env_fallbacks_raw)

    # Preserve zero-LLM behavior when unconfigured even if PREFER_LOOPBACK=1.
    if not active:
        return []

    explicit_model = str(local_llm_model or "").strip()
    eff_primary_model = explicit_model or str(source.get(DEFAULT_LOCAL_LLM_MODEL_ENV) or "").strip() or default_model
    eff_primary_token_env = str(source.get(LOCAL_LLM_TOKEN_ENV_VAR) or "").strip()
    eff_loopback_model = str(source.get(LOOPBACK_LLM_MODEL_ENV) or "").strip() or explicit_model or default_model

    raw_candidates: list[tuple[str, str, str]] = []
    for item in primary_source.split(","):
        cleaned = item.strip()
        if cleaned:
            raw_candidates.append((cleaned, eff_primary_model, eff_primary_token_env))

    fb_urls = [u.strip() for u in env_fallbacks_raw.split(",") if u.strip()]
    fb_models = [m.strip() for m in str(source.get(FALLBACK_LLM_MODELS_ENV) or "").split(",")]
    fb_tokens = [t.strip() for t in str(source.get(FALLBACK_LLM_TOKEN_ENVS_ENV) or "").split(",")]
    for idx, fb_url in enumerate(fb_urls):
        fb_model = (fb_models[idx] if idx < len(fb_models) else "") or eff_primary_model
        fb_token = fb_tokens[idx] if idx < len(fb_tokens) else ""
        raw_candidates.append((fb_url, fb_model, fb_token))

    if _is_truthy(source.get(PREFER_LOOPBACK_LLM_ENV)) and raw_candidates:
        if not is_loopback_llm_url(raw_candidates[0][0]):
            raw_candidates.insert(0, (DEFAULT_LOCAL_LLM_URL, eff_loopback_model, ""))

    if validate_llm_url_fn is None:
        from omnibus_engine.workflows.local_action_router import validate_loopback_llm_url

        def _validate(url: str) -> str:
            return validate_loopback_llm_url(url, env=source)
    else:
        _validate = validate_llm_url_fn

    resolved: list[LocalLlmEndpoint] = []
    seen_urls: set[str] = set()
    for raw_url, model_name, token_env in raw_candidates:
        safe_url = _validate(raw_url)
        if safe_url in seen_urls:
            continue
        seen_urls.add(safe_url)
        resolved.append(LocalLlmEndpoint(
            url=safe_url, model=model_name, token_env=token_env, is_loopback=is_loopback_llm_url(safe_url),
        ))
    return resolved


def _invoke_with_scoped_env(
    endpoint: LocalLlmEndpoint,
    prompt: str,
    timeout_sec: float,
    caller: Callable[[str, str, str, float], tuple[Any, int]],
    env: Mapping[str, str] | None,
) -> tuple[Any, int]:
    """Scope per-endpoint bearer token env var and optional env overrides cleanly around the call."""
    restore: dict[str, str | None] = {}

    def _set_temp(key: str, val: str | None) -> None:
        if key not in restore:
            restore[key] = os.environ.get(key)
        if val is None or val == "":
            os.environ.pop(key, None)
        else:
            os.environ[key] = val

    _set_temp(LOCAL_LLM_TOKEN_ENV_VAR, endpoint.token_env)
    if env is not None:
        if endpoint.token_env and endpoint.token_env in env:
            _set_temp(endpoint.token_env, env[endpoint.token_env])
        for env_key in (ALLOWED_PRIVATE_LLM_HOSTS_ENV, LOCAL_LLM_CA_FILE_ENV):
            if env_key in env:
                _set_temp(env_key, env[env_key])
    try:
        return caller(endpoint.url, endpoint.model, prompt, timeout_sec)
    finally:
        for key, prev in restore.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev


def call_local_llm_with_failover(
    endpoints: Sequence[LocalLlmEndpoint],
    prompt: str,
    *,
    timeout_sec: float = 8.0,
    caller_fn: Callable[[str, str, str, float], tuple[Any, int]] | None = None,
    health_cache: LocalLlmHealthCache | None = None,
    validate_llm_url_fn: Callable[[str], str] | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Any, int, LocalLlmEndpoint]:
    """Call ordered healthy endpoints, failing over on transient errors and aborting on PermissionError."""
    if not endpoints:
        raise ValueError("No local LLM endpoints configured.")

    if validate_llm_url_fn is None:
        from omnibus_engine.workflows.local_action_router import validate_loopback_llm_url

        source = os.environ if env is None else env

        def _validate(url: str) -> str:
            return validate_loopback_llm_url(url, env=source)
    else:
        _validate = validate_llm_url_fn

    if caller_fn is None:
        from omnibus_engine.workflows.local_action_router import _default_local_llm_call

        eff_caller: Callable[[str, str, str, float], tuple[Any, int]] = _default_local_llm_call
    else:
        eff_caller = caller_fn

    read_cache = health_cache if health_cache is not None else get_default_health_cache()
    # Keep the process-wide default cache clean when unit tests inject custom mock callbacks.
    mutate_cache = (health_cache is not None) or (caller_fn is None)
    candidates = read_cache.select_candidates(endpoints)

    last_exc: Exception | None = None
    for ep in candidates:
        safe_url = _validate(ep.url)
        safe_ep = LocalLlmEndpoint(url=safe_url, model=ep.model, token_env=ep.token_env, is_loopback=ep.is_loopback)
        try:
            res, toks = _invoke_with_scoped_env(safe_ep, prompt, timeout_sec, eff_caller, env)
        except PermissionError:
            raise
        except _TRANSIENT_FAILOVER_ERRORS as exc:
            last_exc = exc
            if mutate_cache:
                read_cache.mark_unhealthy(safe_url)
            continue
        if mutate_cache:
            read_cache.mark_healthy(safe_url)
        return res, toks, safe_ep

    assert last_exc is not None
    raise last_exc


def make_failover_llm_caller(
    endpoints: Sequence[LocalLlmEndpoint],
    *,
    base_caller: Callable[[str, str, str, float], tuple[Any, int]] | None = None,
    health_cache: LocalLlmHealthCache | None = None,
    validate_llm_url_fn: Callable[[str], str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Callable[[str, str, str, float], tuple[Any, int]]:
    """Build a standard 4-arg LLM caller that fails over across ``endpoints``."""

    def _failover_caller(_url: str, _model: str, prompt: str, timeout_sec: float = 8.0) -> tuple[Any, int]:
        res, toks, _chosen = call_local_llm_with_failover(
            endpoints, prompt, timeout_sec=timeout_sec, caller_fn=base_caller,
            health_cache=health_cache, validate_llm_url_fn=validate_llm_url_fn, env=env,
        )
        return res, toks

    _failover_caller._is_failover_caller = True  # type: ignore[attr-defined]
    return _failover_caller


__all__ = [
    "ALLOWED_PRIVATE_LLM_HOSTS_ENV", "DEFAULT_COOLDOWN_SECONDS", "DEFAULT_LOCAL_LLM_MODEL_ENV",
    "DEFAULT_LOCAL_LLM_URL", "DEFAULT_LOCAL_LLM_URL_ENV", "FALLBACK_LLM_MODELS_ENV",
    "FALLBACK_LLM_TOKEN_ENVS_ENV", "FALLBACK_LLM_URLS_ENV", "LOCAL_LLM_CA_FILE_ENV",
    "LOCAL_LLM_TOKEN_ENV_VAR", "LOOPBACK_LLM_MODEL_ENV", "LocalLlmEndpoint", "LocalLlmHealthCache",
    "PREFER_LOOPBACK_LLM_ENV", "call_local_llm_with_failover", "get_default_health_cache",
    "has_failover_config", "is_loopback_llm_url", "make_failover_llm_caller",
    "reset_local_llm_health_cache", "resolve_local_llm_endpoints",
]
