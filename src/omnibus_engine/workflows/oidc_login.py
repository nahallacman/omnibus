# SPDX-License-Identifier: Apache-2.0
"""OIDC PKCE + RFC 8628 Device Authorization Grant and AEAD-encrypted session persistence."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import ssl
import time
from typing import Any, Callable
import urllib.error
from urllib.parse import urlencode
from urllib.request import Request

from omnibus_engine.api.central_sync import build_no_redirect_opener, require_secure_url
from omnibus_engine.platform.keystore import (
    ensure_private_dir,
    load_local_key,
    load_secret_json,
    omnibus_home,
    save_secret_json,
)

_OIDC_SESSION_FILE = "oidc-session.aead.json"
DEVICE_SESSION_FILE = "session.json"
_OIDC_SESSION_PURPOSE = "oidc-session"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_SCOPE = "openid profile offline_access"


class OIDCLoginError(RuntimeError):
    """Raised when OIDC discovery, device login, or token refresh fails."""


@dataclass
class OIDCClientConfig:
    issuer: str
    client_id: str
    scope: str = DEFAULT_SCOPE
    allow_insecure_http: bool = False
    ssl_context: ssl.SSLContext | None = None
    timeout: float = 15.0
    _discovery: dict[str, Any] = field(default_factory=dict, repr=False)

    def discovery(self) -> dict[str, Any]:
        if not self._discovery:
            url = require_secure_url(self.issuer, self.allow_insecure_http).rstrip("/")
            status, doc = _http_json("GET", f"{url}/.well-known/openid-configuration", None, self)
            if status != 200:
                raise OIDCLoginError(f"OIDC discovery failed (HTTP {status})")
            self._discovery = doc
        return self._discovery

    def endpoint(self, name: str) -> str:
        value = str(self.discovery().get(name) or "")
        if not value:
            raise OIDCLoginError(f"IdP does not advertise '{name}' (device login unsupported?)")
        return require_secure_url(value, self.allow_insecure_http)


def _http_json(
    method: str,
    url: str,
    form: dict[str, str] | None,
    cfg: OIDCClientConfig,
) -> tuple[int, dict[str, Any]]:
    data = urlencode(form).encode("ascii") if form is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = Request(url, data=data, headers=headers, method=method)
    opener = build_no_redirect_opener(cfg.ssl_context)
    try:
        with opener.open(req, timeout=cfg.timeout) as resp:  # noqa: S310
            return int(resp.status), json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8") or "{}")
        except ValueError:
            body = {}
        return int(exc.code), body


def generate_pkce_pair() -> dict[str, str]:
    """Generate RFC-7636 S256 PKCE code verifier and challenge."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return {"code_verifier": verifier, "code_challenge": challenge, "method": "S256"}


def build_oidc_authorize_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    scopes: tuple[str, ...] = ("openid", "profile", "email"),
    state: str | None = None,
    code_challenge: str | None = None,
) -> dict[str, str]:
    """Build an RFC-7636 OIDC Authorization Code + PKCE URL."""
    pkce = generate_pkce_pair() if code_challenge is None else {"code_challenge": code_challenge, "code_verifier": ""}
    eff_state = state or secrets.token_urlsafe(24)
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": " ".join(scopes),
        "state": eff_state,
        "code_challenge": pkce["code_challenge"],
        "code_challenge_method": "S256",
    }
    return {
        "authorize_url": f"{authorization_endpoint.rstrip('?')}?{urlencode(params)}",
        "state": eff_state,
        "code_verifier": pkce.get("code_verifier", ""),
        "code_challenge": pkce["code_challenge"],
    }


def jwt_unverified_claims(token: str) -> dict[str, Any]:
    """Decode JWT payload WITHOUT signature verification (for local expiry bookkeeping only)."""
    try:
        seg = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (IndexError, ValueError):
        return {}


def start_device_flow(cfg: OIDCClientConfig, login_hint: str = "") -> dict[str, Any]:
    form = {"client_id": cfg.client_id, "scope": cfg.scope}
    if login_hint:
        form["login_hint"] = login_hint
    status, doc = _http_json("POST", cfg.endpoint("device_authorization_endpoint"), form, cfg)
    if status != 200 or not doc.get("device_code"):
        raise OIDCLoginError(f"device authorization failed: {doc.get('error') or status}")
    return doc


def poll_device_flow(
    cfg: OIDCClientConfig,
    device: dict[str, Any],
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    interval = max(0.2, float(device.get("interval") or 5))
    deadline = clock() + float(device.get("expires_in") or 600)
    token_url = cfg.endpoint("token_endpoint")
    while clock() < deadline:
        status, doc = _http_json(
            "POST",
            token_url,
            {"grant_type": DEVICE_GRANT, "device_code": str(device["device_code"]), "client_id": cfg.client_id},
            cfg,
        )
        if status == 200 and doc.get("id_token"):
            return doc
        error = doc.get("error")
        if error == "authorization_pending":
            sleep(interval)
        elif error == "slow_down":
            interval += 5
            sleep(interval)
        else:
            raise OIDCLoginError(f"device login failed: {error or 'no id_token in response'}")
    raise OIDCLoginError("device login timed out")


def refresh_tokens(cfg: OIDCClientConfig, refresh_token: str) -> dict[str, Any]:
    status, doc = _http_json(
        "POST",
        cfg.endpoint("token_endpoint"),
        {"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": cfg.client_id, "scope": cfg.scope},
        cfg,
    )
    if status != 200 or not doc.get("id_token"):
        raise OIDCLoginError(f"token refresh failed: {doc.get('error') or status}")
    return doc


def save_device_session(
    home: Path,
    key: bytes,
    cfg: OIDCClientConfig,
    tokens: dict[str, Any],
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    session = {
        "issuer": cfg.issuer,
        "client_id": cfg.client_id,
        "id_token": tokens["id_token"],
        # Preserve previous refresh_token when IdP omits rotation on refresh.
        "refresh_token": tokens.get("refresh_token") or (previous or {}).get("refresh_token") or "",
        "obtained_at": int(time.time()),
    }
    save_secret_json(Path(home) / DEVICE_SESSION_FILE, session, key=key, purpose=_OIDC_SESSION_PURPOSE)
    return session


def load_device_session(home: Path, key: bytes) -> dict[str, Any] | None:
    target = Path(home) / DEVICE_SESSION_FILE
    if target.is_file():
        return load_secret_json(target, key=key, purpose=_OIDC_SESSION_PURPOSE)
    legacy = Path(home) / _OIDC_SESSION_FILE
    if legacy.is_file():
        return load_secret_json(legacy, key=key, purpose=_OIDC_SESSION_PURPOSE)
    return None


def clear_device_session(home: Path) -> bool:
    removed = False
    for name in (DEVICE_SESSION_FILE, _OIDC_SESSION_FILE):
        target = Path(home) / name
        if target.is_file():
            target.unlink()
            removed = True
    return removed


def session_id_token(home: Path, key: bytes, cfg: OIDCClientConfig, min_validity: float = 60.0) -> str | None:
    """Return a valid ID token from the encrypted session, silently rotating via refresh_token when near expiry."""
    session = load_device_session(home, key)
    if not session or session.get("issuer") != cfg.issuer or session.get("client_id") != cfg.client_id:
        return None
    exp = float(jwt_unverified_claims(str(session.get("id_token") or "")).get("exp") or 0)
    if exp - time.time() > min_validity:
        return str(session["id_token"])
    if not session.get("refresh_token"):
        return None
    try:
        tokens = refresh_tokens(cfg, str(session["refresh_token"]))
    except (OIDCLoginError, OSError):
        return None
    return str(save_device_session(home, key, cfg, tokens, previous=session)["id_token"])


def interactive_login(
    cfg: OIDCClientConfig,
    home: Path,
    key: bytes,
    *,
    say: Callable[[str], None] = print,
    open_browser: bool = True,
    login_hint: str = "",
) -> dict[str, Any]:
    device = start_device_flow(cfg, login_hint=login_hint)
    url = str(device.get("verification_uri_complete") or device.get("verification_uri") or "")
    say(f"To sign in, open {device.get('verification_uri')} and enter code: {device.get('user_code')}")
    if open_browser and url:
        try:
            safe_url = require_secure_url(url, cfg.allow_insecure_http)
        except ValueError as exc:
            raise OIDCLoginError(f"IdP returned unsafe verification URI: {exc}") from exc
        try:
            import webbrowser

            webbrowser.open(safe_url)
        except Exception:
            pass
    tokens = poll_device_flow(cfg, device)
    session = save_device_session(home, key, cfg, tokens)
    claims = jwt_unverified_claims(session["id_token"])
    say(f"Signed in as {claims.get('preferred_username') or claims.get('sub')}")
    return session


def save_oidc_session(session_payload: dict[str, Any], *, home: Path | None = None) -> Path:
    """Persist an OIDC token session encrypted at rest (AES-256-GCM) under ``OMNIBUS_HOME``."""
    eff_home = ensure_private_dir(Path(home) if home is not None else omnibus_home())
    key = load_local_key(home=eff_home, create=True)
    if key is None:
        raise RuntimeError("Failed to initialize local keystore key for OIDC session encryption.")
    target = eff_home / _OIDC_SESSION_FILE
    record = dict(session_payload)
    record["saved_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    save_secret_json(target, record, key=key, purpose=_OIDC_SESSION_PURPOSE)
    return target


def load_oidc_session(*, home: Path | None = None) -> dict[str, Any] | None:
    """Decrypt and return the stored AEAD-encrypted OIDC session, or None if absent/tampered."""
    eff_home = Path(home) if home is not None else omnibus_home()
    target = eff_home / _OIDC_SESSION_FILE
    if not target.is_file():
        return None
    key = load_local_key(home=eff_home, create=False)
    if key is None:
        return None
    return load_secret_json(target, key=key, purpose=_OIDC_SESSION_PURPOSE)


def clear_oidc_session(*, home: Path | None = None) -> bool:
    """Delete stored encrypted OIDC session files on logout."""
    eff_home = Path(home) if home is not None else omnibus_home()
    return clear_device_session(eff_home)
