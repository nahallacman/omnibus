# SPDX-License-Identifier: Apache-2.0
"""OIDC PKCE authorization request builder and AEAD-encrypted session persistence."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import urlencode

from omnibus_engine.platform.keystore import (
    ensure_private_dir,
    load_local_key,
    load_secret_json,
    omnibus_home,
    save_secret_json,
)

_OIDC_SESSION_FILE = "oidc-session.aead.json"
_OIDC_SESSION_PURPOSE = "oidc-session"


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
    """Delete the stored encrypted OIDC session file on logout."""
    eff_home = Path(home) if home is not None else omnibus_home()
    target = eff_home / _OIDC_SESSION_FILE
    if target.is_file():
        target.unlink()
        return True
    return False
