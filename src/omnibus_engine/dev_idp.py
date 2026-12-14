# SPDX-License-Identifier: Apache-2.0
"""Development/test OIDC identity provider for Omnibus E2E verification. NOT FOR PRODUCTION.

Provides discovery (``/.well-known/openid-configuration``), JWKS (ephemeral RSA-2048 key),
RFC 8628 Device Authorization Grant with optional ``--auto-approve``, and ``refresh_token`` rotation.
"""

from __future__ import annotations

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Any
import urllib.parse

from omnibus_engine.platform.crypto import hashes, padding, rsa

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class DevIdentityProvider:
    """In-memory RS256 OIDC Identity Provider for local testing and CI containers."""

    def __init__(
        self,
        issuer: str,
        users: dict[str, list[str]],
        client_ids: list[str] | None = None,
        auto_approve: bool = False,
        id_token_ttl: int = 300,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.users = {str(u): [str(g) for g in gs] for u, gs in users.items()}
        self.client_ids = set(client_ids or ["omnibus-central", "brain-central"])
        self.auto_approve = bool(auto_approve)
        self.id_token_ttl = int(id_token_ttl)
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = secrets.token_hex(4)
        self._lock = threading.Lock()
        self._devices: dict[str, dict[str, Any]] = {}
        self._refresh: dict[str, dict[str, str]] = {}

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "jwks_uri": f"{self.issuer}/jwks",
            "token_endpoint": f"{self.issuer}/token",
            "device_authorization_endpoint": f"{self.issuer}/device",
            "response_types_supported": ["id_token"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "grant_types_supported": [DEVICE_GRANT, "refresh_token"],
        }

    def jwks(self) -> dict[str, Any]:
        nums = self._key.public_key().public_numbers()

        def _int(v: int) -> str:
            return _b64(v.to_bytes((v.bit_length() + 7) // 8, "big"))

        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.kid,
                    "n": _int(nums.n),
                    "e": _int(nums.e),
                }
            ]
        }

    def id_token(self, user: str, client_id: str) -> str:
        now = int(time.time())
        claims = {
            "iss": self.issuer,
            "aud": client_id,
            "sub": user,
            "preferred_username": user,
            "groups": self.users.get(user, []),
            "iat": now,
            "exp": now + self.id_token_ttl,
        }
        header = _b64(json.dumps({"alg": "RS256", "kid": self.kid, "typ": "JWT"}).encode("utf-8"))
        payload = _b64(json.dumps(claims).encode("utf-8"))
        sig = self._key.sign(f"{header}.{payload}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{header}.{payload}.{_b64(sig)}"

    def _tokens(self, user: str, client_id: str) -> dict[str, Any]:
        refresh = secrets.token_urlsafe(24)
        self._refresh[refresh] = {"user": user, "client_id": client_id}
        return {
            "token_type": "Bearer",
            "id_token": self.id_token(user, client_id),
            "access_token": secrets.token_urlsafe(16),
            "refresh_token": refresh,
            "expires_in": self.id_token_ttl,
        }

    def device_authorize(self, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        client_id = form.get("client_id", "")
        if client_id not in self.client_ids:
            return 400, {"error": "invalid_client"}
        device_code = secrets.token_urlsafe(24)
        user_code = secrets.token_hex(3).upper()
        hint = form.get("login_hint", "")
        approved = hint if (self.auto_approve and hint in self.users) else ""
        with self._lock:
            self._devices[device_code] = {
                "user_code": user_code,
                "client_id": client_id,
                "approved_user": approved,
                "expires": time.time() + 600,
            }
        return 200, {
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": f"{self.issuer}/activate",
            "verification_uri_complete": f"{self.issuer}/activate?user_code={user_code}",
            "interval": 1,
            "expires_in": 600,
        }

    def activate(self, user_code: str, user: str) -> bool:
        if user not in self.users:
            return False
        with self._lock:
            for dev in self._devices.values():
                if dev["user_code"] == user_code:
                    dev["approved_user"] = user
                    return True
        return False

    def token(self, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        grant = form.get("grant_type", "")
        if grant == DEVICE_GRANT:
            with self._lock:
                dev = self._devices.get(form.get("device_code", ""))
                # Reject unknown, wrong-client, or expired device authorization requests.
                if dev is None or dev["client_id"] != form.get("client_id") or time.time() > dev["expires"]:
                    return 400, {"error": "expired_token"}
                if not dev["approved_user"]:
                    return 400, {"error": "authorization_pending"}
                self._devices.pop(form["device_code"], None)
                return 200, self._tokens(dev["approved_user"], dev["client_id"])
        if grant == "refresh_token":
            with self._lock:
                entry = self._refresh.pop(form.get("refresh_token", ""), None)
                if entry is None or entry["client_id"] != form.get("client_id"):
                    return 400, {"error": "invalid_grant"}
                return 200, self._tokens(entry["user"], entry["client_id"])
        return 400, {"error": "unsupported_grant_type"}


def make_handler(idp: DevIdentityProvider, quiet: bool = False) -> type:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                sys.stderr.write("[dev-idp] " + (format % args) + "\n")

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/.well-known/openid-configuration":
                self._send(200, idp.discovery())
            elif parsed.path == "/jwks":
                self._send(200, idp.jwks())
            elif parsed.path == "/activate":
                q = dict(urllib.parse.parse_qsl(parsed.query))
                ok = idp.activate(q.get("user_code", ""), q.get("user", ""))
                self._send(200 if ok else 400, {"approved": ok, "hint": "add &user=<name> to approve"})
            elif parsed.path == "/healthz":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            form = dict(urllib.parse.parse_qsl(self.rfile.read(min(length, 65536)).decode("utf-8")))
            path = urllib.parse.urlparse(self.path).path
            if path == "/device":
                self._send(*idp.device_authorize(form))
            elif path == "/token":
                self._send(*idp.token(form))
            else:
                self._send(404, {"error": "not found"})

    return Handler


def build_dev_idp_server(idp: DevIdentityProvider, host: str, port: int, quiet: bool = False) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, int(port)), make_handler(idp, quiet=quiet))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Omnibus dev/test OIDC IdP (NOT FOR PRODUCTION)")
    parser.add_argument("--issuer", required=True, help="Public issuer URL, e.g. http://idp:9000")
    parser.add_argument("--users", required=True, help="JSON file mapping user -> [groups]")
    parser.add_argument("--client-id", action="append", default=[], help="Allowed client id (repeatable)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--auto-approve", action="store_true", help="Approve device logins using login_hint")
    parser.add_argument("--id-token-ttl", type=int, default=300)
    args = parser.parse_args(argv)
    users = json.loads(Path(args.users).read_text(encoding="utf-8"))
    idp = DevIdentityProvider(args.issuer, users, args.client_id or None, args.auto_approve, args.id_token_ttl)
    httpd = build_dev_idp_server(idp, args.host, args.port)
    print(f"[dev-idp] NOT FOR PRODUCTION - issuer {idp.issuer} on {args.host}:{args.port}", flush=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
