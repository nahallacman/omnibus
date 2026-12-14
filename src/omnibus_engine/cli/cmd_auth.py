# SPDX-License-Identifier: Apache-2.0
"""Top-level OIDC device-code login and logout CLI commands."""

from __future__ import annotations

import argparse
import json
from typing import Any

from omnibus_engine.workflows.bootstrap import login_to_central, logout_from_central


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def register_auth_commands(subparsers: Any) -> None:
    p_login = subparsers.add_parser("login", help="Log in to Central Omnibus via RFC 8628 OIDC device flow.")
    p_login.add_argument("--url", default="", help="Central Omnibus base URL.")
    p_login.add_argument("--issuer", default="", help="Explicit OIDC issuer URL (optional).")
    p_login.add_argument("--client-id", default="", help="Explicit OIDC client ID (optional).")
    p_login.add_argument("--ca-file", default="", help="Custom CA bundle path.")
    p_login.add_argument("--allow-insecure-http", action="store_true")
    p_login.add_argument("--login-hint", default="")
    p_login.add_argument("--no-browser", action="store_true")
    p_login.set_defaults(handler=_cmd_login)

    p_logout = subparsers.add_parser("logout", help="Clear stored encrypted OIDC session and local central cache.")
    p_logout.add_argument("--keep-cache", action="store_true", help="Keep local encrypted slice cache on logout.")
    p_logout.set_defaults(handler=_cmd_logout)


def _cmd_login(args: argparse.Namespace) -> int:
    receipt = login_to_central(
        central_url=args.url,
        issuer=args.issuer,
        client_id=args.client_id,
        ca_file=args.ca_file,
        allow_insecure_http=bool(args.allow_insecure_http),
        open_browser=not bool(args.no_browser),
        login_hint=args.login_hint,
    )
    return _emit(receipt)


def _cmd_logout(args: argparse.Namespace) -> int:
    return _emit(logout_from_central(purge_cache=not bool(args.keep_cache)))
