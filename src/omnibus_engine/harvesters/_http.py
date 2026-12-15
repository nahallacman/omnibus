# SPDX-License-Identifier: Apache-2.0
"""SSRF-guarded HTTP transport helpers for Omnibus harvesters and central sync."""

from __future__ import annotations

import ssl
from typing import Any
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from omnibus_engine.security.harness_guard import GitAndEgressGuard, HarnessBoundaryError

_SENSITIVE_AUTH_HEADERS = frozenset({
    "authorization",
    "private-token",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-gitlab-token",
})


def _effective_port(parsed: Any) -> int:
    if parsed.port is not None:
        return int(parsed.port)
    return 443 if str(parsed.scheme).lower() == "https" else 80


def _strip_sensitive_headers(req: Request) -> None:
    for hdr_name in list(req.headers.keys()):
        if hdr_name.lower() in _SENSITIVE_AUTH_HEADERS:
            req.remove_header(hdr_name)
    for hdr_name in list(req.unredirected_hdrs.keys()):
        if hdr_name.lower() in _SENSITIVE_AUTH_HEADERS:
            del req.unredirected_hdrs[hdr_name]


class _GuardedRedirectHandler(HTTPRedirectHandler):
    """Redirect handler enforcing egress SSRF checks and auth-header stripping."""

    def __init__(self, guard: GitAndEgressGuard, *, max_redirects: int = 3) -> None:
        super().__init__()
        self._guard = guard
        self._max_redirects = max(0, int(max_redirects))
        self._hop_count = 0

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Request | None:
        resolved_url = urljoin(req.full_url, newurl)
        # Re-validate every redirect hop against the egress/SSRF policy before following.
        self._guard.validate_outbound_url(resolved_url)

        self._hop_count += 1
        if self._hop_count > self._max_redirects:
            raise HarnessBoundaryError(
                f"EGRESS_REDIRECT_LIMIT: Exceeded max redirect hops ({self._max_redirects})."
            )

        redirected = super().redirect_request(req, fp, code, msg, headers, resolved_url)
        if redirected is None:
            return None

        orig_parsed = urlparse(req.full_url)
        next_parsed = urlparse(resolved_url)
        orig_origin = (
            orig_parsed.scheme.lower(),
            (orig_parsed.hostname or "").lower(),
            _effective_port(orig_parsed),
        )
        next_origin = (
            next_parsed.scheme.lower(),
            (next_parsed.hostname or "").lower(),
            _effective_port(next_parsed),
        )
        is_downgrade = orig_origin[0] == "https" and next_origin[0] != "https"
        # Strip credentials on cross-origin redirects or HTTPS->HTTP scheme downgrades.
        if orig_origin != next_origin or is_downgrade:
            _strip_sensitive_headers(redirected)
        return redirected


def guarded_urlopen(
    req: Request,
    *,
    guard: GitAndEgressGuard,
    timeout: float = 15.0,
    max_bytes: int = 8 * 1024 * 1024,
    ssl_context: ssl.SSLContext | None = None,
    max_redirects: int = 3,
) -> tuple[int, bytes]:
    """Execute an outbound HTTP(S) request with SSRF redirect validation and bounded reads."""
    guard.validate_outbound_url(req.full_url)
    handlers: list[Any] = [_GuardedRedirectHandler(guard, max_redirects=max_redirects)]
    if ssl_context is not None:
        handlers.append(HTTPSHandler(context=ssl_context))
    opener = build_opener(*handlers)
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310
        status = int(getattr(resp, "status", 200))
        body = resp.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise ValueError(f"HTTP response body exceeded max_bytes limit ({max_bytes}).")
        return status, body


__all__ = ["guarded_urlopen"]
