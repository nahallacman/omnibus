# SPDX-License-Identifier: Apache-2.0
"""SSRF-guarded Herdr fleet control client."""

from __future__ import annotations

import json
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from omnibus_engine.security.harness_guard import GitAndEgressGuard


class HerdrClient:
    """Read-only status and runner-discovery client for Herdr workspaces."""

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str = "",
        http_fetcher: Callable[[str, dict[str, str]], tuple[int, bytes]] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = bearer_token.strip()
        self._fetcher = http_fetcher
        host = (urlparse(self.base_url).hostname or "").strip().lower().rstrip(".")
        self._guard = GitAndEgressGuard(allowed_egress_hosts=frozenset({host}) if host else frozenset())

    def _get(self, path: str) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        self._guard.validate_outbound_url(url)
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if self._fetcher is not None:
            status, raw = self._fetcher(url, headers)
            return {"status": status, "data": json.loads(raw.decode("utf-8")) if raw else {}}
        req = Request(url, headers=headers)
        try:
            with urlopen(req, timeout=8) as resp:  # noqa: S310
                return {"status": int(getattr(resp, "status", 200)), "data": json.loads(resp.read().decode("utf-8"))}
        except HTTPError as exc:
            return {"status": int(exc.code), "data": {}, "error": str(exc)}
        except URLError as exc:
            return {"status": 0, "data": {}, "error": str(exc)}

    def health(self) -> dict[str, Any]:
        return self._get("/healthz")

    def list_workspaces(self) -> dict[str, Any]:
        return self._get("/api/v1/workspaces")
