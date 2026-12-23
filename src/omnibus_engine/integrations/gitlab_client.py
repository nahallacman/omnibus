# SPDX-License-Identifier: Apache-2.0
"""Hardened zero-dependency GitLab REST v4 client with cross-origin redirect and TLS guards."""

from __future__ import annotations

import json
import os
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urljoin, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener, urlopen

DEFAULT_BASE_URL = "https://gitlab.example.com"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_STDLIB_URLOPEN = urlopen


class GitLabError(RuntimeError):
    """Raised when the GitLab API returns an error or is unreachable."""


class _SafeGitLabRedirectHandler(HTTPRedirectHandler):
    """Block cross-origin HTTP redirects so PRIVATE-TOKEN never leaks to third parties."""

    def __init__(self, expected_origin: tuple[str, str]) -> None:
        super().__init__()
        self.expected_origin = expected_origin

    def redirect_request(
        self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Request | None:
        resolved = urljoin(req.full_url, newurl)
        parsed = urlparse(resolved)
        target_origin = (parsed.scheme.lower(), parsed.netloc.lower())
        if target_origin != self.expected_origin:
            raise HTTPError(
                newurl,
                code,
                f"Blocked cross-origin GitLab redirect to {parsed.netloc or '<unknown>'}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_gitlab_target(base_url: str, path: str, has_token: bool) -> tuple[str, tuple[str, str]]:
    """Validate GitLab origin, TLS policy, and relative API path before transmitting credentials."""
    parsed_base = urlparse(base_url)
    base_scheme = parsed_base.scheme.lower()
    base_host = (parsed_base.hostname or "").lower()
    if base_scheme not in {"http", "https"} or not parsed_base.netloc:
        raise GitLabError(f"Invalid GitLab base URL: {base_url}")
    if parsed_base.username or parsed_base.password:
        raise GitLabError("Refusing credentials embedded directly in GitLab base URL")
    if base_host == "gitlab.example.com" or base_host.endswith(".example.com"):
        raise GitLabError(f"Refusing placeholder GitLab host '{base_host}'; configure GITLAB_BASE_URL")
    # Reject cleartext HTTP outside explicit local loopback test endpoints, especially with PRIVATE-TOKEN.
    if base_scheme == "http" and base_host not in _LOOPBACK_HOSTS:
        token_note = " with PRIVATE-TOKEN" if has_token else ""
        raise GitLabError(f"Refusing cleartext HTTP GitLab base URL{token_note}: {base_url}")

    raw_path = str(path or "")
    # Block scheme overrides, backslashes, protocol-relative prefixes, control chars, or dot-segment traversal.
    if (
        any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path)
        or "://" in raw_path
        or "\\" in raw_path
        or raw_path.lstrip().startswith("//")
    ):
        raise GitLabError(f"Unsafe GitLab API path: {raw_path!r}")
    path_only = unquote(urlparse(raw_path).path)
    if any(seg == ".." for seg in path_only.split("/") if seg):
        raise GitLabError(f"Path traversal ('..') is forbidden in GitLab API path: {raw_path!r}")

    normalized_rel = raw_path.lstrip("/")
    url = urljoin(base_url.rstrip("/") + "/", normalized_rel)
    parsed_url = urlparse(url)
    expected_origin = (base_scheme, parsed_base.netloc.lower())
    actual_origin = (parsed_url.scheme.lower(), parsed_url.netloc.lower())
    if actual_origin != expected_origin:
        raise GitLabError(
            f"Blocked GitLab URL origin mismatch: expected {parsed_base.netloc}, got {parsed_url.netloc}"
        )
    return url, expected_origin


class GitLabClient:
    """Minimal hardened GitLab REST API v4 client (never enables auto-merge)."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        timeout: int = 30,
    ) -> None:
        self.base_url = (
            base_url or os.environ.get("GITLAB_BASE_URL") or DEFAULT_BASE_URL
        ).rstrip("/")
        self.token = token if token is not None else os.environ.get("GITLAB_TOKEN", "")
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "omnibus-gitlab-client/2.0",
        }
        if self.token:
            headers["PRIVATE-TOKEN"] = self.token
        return headers

    def _request(self, method: str, path: str, data: dict[str, Any] | None = None) -> Any:
        url, expected_origin = _validate_gitlab_target(self.base_url, path, has_token=bool(self.token))
        body = None
        headers = dict(self._headers())
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = Request(url, data=body, headers=headers, method=method)
        ctx = None
        if url.startswith("https://"):
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            for env_key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
                cafile = os.environ.get(env_key, "").strip()
                if cafile and os.path.isfile(cafile):
                    ctx.load_verify_locations(cafile)
                    break
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.check_hostname = True
        try:
            if urlopen is _STDLIB_URLOPEN:
                handlers: list[Any] = [_SafeGitLabRedirectHandler(expected_origin)]
                if ctx is not None:
                    handlers.append(HTTPSHandler(context=ctx))
                opener = build_opener(*handlers)
                with opener.open(req, timeout=self.timeout) as resp:
                    resp_body = resp.read()
            else:
                with urlopen(req, timeout=self.timeout, context=ctx) as resp:
                    resp_body = resp.read()
        except HTTPError as exc:
            raise GitLabError(f"{method} {path} -> HTTP {exc.code}: {exc.reason}") from exc
        except URLError as exc:
            raise GitLabError(f"{method} {path} -> {exc}") from exc
        if not resp_body:
            return None
        return json.loads(resp_body.decode("utf-8"))

    def get(self, path: str) -> Any:
        return self._request("GET", path)

    def post(self, path: str, data: dict[str, Any] | None = None) -> Any:
        return self._request("POST", path, data)

    def put(self, path: str, data: dict[str, Any] | None = None) -> Any:
        return self._request("PUT", path, data)

    def project_id_from_path(self, full_path: str) -> str:
        return quote(full_path, safe="")

    def get_project(self, full_path: str) -> dict[str, Any]:
        pid = self.project_id_from_path(full_path)
        return self.get(f"api/v4/projects/{pid}")

    def get_merge_request(self, full_path: str, merge_request_iid: int) -> dict[str, Any]:
        pid = self.project_id_from_path(full_path)
        return self.get(f"api/v4/projects/{pid}/merge_requests/{merge_request_iid}")

    def get_merge_request_approvals(self, full_path: str, merge_request_iid: int) -> dict[str, Any]:
        pid = self.project_id_from_path(full_path)
        return self.get(f"api/v4/projects/{pid}/merge_requests/{merge_request_iid}/approvals") or {}

    def add_merge_request_note(self, full_path: str, merge_request_iid: int, body: str) -> dict[str, Any]:
        pid = self.project_id_from_path(full_path)
        return self.post(f"api/v4/projects/{pid}/merge_requests/{merge_request_iid}/notes", data={"body": body})

    def list_merge_requests(self, full_path: str, state: str = "opened") -> list[dict[str, Any]]:
        pid = self.project_id_from_path(full_path)
        return self.get(f"api/v4/projects/{pid}/merge_requests?state={state}") or []

    def find_open_merge_request(
        self, full_path: str, source_branch: str, target_branch: str
    ) -> dict[str, Any] | None:
        pid = self.project_id_from_path(full_path)
        src_q = quote(source_branch, safe="")
        tgt_q = quote(target_branch, safe="")
        items = self.get(
            f"api/v4/projects/{pid}/merge_requests?state=opened&source_branch={src_q}&target_branch={tgt_q}"
        ) or []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    return item
        return None

    def list_active_pipelines(self, full_path: str) -> list[dict[str, Any]]:
        pid = self.project_id_from_path(full_path)
        seen_ids: set[Any] = set()
        active: list[dict[str, Any]] = []
        for status_filter in ("running", "pending"):
            items = self.get(f"api/v4/projects/{pid}/pipelines?status={status_filter}&per_page=20") or []
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                pipe_id = item.get("id")
                if pipe_id in seen_ids:
                    continue
                seen_ids.add(pipe_id)
                active.append(item)
        return active

    def list_recent_pipelines(
        self,
        project_id: str,
        ref: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """List recent CI pipelines for ``project_id``, optionally filtered by ``ref``."""
        pid = self.project_id_from_path(str(project_id).strip())
        per_page = max(1, min(50, int(limit)))
        query = f"per_page={per_page}"
        if ref is not None and str(ref).strip():
            query = f"{query}&ref={quote(str(ref).strip(), safe='')}"
        items = self.get(f"api/v4/projects/{pid}/pipelines?{query}") or []
        if not isinstance(items, list):
            return []
        return [item for item in items if isinstance(item, dict)][:per_page]

    def create_merge_request(
        self,
        full_path: str,
        source_branch: str,
        target_branch: str,
        title: str,
        description: str = "",
        remove_source_branch: bool = True,
    ) -> dict[str, Any]:
        """Open a human-review Merge Request without enabling auto-merge."""
        pid = self.project_id_from_path(full_path)
        payload = {
            "source_branch": source_branch,
            "target_branch": target_branch,
            "title": title,
            "description": description,
            "remove_source_branch": bool(remove_source_branch),
            "squash": True,
        }
        return self.post(f"api/v4/projects/{pid}/merge_requests", data=payload)


__all__ = ["DEFAULT_BASE_URL", "GitLabClient", "GitLabError"]
