# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib ASGI 3.0 HTTP test client avoiding external httpx/httpx2 version coupling."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json as _json
from typing import Any, Mapping
from urllib.parse import unquote, urlsplit


@dataclass(frozen=True)
class ASGIResponse:
    """Minimal HTTP response object compatible with TestClient assertions."""

    status_code: int
    headers: dict[str, str]
    content: bytes

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return _json.loads(self.content.decode("utf-8"))


class ASGIClient:
    """Invoke a FastAPI/Starlette ASGI 3.0 app directly in-process over stdlib asyncio."""

    def __init__(self, app: Any, *, base_url: str = "http://127.0.0.1:8091") -> None:
        self.app = app
        parsed = urlsplit(base_url)
        self._scheme = parsed.scheme or "http"
        self._default_host = parsed.netloc or "127.0.0.1"
        default_port = 443 if self._scheme == "https" else 80
        self._server = (parsed.hostname or "127.0.0.1", parsed.port or default_port)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        content: str | bytes | None = None,
    ) -> ASGIResponse:
        parsed = urlsplit(url)
        raw_path = parsed.path or "/"
        path = unquote(raw_path)
        query_bytes = parsed.query.encode("ascii")

        raw_headers: list[tuple[bytes, bytes]] = []
        seen_names: set[str] = set()
        for key, value in (headers or {}).items():
            lower_key = str(key).strip().lower()
            seen_names.add(lower_key)
            raw_headers.append((lower_key.encode("latin-1"), str(value).encode("latin-1")))

        if json is not None:
            body = _json.dumps(json).encode("utf-8")
            if "content-type" not in seen_names:
                raw_headers.append((b"content-type", b"application/json"))
                seen_names.add("content-type")
        elif content is not None:
            body = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        else:
            body = b""

        if "host" not in seen_names:
            raw_headers.insert(0, (b"host", self._default_host.encode("latin-1")))
        if body and "content-length" not in seen_names:
            raw_headers.append((b"content-length", str(len(body)).encode("ascii")))

        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": self._scheme,
            "path": path,
            "raw_path": raw_path.encode("ascii"),
            "query_string": query_bytes,
            "root_path": "",
            "headers": raw_headers,
            "client": ("127.0.0.1", 50000),
            "server": self._server,
            "state": {},
        }

        async def _run() -> ASGIResponse:
            sent_request = False
            status_code = 500
            resp_headers: dict[str, str] = {}
            chunks: list[bytes] = []

            async def receive() -> dict[str, Any]:
                nonlocal sent_request
                if not sent_request:
                    sent_request = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            async def send(message: dict[str, Any]) -> None:
                nonlocal status_code
                msg_type = message.get("type")
                if msg_type == "http.response.start":
                    status_code = int(message.get("status", 500))
                    for k, v in message.get("headers", ()):
                        resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
                elif msg_type == "http.response.body":
                    chunk = message.get("body", b"")
                    if chunk:
                        chunks.append(bytes(chunk))

            await self.app(scope, receive, send)
            return ASGIResponse(status_code=status_code, headers=resp_headers, content=b"".join(chunks))

        return asyncio.run(_run())

    def get(self, url: str, *, headers: Mapping[str, str] | None = None) -> ASGIResponse:
        return self.request("GET", url, headers=headers)

    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        content: str | bytes | None = None,
    ) -> ASGIResponse:
        return self.request("POST", url, headers=headers, json=json, content=content)
