# SPDX-License-Identifier: Apache-2.0
"""Bounded HTTP(S) server for authoritative Central Omnibus Sync slices and MLS-guarded writes."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import sys
import threading
from typing import Any
import urllib.parse

from omnibus_engine.api.central_sync import (
    CentralSyncService,
    CentralWriteError,
    LEASE_HEADER,
    LEGACY_LEASE_HEADER,
    OIDCVerificationError,
    is_loopback_host_addr,
)

MAX_REQUEST_BODY_BYTES = 64 * 1024
REQUEST_SOCKET_TIMEOUT_S = 15.0
MAX_CONCURRENT_CENTRAL_WORKERS = 64


def make_central_handler(service: CentralSyncService, quiet: bool = False) -> type:
    """Construct an HTTP request handler enforcing OIDC Bearer + signed lease MLS boundaries."""

    class CentralOmnibusHandler(BaseHTTPRequestHandler):
        server_version = "omnibus-central"
        sys_version = ""

        def setup(self) -> None:
            self.request.settimeout(REQUEST_SOCKET_TIMEOUT_S)
            super().setup()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                sys.stderr.write("[omnibus-central] %s - %s\n" % (self.address_string(), format % args))

        def _lease_header(self) -> str:
            return str(self.headers.get(LEASE_HEADER) or self.headers.get(LEGACY_LEASE_HEADER) or "")

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _auth(self) -> dict[str, Any] | None:
            try:
                return service.authenticate(self.headers.get("Authorization", ""))
            except OIDCVerificationError as exc:
                self.log_message("auth rejected: %s", exc)
                self._send(401, {"error": "unauthorized"})
            except Exception as exc:
                self.log_message("auth error: %s", type(exc).__name__)
                self._send(503, {"error": "identity provider unavailable"})
            return None

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            if path == "/healthz":
                self._send(200, {"status": "ok"})
                return
            if path == "/api/v1/config":
                self._send(200, service.policy.public_client_config())
                return
            if path != "/api/v1/slice":
                self._send(404, {"error": "not found"})
                return
            claims = self._auth()
            if claims is None:
                return
            try:
                self._send(200, service.slice_for(claims, self._lease_header()))
            except OIDCVerificationError as exc:
                self.log_message("slice forbidden: %s", exc)
                self._send(403, {"error": "forbidden"})

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            write_routes = {
                "/api/v1/nodes": service.upsert_node,
                "/api/v1/edges": service.add_edge,
                "/api/v1/nodes/delete": service.remove_node,
            }
            if path != "/api/v1/lease" and path not in write_routes:
                self._send(404, {"error": "not found"})
                return
            claims = self._auth()
            if claims is None:
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                self._send(413, {"error": "request body too large"})
                return
            try:
                request = json.loads(self.rfile.read(length).decode("utf-8") or "{}") if length else {}
                if not isinstance(request, dict):
                    raise ValueError("body must be a JSON object")
            except (ValueError, UnicodeDecodeError):
                self._send(400, {"error": "bad request"})
                return
            if path == "/api/v1/lease":
                self._send(200, service.issue_lease(claims, request))
                return
            try:
                self._send(200, write_routes[path](claims, self._lease_header(), request))
            except OIDCVerificationError as exc:
                self.log_message("write forbidden: %s", exc)
                self._send(403, {"error": "forbidden"})
            except CentralWriteError as exc:
                self._send(400, {"error": str(exc)})

    return CentralOmnibusHandler


class _BoundedCentralServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bounded by a semaphore to prevent worker exhaustion."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Any,
        RequestHandlerClass: Any,
        max_workers: int = MAX_CONCURRENT_CENTRAL_WORKERS,
    ) -> None:
        self._worker_semaphore = threading.BoundedSemaphore(max(1, int(max_workers)))
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._worker_semaphore.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_semaphore.release()


def build_central_server(
    service: CentralSyncService,
    host: str = "127.0.0.1",
    port: int = 8443,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    allow_insecure_http: bool = False,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    """Create (without starting) the central HTTP(S) server; non-loopback binds require TLS."""
    has_tls = bool(tls_cert and tls_key)
    # Refuse plaintext HTTP exposure beyond loopback unless explicitly opted in.
    if not has_tls and not is_loopback_host_addr(host) and not allow_insecure_http:
        raise ValueError("Non-loopback central server requires --tls-cert/--tls-key (or --allow-insecure-http)")
    httpd = _BoundedCentralServer((host, int(port)), make_central_handler(service, quiet=quiet))
    if has_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(tls_cert), keyfile=str(tls_key))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd
