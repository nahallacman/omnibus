# SPDX-License-Identifier: Apache-2.0
"""External read-only knowledge graph registry and built-in AI foundations reference graph."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import socket
from typing import Any, Callable
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from omnibus_engine.kg.graph import compute_graph_revision
from omnibus_engine.security.harness_guard import GitAndEgressGuard, HarnessBoundaryError
from omnibus_engine.security.mls_lattice import is_forbidden_ssrf_ip, unwrap_ip_address
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

_SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_REMOTE_BYTES = 8 * 1024 * 1024
_DEFAULT_URLOPEN = urlopen


def _validate_source_id(source_id: Any) -> str:
    sid = str(source_id or "").strip()
    if not sid or ".." in sid or not _SOURCE_ID_RE.fullmatch(sid):
        raise ValueError(f"Invalid external graph source_id {source_id!r}: must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return sid


class _SafeRedirectHandler(HTTPRedirectHandler):
    """Redirect handler that re-validates every redirect target against SSRF & DNS policy."""

    def __init__(self, validator: Callable[[str], dict[str, Any]], *, max_redirects: int = 5) -> None:
        self._validator = validator
        self._max_redirects = max_redirects
        self._redirect_count = 0

    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Request | None:
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise HarnessBoundaryError(f"EGRESS_REDIRECT_LIMIT: Exceeded {self._max_redirects} HTTP redirects.")
        self._validator(newurl)
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            orig_parsed = urlparse(req.full_url)
            new_parsed = urlparse(newurl)
            # Strip credentials if redirect crosses scheme, host, or port boundaries.
            if (orig_parsed.scheme, orig_parsed.hostname, orig_parsed.port) != (
                new_parsed.scheme,
                new_parsed.hostname,
                new_parsed.port,
            ):
                redirected.remove_header("Authorization")
                redirected.remove_header("Cookie")
        return redirected


@dataclass(frozen=True)
class ExternalGraphSourceSpec:
    """Declarative read-only external graph source."""

    source_id: str
    title: str
    kind: str  # "builtin" | "file" | "http" | "obsidian"
    location: str = ""
    description: str = ""


DEFAULT_AI_FOUNDATIONS_SPEC = ExternalGraphSourceSpec(
    source_id="ai-foundations",
    title="AI & Distributed Systems Foundations Reference Graph",
    kind="builtin",
    description="Curated zero-AI conceptual topology covering LLM systems, RAG, MLS security, and GitOps.",
)


def build_ai_foundations_graph() -> dict[str, Any]:
    """Construct the deterministic built-in AI & platform engineering foundations graph."""
    nodes = [
        {"id": "concept:mls-lattice", "label": "Bell-LaPadula MLS Lattice", "kind": "concept", "tier": "company", "tags": ["security", "mls"]},
        {"id": "concept:aead-envelope", "label": "AES-256-GCM HKDF Envelopes", "kind": "concept", "tier": "company", "tags": ["security", "crypto"]},
        {"id": "concept:knowledge-graph", "label": "Tiered Knowledge Graph", "kind": "concept", "tier": "company", "tags": ["kg", "graph"]},
        {"id": "concept:model-casting", "label": "Tiered Model Casting", "kind": "concept", "tier": "company", "tags": ["llm", "meshworks"]},
        {"id": "concept:system1-triage", "label": "Zero-LLM System 1 Triage", "kind": "concept", "tier": "company", "tags": ["triage", "jev"]},
        {"id": "concept:gitops-review", "label": "Human-Approved GitOps MR", "kind": "concept", "tier": "company", "tags": ["gitops", "governance"]},
    ]
    edges = [
        {"source": "concept:mls-lattice", "target": "concept:aead-envelope", "relation": "enforces"},
        {"source": "concept:mls-lattice", "target": "concept:knowledge-graph", "relation": "governs"},
        {"source": "concept:knowledge-graph", "target": "concept:model-casting", "relation": "grounds"},
        {"source": "concept:knowledge-graph", "target": "concept:system1-triage", "relation": "powers"},
        {"source": "concept:knowledge-graph", "target": "concept:gitops-review", "relation": "stages_via"},
    ]
    return {
        "schema_version": "2.0.0",
        "source_id": DEFAULT_AI_FOUNDATIONS_SPEC.source_id,
        "title": DEFAULT_AI_FOUNDATIONS_SPEC.title,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": compute_graph_revision(nodes, edges),
        "nodes": nodes,
        "edges": edges,
    }


def validate_external_graph(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate structure of an external graph document."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return {"ok": False, "errors": ["External graph payload must be a JSON object."]}
    nodes = payload.get("nodes")
    edges = payload.get("edges")
    if not isinstance(nodes, list):
        errors.append("Missing list 'nodes'.")
    if not isinstance(edges, list):
        errors.append("Missing list 'edges'.")
    node_ids: set[str] = set()
    if isinstance(nodes, list):
        for idx, n in enumerate(nodes):
            if not isinstance(n, dict) or not n.get("id"):
                errors.append(f"Node #{idx} missing 'id'.")
            else:
                node_ids.add(str(n["id"]))
    if isinstance(edges, list):
        for idx, e in enumerate(edges):
            if not isinstance(e, dict):
                errors.append(f"Edge #{idx} must be a dict.")
                continue
            src = str(e.get("source") or e.get("from") or "")
            dst = str(e.get("target") or e.get("to") or "")
            if not src or not dst:
                errors.append(f"Edge #{idx} missing source/target.")
    return {"ok": len(errors) == 0, "node_count": len(node_ids), "errors": errors}


def validate_ai_foundations_graph(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate the built-in AI foundations graph."""
    return validate_external_graph(payload if payload is not None else build_ai_foundations_graph())


def _host_allowlist(url: str) -> frozenset[str]:
    host = (urlparse(str(url or "").strip()).hostname or "").strip().lower().rstrip(".")
    return frozenset({host}) if host else frozenset()


class ExternalGraphRegistry:
    """Manages registered external read-only graph sources with ETag caching and SSRF checks."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        egress_guard: GitAndEgressGuard | None = None,
        max_remote_bytes: int = MAX_REMOTE_BYTES,
        allow_loopback: bool = False,
    ) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._explicit_egress_guard = egress_guard is not None
        self._egress_guard = egress_guard or GitAndEgressGuard()
        self._explicit_allowed_hosts = frozenset(
            h.strip().lower().rstrip(".")
            for h in (egress_guard.allowed_egress_hosts if egress_guard is not None else ())
            if h.strip()
        )
        self._max_remote_bytes = max(1024, int(max_remote_bytes))
        self._allow_loopback = bool(allow_loopback)
        self._specs: dict[str, ExternalGraphSourceSpec] = {
            DEFAULT_AI_FOUNDATIONS_SPEC.source_id: DEFAULT_AI_FOUNDATIONS_SPEC,
        }
        self._etags: dict[str, str] = {}
        self._http_caches: dict[str, dict[str, Any]] = {}
        self._obsidian_caches: dict[str, dict[str, Any]] = {}

    def register(self, spec: ExternalGraphSourceSpec) -> None:
        sid = _validate_source_id(spec.source_id)
        self._specs[sid] = spec

    def list_sources(self) -> list[dict[str, Any]]:
        return [
            {
                "source_id": spec.source_id,
                "title": spec.title,
                "kind": spec.kind,
                "location": spec.location,
                "description": spec.description,
            }
            for spec in self._specs.values()
        ]

    def _effective_egress_guard(self, allowed_hosts: frozenset[str] | None = None) -> GitAndEgressGuard:
        if self._explicit_egress_guard:
            return self._egress_guard
        if allowed_hosts is not None:
            hosts = allowed_hosts
        else:
            hosts = frozenset(
                h for s in self._specs.values() if s.kind == "http" for h in _host_allowlist(s.location)
            )
        return GitAndEgressGuard(
            allowed_egress_hosts=hosts,
            allow_private_ips=self._allow_loopback,
            resolve_dns=False,
        )

    def _validate_http_target(
        self,
        url: str,
        *,
        allowed_hosts: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        raw = str(url or "").strip()
        if any(ch in raw for ch in ("\r", "\n", "\x00")):
            raise HarnessBoundaryError("EGRESS_URL_INVALID: Outbound URL contains control characters.")
        verdict = self._effective_egress_guard(allowed_hosts).validate_outbound_url(raw)
        parsed = urlparse(raw)
        host = verdict["host"]
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        # Only explicitly caller-supplied allowlisted hosts bypass private/loopback DNS checks.
        allowed_norm = self._explicit_allowed_hosts
        try:
            addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise HarnessBoundaryError(f"EGRESS_DNS_FAILED: Cannot resolve host '{host}': {exc}") from exc
        if not addr_infos:
            raise HarnessBoundaryError(f"EGRESS_DNS_EMPTY: Host '{host}' returned no DNS addresses.")
        for info in addr_infos:
            ip_str = str(info[4][0]).split("%", 1)[0]
            addr = unwrap_ip_address(ip_str)
            # Always block IMDS, link-local, multicast, unspecified, reserved, or unparseable resolved IPs.
            if (
                is_forbidden_ssrf_ip(ip_str)
                or addr is None
                or addr.is_link_local
                or addr.is_multicast
                or addr.is_unspecified
                or addr.is_reserved
            ):
                raise HarnessBoundaryError(f"EGRESS_SSRF_BLOCKED: Host '{host}' resolved to forbidden IP '{ip_str}'.")
            # Block private/loopback resolved IPs unless explicitly allowlisted or loopback-enabled for local testing.
            is_explicit_loopback = self._allow_loopback and addr.is_loopback
            if (addr.is_private or addr.is_loopback) and host not in allowed_norm and not is_explicit_loopback:
                raise HarnessBoundaryError(
                    f"EGRESS_SSRF_PRIVATE_BLOCKED: Host '{host}' resolved to private/loopback IP '{ip_str}'."
                )
        return verdict

    def _safe_cache_path(self, sid: str) -> Path | None:
        if self.cache_dir is None:
            return None
        base_resolved = self.cache_dir.resolve()
        candidate = self.cache_dir / f"{sid}.json"
        if candidate.is_symlink() or not candidate.resolve().is_relative_to(base_resolved):
            raise ValueError(f"Invalid external graph cache path for '{sid}'.")
        return candidate

    def _load_cached_http_doc(self, sid: str) -> dict[str, Any]:
        doc = self._http_caches.get(sid)
        if doc is None:
            cache_path = self._safe_cache_path(sid)
            if cache_path is not None:
                loaded = read_json_safe(cache_path, None)
                if isinstance(loaded, dict):
                    doc = loaded
        if not isinstance(doc, dict):
            raise FileNotFoundError(f"HTTP 304 Not Modified received for '{sid}' without a cached graph.")
        verdict = validate_external_graph(doc)
        if not verdict["ok"]:
            raise ValueError(f"Invalid cached external graph '{sid}': {verdict['errors']}")
        return doc

    def load_source(self, source_id: str, *, force_refresh: bool = False) -> dict[str, Any]:
        sid = _validate_source_id(source_id)
        spec = self._specs.get(sid)
        if spec is None:
            raise KeyError(f"Unknown external graph source '{sid}'.")
        if spec.kind == "builtin":
            return build_ai_foundations_graph()
        if spec.kind == "file":
            doc = read_json_safe(Path(spec.location), None)
            if not isinstance(doc, dict):
                raise FileNotFoundError(f"External graph file '{spec.location}' not found or invalid.")
            verdict = validate_external_graph(doc)
            if not verdict["ok"]:
                raise ValueError(f"Invalid external graph '{sid}': {verdict['errors']}")
            return doc
        if spec.kind == "http":
            spec_hosts = _host_allowlist(spec.location)
            validate_for_spec = lambda target: self._validate_http_target(target, allowed_hosts=spec_hosts)
            validate_for_spec(spec.location)
            headers = {"Accept": "application/json"}
            if not force_refresh and sid in self._etags:
                headers["If-None-Match"] = self._etags[sid]
            req = Request(spec.location, headers=headers)
            try:
                if urlopen is not _DEFAULT_URLOPEN:
                    ctx_mgr = urlopen(req, timeout=15)  # noqa: S310
                else:
                    opener = build_opener(_SafeRedirectHandler(validate_for_spec))
                    ctx_mgr = opener.open(req, timeout=15)
                with ctx_mgr as resp:
                    if getattr(resp, "status", 200) == 304:
                        return self._load_cached_http_doc(sid)
                    content_len = resp.headers.get("Content-Length") if getattr(resp, "headers", None) else None
                    if content_len is not None:
                        try:
                            if int(content_len) > self._max_remote_bytes:
                                raise ValueError(
                                    f"Remote external graph '{sid}' exceeds {self._max_remote_bytes} byte limit."
                                )
                        except ValueError as exc:
                            if "exceeds" in str(exc):
                                raise
                    raw_bytes = resp.read(self._max_remote_bytes + 1)
                    if len(raw_bytes) > self._max_remote_bytes:
                        raise ValueError(
                            f"Remote external graph '{sid}' exceeds {self._max_remote_bytes} byte limit."
                        )
                    etag = resp.headers.get("ETag") if getattr(resp, "headers", None) else None
                    if etag:
                        self._etags[sid] = etag
                    doc = json.loads(raw_bytes.decode("utf-8"))
            except HTTPError as exc:
                if exc.code == 304:
                    return self._load_cached_http_doc(sid)
                raise
            verdict = validate_external_graph(doc)
            if not verdict["ok"]:
                raise ValueError(f"Invalid remote external graph '{sid}': {verdict['errors']}")
            self._http_caches[sid] = doc
            cache_path = self._safe_cache_path(sid)
            if cache_path is not None:
                write_json_atomic(cache_path, doc)
            return doc
        if spec.kind == "obsidian":
            from omnibus_engine.harvesters.obsidian import harvest_obsidian_vault

            if force_refresh:
                self._obsidian_caches.pop(sid, None)
            cache = self._obsidian_caches.setdefault(sid, {})
            doc = harvest_obsidian_vault(Path(spec.location), cache=cache)
            doc["source_id"] = spec.source_id
            if spec.title:
                doc["title"] = spec.title
            verdict = validate_external_graph(doc)
            if not verdict["ok"]:
                raise ValueError(f"Invalid obsidian external graph '{sid}': {verdict['errors']}")
            return doc
        raise ValueError(f"Unsupported external graph source kind '{spec.kind}'.")
