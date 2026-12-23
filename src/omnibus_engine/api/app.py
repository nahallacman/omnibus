# SPDX-License-Identifier: Apache-2.0
"""Hardened FastAPI application factory and Uvicorn runner for Omnibus v2.

Enforces fail-closed bearer auth (PyJWT OIDC JWKS, K8s TokenReview, static token),
server-derived MLS clearance clamping (zero caller privilege escalation),
writer RBAC on all mutations, strict HTTP security headers, and non-loopback startup guards.
"""

from contextlib import asynccontextmanager
import os
from typing import Any, AsyncIterator, Callable

from omnibus_engine import get_runtime_version
from omnibus_engine.api.auth import (
    MAX_POST_BODY_BYTES,
    OIDCTokenVerifier,
    build_k8s_token_reviewer,
    build_oidc_verifier_from_env,
    extract_delegated_tokens,
    is_allowed_host_header,
    is_allowed_origin,
    is_live_api_authorized,
    is_loopback_host,
    is_truthy_env,
    parse_allowed_hosts_env,
    resolve_configured_auth_modes,
)
from omnibus_engine.api.authz import AuthzPolicy, load_authz_policy_from_env
from omnibus_engine.api.service import OmnibusAPIService
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.store.factory import create_store

# Only health probes and public OIDC client discovery GET are unauthenticated; all other endpoints fail closed.
_HEALTH_PROBES = frozenset({"/healthz", "/readyz"})
_PUBLIC_GET_ENDPOINTS = frozenset({"/healthz", "/readyz", "/api/v1/config"})
_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}


def create_app(
    service: OmnibusAPIService | None = None,
    *,
    bound_host: str | None = None,
    static_tokens: set[str] | None = None,
    oidc_verifier: OIDCTokenVerifier | None = None,
    k8s_reviewer: Callable[[str], dict[str, Any] | None] | None = None,
    authz_policy: AuthzPolicy | None = None,
    allowed_hosts: set[str] | None = None,
    allowed_origins: set[str] | None = None,
    allow_anonymous: bool | None = None,
    rate_limit_per_min: int = 120,
) -> Any:
    """Build a hardened FastAPI ASGI app wired to ``OmnibusAPIService``."""
    try:
        from fastapi import FastAPI, HTTPException, Query, Request  # type: ignore[import-not-found]
        from fastapi.responses import JSONResponse, PlainTextResponse  # type: ignore[import-not-found]
        from pydantic import BaseModel, Field  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "FastAPI server dependencies are missing. Install with: pip install 'omnibus-engine[server]'"
        ) from exc

    effective_bound_host = (
        bound_host if bound_host is not None else (os.environ.get("OMNIBUS_BIND_HOST", "127.0.0.1").strip() or "127.0.0.1")
    )
    svc = service if service is not None else OmnibusAPIService(create_store())
    policy = authz_policy if authz_policy is not None else load_authz_policy_from_env()

    tokens = set(static_tokens or set())
    for env_key in ("OMNIBUS_API_TOKEN", "OMNIBUS_LIVE_API_TOKEN"):
        env_token = os.environ.get(env_key, "").strip()
        if env_token:
            tokens.add(env_token)

    auth_modes = resolve_configured_auth_modes()
    effective_oidc = oidc_verifier
    if effective_oidc is None and "oidc_jwks" in auth_modes:
        effective_oidc = build_oidc_verifier_from_env()
    effective_k8s_reviewer = k8s_reviewer
    if effective_k8s_reviewer is None and "k8s_tokenreview" in auth_modes:
        effective_k8s_reviewer = build_k8s_token_reviewer()
    effective_allowed_hosts = (
        set(allowed_hosts) if allowed_hosts is not None else parse_allowed_hosts_env()
    )
    effective_allowed_origins = (
        set(allowed_origins)
        if allowed_origins is not None
        else {o.strip() for o in os.environ.get("OMNIBUS_ALLOWED_ORIGINS", "").split(",") if o.strip()}
    )

    has_any_auth = bool(tokens) or effective_oidc is not None or effective_k8s_reviewer is not None
    require_auth = is_truthy_env(os.environ.get("OMNIBUS_LIVE_API_REQUIRE_AUTH"))
    insecure_local_opt_in = is_truthy_env(os.environ.get("OMNIBUS_ALLOW_INSECURE_LOCAL_ANON"))

    if allow_anonymous is not None:
        anon_allowed = bool(allow_anonymous)
    else:
        # Fail closed by default; permit anonymous mode only on loopback with explicit opt-in and no auth providers.
        anon_allowed = (not has_any_auth) and (not require_auth) and is_loopback_host(effective_bound_host) and insecure_local_opt_in

    # Never allow anonymous startup on any non-loopback interface (0.0.0.0, ::, LAN IP).
    if not is_loopback_host(effective_bound_host) and (anon_allowed or not has_any_auth):
        raise RuntimeError(
            "REFUSING_INSECURE_NON_LOOPBACK_STARTUP: configure OIDC JWKS, K8s TokenReview, "
            "or static bearer authentication before binding beyond loopback."
        )

    class AskRequest(BaseModel):
        question: str = Field(..., min_length=1, max_length=2000)
        limit: int = Field(default=8, ge=1, le=50)

    class DynamicEventRequest(BaseModel):
        event_type: str = Field(default="event", min_length=1, max_length=120)
        payload: dict[str, Any] = Field(default_factory=dict)

    class ScopeUpsertRequest(BaseModel):
        id: str = Field(..., min_length=1, max_length=80)
        name: str = Field(..., min_length=1, max_length=160)
        description: str = ""
        tiers: list[str] = Field(default_factory=lambda: ["company", "group", "personal"])
        sources: list[str] = Field(default_factory=lambda: ["omnibus-kg"])

    class NodeUpsertRequest(BaseModel):
        tier: str = Field(default="personal")
        node: dict[str, Any]

    class EdgeUpsertRequest(BaseModel):
        tier: str = Field(default="personal")
        edge: dict[str, Any]

    class NodeDeleteRequest(BaseModel):
        node_id: str = Field(..., min_length=1)

    class LeaseIssueRequest(BaseModel):
        subject: str = Field(default="")
        user_rank: int | None = Field(default=None, ge=0, le=100)
        user_compartments: list[str] | None = Field(default=None)
        host_id: str = "workstation"
        machine_id: str = ""
        agent_id: str = "omnibus-client"
        host_max_rank: int = Field(default=100, ge=0, le=100)

    @asynccontextmanager
    async def _lifespan(_app: Any) -> AsyncIterator[None]:
        svc.start_live_poller()
        try:
            yield
        finally:
            svc.stop_live_poller()

    app = FastAPI(
        title="Omnibus v2 API",
        version=get_runtime_version(),
        description="Multi-replica Knowledge Graph, Backstage, OpsCryer, and MLS Sync API.",
        lifespan=_lifespan,
    )
    app.state.omnibus_service = svc
    app.state.authz_policy = policy

    def _apply_security_headers(response: Any) -> Any:
        for hdr, val in _SECURITY_HEADERS.items():
            response.headers.setdefault(hdr, val)
        return response

    def _get_identity(request: Request) -> dict[str, Any]:
        ident = getattr(request.state, "auth_identity", None)
        if not isinstance(ident, dict):
            raise HTTPException(status_code=401, detail="Unauthorized.")
        return ident

    def _require_writer(request: Request) -> dict[str, Any]:
        ident = _get_identity(request)
        if not ident.get("is_writer"):
            raise HTTPException(status_code=403, detail="Forbidden: writer role required.")
        return ident

    def _effective_clearance(request: Request, rank: int | None, compartments: str) -> SecurityLabel:
        ident = _get_identity(request)
        verified: SecurityLabel = ident["clearance"]
        if rank is None and not str(compartments or "").strip():
            return verified
        comps = (
            frozenset(c.strip().lower() for c in str(compartments).split(",") if c.strip())
            if str(compartments or "").strip()
            else verified.compartments
        )
        req_rank = verified.rank if rank is None else int(rank)
        # Never allow caller query parameters to escalate above server-verified IdP/K8s clearance.
        return policy.clamp_clearance(verified, SecurityLabel(req_rank, comps))

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next: Any) -> Any:
        host_header = request.headers.get("host")
        if not is_allowed_host_header(
            host_header,
            bound_host=effective_bound_host,
            extra_allowed=effective_allowed_hosts or None,
        ):
            return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "Forbidden Host header."}))

        # Enforce CSRF Origin check and 64 KiB body limit on mutating HTTP methods.
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not is_allowed_origin(request.headers.get("origin"), effective_allowed_origins or None):
                return _apply_security_headers(JSONResponse(status_code=403, content={"detail": "Forbidden Origin header."}))
            content_len = request.headers.get("content-length")
            if content_len and content_len.isdigit() and int(content_len) > MAX_POST_BODY_BYTES:
                return _apply_security_headers(JSONResponse(status_code=413, content={"detail": "Payload exceeds 64 KiB limit."}))
            body_bytes = await request.body()
            if len(body_bytes) > MAX_POST_BODY_BYTES:
                return _apply_security_headers(JSONResponse(status_code=413, content={"detail": "Payload exceeds 64 KiB limit."}))

        if not (request.method == "GET" and request.url.path in _PUBLIC_GET_ENDPOINTS):
            auth_res = is_live_api_authorized(
                dict(request.headers),
                static_tokens=tokens,
                oidc_verifier=effective_oidc,
                k8s_reviewer=effective_k8s_reviewer,
                allow_anonymous=anon_allowed,
            )
            if not auth_res.get("authenticated"):
                return _apply_security_headers(
                    JSONResponse(
                        status_code=401,
                        content={"detail": "Unauthorized."},
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                )
            identity = policy.resolve_identity(auth_res)
            request.state.auth_identity = identity

            client_ip = request.client.host if request.client else "local"
            rl = svc.check_delegated_rate_limit(
                f"http:{identity['subject']}:{client_ip}",
                limit=rate_limit_per_min,
                window_sec=60.0,
            )
            if not rl["allowed"]:
                return _apply_security_headers(
                    JSONResponse(
                        status_code=429,
                        content={"detail": "Rate limit exceeded.", "retry_after_seconds": rl["retry_after_seconds"]},
                    )
                )

        response = await call_next(request)
        return _apply_security_headers(response)

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return svc.healthz()

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        return svc.readyz()

    @app.get("/api/status")
    def api_status() -> dict[str, Any]:
        return svc.status()

    @app.get("/api/v1/scopes")
    def get_scopes() -> dict[str, Any]:
        return svc.list_scopes()

    @app.post("/api/v1/scopes")
    def post_scope(request: Request, body: ScopeUpsertRequest) -> dict[str, Any]:
        _require_writer(request)
        return svc.upsert_scope(body.model_dump())

    @app.get("/api/v1/graph/sources")
    def get_sources() -> dict[str, Any]:
        return svc.list_graph_sources()

    @app.post("/api/v1/graph/sources/refresh")
    @app.post("/api/v1/graph/refresh")
    def post_sources_refresh(request: Request, force: bool = Query(default=False)) -> dict[str, Any]:
        _require_writer(request)
        return svc.refresh_graph_sources(force=force)

    @app.get("/api/v1/harvesters")
    def get_harvesters() -> dict[str, Any]:
        return svc.list_harvesters()

    @app.get("/api/v1/ask")
    def get_ask(
        request: Request,
        q: str = Query(..., min_length=1, max_length=2000),
        limit: int = Query(default=8, ge=1, le=50),
        live: int = Query(default=0, ge=0, le=1),
        rank: int | None = Query(default=None, ge=0, le=100),
        compartments: str = Query(default=""),
    ) -> dict[str, Any]:
        return svc.ask(
            q,
            limit=limit,
            clearance=_effective_clearance(request, rank, compartments),
            live=bool(live),
            delegated_tokens=extract_delegated_tokens(dict(request.headers)),
        )

    @app.post("/api/v1/ask")
    def post_ask(
        request: Request,
        body: AskRequest,
        live: int = Query(default=0, ge=0, le=1),
        rank: int | None = Query(default=None, ge=0, le=100),
        compartments: str = Query(default=""),
    ) -> dict[str, Any]:
        return svc.ask(
            body.question,
            limit=body.limit,
            clearance=_effective_clearance(request, rank, compartments),
            live=bool(live),
            delegated_tokens=extract_delegated_tokens(dict(request.headers)),
        )

    @app.get("/api/v1/opscryer/graph")
    def get_opscryer_graph(
        request: Request,
        scope: str | None = Query(default=None),
        live: int = Query(default=0, ge=0, le=1),
        rank: int | None = Query(default=None, ge=0, le=100),
        compartments: str = Query(default=""),
    ) -> dict[str, Any]:
        return svc.opscryer_graph(
            clearance=_effective_clearance(request, rank, compartments),
            scope_id=scope,
            live=bool(live),
            delegated_tokens=extract_delegated_tokens(dict(request.headers)),
        )

    @app.get("/api/v1/graph/catalog")
    def get_graph_catalog(
        request: Request,
        scope: str | None = Query(default=None),
        live: int = Query(default=0, ge=0, le=1),
        rank: int | None = Query(default=None, ge=0, le=100),
        compartments: str = Query(default=""),
    ) -> dict[str, Any]:
        return svc.graph_catalog(
            clearance=_effective_clearance(request, rank, compartments),
            scope_id=scope,
            live=bool(live),
            delegated_tokens=extract_delegated_tokens(dict(request.headers)),
        )

    @app.get("/api/v1/backstage/entities")
    def get_backstage_entities(
        request: Request,
        format: str = Query(default="json"),  # noqa: A002
        namespace: str = Query(default="default"),
        rank: int | None = Query(default=None, ge=0, le=100),
        compartments: str = Query(default=""),
    ) -> Any:
        result = svc.backstage_entities(
            fmt=format,
            namespace=namespace,
            clearance=_effective_clearance(request, rank, compartments),
        )
        if result["format"] == "yaml":
            return PlainTextResponse(content=result["content"], media_type="application/yaml")
        return result

    @app.post("/api/v1/telemetry/refresh")
    def post_telemetry_refresh(request: Request, force: bool = Query(default=False)) -> dict[str, Any]:
        _require_writer(request)
        return svc.refresh_telemetry(force=force)

    @app.get("/api/v1/graph/dynamic-event")
    def get_dynamic_events(since_sequence: int = Query(default=0, ge=0)) -> dict[str, Any]:
        return svc.list_dynamic_events(since_sequence=since_sequence)

    @app.post("/api/v1/graph/dynamic-event")
    def post_dynamic_event(request: Request, body: DynamicEventRequest) -> dict[str, Any]:
        _require_writer(request)
        return svc.record_dynamic_event({"event_type": body.event_type, **body.payload})

    @app.get("/api/v1/config")
    def get_central_config() -> dict[str, Any]:
        return svc.central_config()

    @app.post("/api/v1/lease")
    def post_central_lease(request: Request, body: LeaseIssueRequest) -> dict[str, Any]:
        ident = _get_identity(request)
        verified: SecurityLabel = ident["clearance"]
        req_rank = verified.rank if body.user_rank is None else int(body.user_rank)
        req_comps = (
            verified.compartments
            if body.user_compartments is None
            else frozenset(str(c).strip().lower() for c in body.user_compartments if str(c).strip())
        )
        # Always bind lease subject and downward-clamped clearance to the server-verified caller identity.
        clamped = policy.clamp_clearance(verified, SecurityLabel(req_rank, req_comps))
        return svc.central_issue_lease(
            subject=str(ident["subject"]),
            user_rank=clamped.rank,
            user_compartments=sorted(clamped.compartments),
            host_id=(body.machine_id or body.host_id or "workstation"),
            host_max_rank=body.host_max_rank,
        )

    @app.get("/api/v1/slice")
    def get_central_slice(
        request: Request,
        rank: int | None = Query(default=None, ge=0, le=100),
        compartments: str = Query(default=""),
        tier: str | None = Query(default=None),
    ) -> dict[str, Any]:
        ident = _get_identity(request)
        eff = _effective_clearance(request, rank, compartments)
        payload = svc.central_get_slice(rank=eff.rank, compartments=sorted(eff.compartments), tier=tier)
        return {**payload, "subject": str(ident["subject"])}

    @app.post("/api/v1/nodes")
    def post_central_node(request: Request, body: NodeUpsertRequest) -> dict[str, Any]:
        _require_writer(request)
        try:
            return svc.central_upsert_node(body.node, tier=body.tier)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/edges")
    def post_central_edge(request: Request, body: EdgeUpsertRequest) -> dict[str, Any]:
        _require_writer(request)
        try:
            return svc.central_add_edge(body.edge, tier=body.tier)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/nodes/delete")
    def post_central_node_delete(request: Request, body: NodeDeleteRequest) -> dict[str, Any]:
        _require_writer(request)
        return svc.central_delete_node(body.node_id)

    return app


def serve_api(
    *,
    host: str = "127.0.0.1",
    port: int = 8091,
    workers: int = 1,
    dsn_or_dir: str | None = None,
) -> None:
    """Launch the Omnibus v2 FastAPI service using Uvicorn."""
    try:
        import uvicorn  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Uvicorn is missing. Install with: pip install 'omnibus-engine[server]'"
        ) from exc

    if dsn_or_dir:
        os.environ["OMNIBUS_STORE_DSN"] = dsn_or_dir
    if workers > 1:
        # Propagate host into factory workers so non-loopback auth guards cannot be bypassed.
        os.environ["OMNIBUS_BIND_HOST"] = host
        uvicorn.run(
            "omnibus_engine.api.app:create_app",
            factory=True,
            host=host,
            port=int(port),
            workers=int(workers),
        )
    else:
        app = create_app(bound_host=host)
        app.state.omnibus_service.start_live_poller()
        uvicorn.run(app, host=host, port=int(port))
