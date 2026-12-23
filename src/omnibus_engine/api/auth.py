# SPDX-License-Identifier: Apache-2.0
"""Industrial-strength API authentication (PyJWT OIDC JWKS, K8s TokenReview, static bearer)."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import ssl
import threading
import time
from typing import Any, Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import jwt
from jwt import PyJWK, PyJWKClient, PyJWTError

from omnibus_engine.platform.crypto import MIN_RSA_KEY_BITS, rsa, serialization
from omnibus_engine.security.mls_lattice import is_forbidden_ssrf_ip

MAX_POST_BODY_BYTES = 65536
ALLOWED_ASYMMETRIC_ALGS: tuple[str, ...] = ("RS256", "PS256", "ES256", "EdDSA")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_FORBIDDEN_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "metadata", "instance-data"})
_DELEGATED_HEADER_MAP: dict[str, str] = {
    "x-gitlab-token": "gitlab",
    "x-k8s-token": "kubernetes",
    "x-harbor-token": "harbor",
    "x-prometheus-token": "prometheus",
    "x-backstage-token": "backstage",
    "x-omnibus-delegated-token": "default",
    "x-opscryer-delegated-token": "default",
    "x-brain-delegated-token": "default",
}
_DELEGATED_JSON_HEADERS = frozenset({"x-omnibus-delegated-tokens", "x-brain-delegated-tokens"})


def is_loopback_host(host: str | None) -> bool:
    """Return True iff ``host`` is a strictly local loopback bind address."""
    norm = str(host or "").strip().lower()
    return norm in _LOOPBACK_HOSTS


def _enforce_key_strength(key_obj: Any) -> None:
    """Reject weak RSA keys (< 2048 bits) regardless of source (pinned JWK or remote JWKS)."""
    if isinstance(key_obj, rsa.RSAPublicKey) and key_obj.key_size < MIN_RSA_KEY_BITS:
        raise PermissionError(
            f"OIDC_WEAK_RSA_KEY: RSA key size {key_obj.key_size} is below minimum {MIN_RSA_KEY_BITS} bits."
        )


def _validate_https_url(url: str, *, allow_http_loopback: bool = False) -> str:
    """Require strict https:// URLs for remote OIDC discovery and JWKS endpoints."""
    cleaned = str(url or "").strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    if not host or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Invalid OIDC endpoint URL: {cleaned!r}")
    if is_forbidden_ssrf_ip(host) or host in _FORBIDDEN_METADATA_HOSTS:
        raise ValueError(f"OIDC endpoint host is blocked by SSRF policy: {cleaned!r}")
    # Permit plain http:// only on loopback when explicitly enabled for local test IdPs.
    if scheme == "https":
        return cleaned
    if allow_http_loopback and scheme == "http" and host in _LOOPBACK_HOSTS:
        return cleaned
    raise ValueError(f"OIDC endpoint URL must use https:// (got {scheme!r}): {cleaned!r}")


def _extract_idp_groups(claims: Mapping[str, Any]) -> list[str]:
    """Extract normalized group/role strings from OIDC claims (Keycloak, Okta, Entra, Authentik)."""
    groups: set[str] = set()
    for key in ("groups", "roles"):
        val = claims.get(key)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    groups.add(item.strip())
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, Mapping) and isinstance(realm_access.get("roles"), list):
        for item in realm_access["roles"]:
            if isinstance(item, str) and item.strip():
                groups.add(item.strip())
    return sorted(groups)


@dataclass
class JWKSKeySet:
    """In-memory JWKS key set backed by PyJWT ``PyJWK`` and PyCA ``cryptography``."""

    keys_by_kid: dict[str, tuple[str, Any]] = field(default_factory=dict)

    def register_public_key(self, kid: str, key_or_pem: Any) -> None:
        key_obj = (
            serialization.load_pem_public_key(key_or_pem.encode("utf-8") if isinstance(key_or_pem, str) else key_or_pem)
            if isinstance(key_or_pem, (str, bytes))
            else key_or_pem
        )
        _enforce_key_strength(key_obj)
        self.keys_by_kid[str(kid)] = ("asymmetric", key_obj)

    def register_jwk(self, jwk_dict: Mapping[str, Any]) -> None:
        kid = str(jwk_dict.get("kid") or "default")
        parsed = PyJWK.from_dict(dict(jwk_dict))
        _enforce_key_strength(parsed.key)
        self.keys_by_kid[kid] = ("asymmetric", parsed.key)

    @classmethod
    def from_jwks_dict(cls, jwks_doc: Mapping[str, Any]) -> "JWKSKeySet":
        ks = cls()
        for entry in jwks_doc.get("keys") or []:
            if isinstance(entry, Mapping):
                ks.register_jwk(entry)
        return ks

    def register_hmac(self, kid: str, secret: bytes) -> None:
        raw = bytes(secret)
        if len(raw) < 32:
            raise ValueError("HMAC key must be at least 32 bytes (256 bits).")
        self.keys_by_kid[str(kid)] = ("hmac", raw)

    def get(self, kid: str) -> tuple[str, Any] | None:
        return self.keys_by_kid.get(str(kid))


class OIDCTokenVerifier:
    """Industry-standard OIDC JWT verifier backed strictly by ``PyJWT[crypto]`` and ``PyJWKClient``.

    Enforces explicit asymmetric algorithm pinning by default (RS256/PS256/ES256/EdDSA),
    rejects ``alg: none`` and symmetric/asymmetric algorithm confusion, enforces RSA >= 2048 bits,
    and constructs fresh per-call decode options to prevent options-dict mutation bugs.
    """

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks: JWKSKeySet | None = None,
        jwks_uri: str | None = None,
        algorithms: tuple[str, ...] = ALLOWED_ASYMMETRIC_ALGS,
        clock_skew_seconds: int = 30,
        jwks_cache_ttl_seconds: int = 300,
        ssl_context: ssl.SSLContext | None = None,
        allow_symmetric_hmac: bool = False,
        allow_http_loopback: bool = False,
    ) -> None:
        if jwks is None and not (jwks_uri and str(jwks_uri).strip()):
            raise ValueError("OIDCTokenVerifier requires either an in-memory JWKSKeySet or a remote jwks_uri.")
        algs = tuple(str(a).strip() for a in algorithms if str(a).strip())
        if not algs:
            raise ValueError("At least one explicit JWT verification algorithm must be specified.")
        if any(a.lower() == "none" for a in algs):
            raise ValueError("Unsecured JWT algorithm 'none' is strictly prohibited.")
        has_hmac = any(a.upper().startswith("HS") for a in algs)
        has_asym = any(not a.upper().startswith("HS") for a in algs)
        # Never allow mixing symmetric HS* and asymmetric RS*/ES*/PS*/EdDSA algorithms (blocks alg confusion).
        if has_hmac and has_asym:
            raise ValueError("Cannot mix symmetric HMAC (HS*) and asymmetric algorithms in the same verifier.")
        if has_hmac and not allow_symmetric_hmac:
            raise ValueError("Symmetric HMAC algorithms require explicit opt-in (allow_symmetric_hmac=True).")

        self.issuer = str(issuer or "").strip()
        self.audience = str(audience or "").strip()
        self.algorithms = algs
        self.allow_symmetric_hmac = bool(allow_symmetric_hmac)
        self.clock_skew_seconds = max(0, int(clock_skew_seconds))
        self.jwks = jwks
        self._jwk_client: PyJWKClient | None = None
        if jwks_uri and str(jwks_uri).strip():
            safe_uri = _validate_https_url(str(jwks_uri), allow_http_loopback=allow_http_loopback)
            self._jwk_client = PyJWKClient(
                safe_uri,
                cache_keys=True,
                lifespan=max(30, int(jwks_cache_ttl_seconds)),
                timeout=5,
                ssl_context=ssl_context,
            )

    def _resolve_signing_key(self, token: str) -> Any:
        try:
            header = jwt.get_unverified_header(token)
        except PyJWTError as exc:
            raise ValueError(f"Malformed JWT header: {exc}") from exc

        alg = str(header.get("alg") or "")
        if alg not in self.algorithms:
            raise PermissionError(f"OIDC_ALG_NOT_ALLOWED: Token algorithm '{alg}' not in {self.algorithms}.")

        if self._jwk_client is not None:
            try:
                signing_key = self._jwk_client.get_signing_key_from_jwt(token)
            except PyJWTError as exc:
                raise PermissionError(f"OIDC_JWKS_KEY_LOOKUP_FAILED: {exc}") from exc
            _enforce_key_strength(signing_key.key)
            return signing_key.key

        assert self.jwks is not None
        kid = str(header.get("kid") or "default")
        entry = self.jwks.get(kid)
        if entry is None:
            raise PermissionError(f"OIDC_UNKNOWN_KID: Key '{kid}' not present in JWKS.")
        kind, key_obj = entry
        # Enforce strict key-type separation between symmetric HMAC and asymmetric public keys.
        if kind == "hmac" and not self.allow_symmetric_hmac:
            raise PermissionError("OIDC_HMAC_DISABLED: Symmetric key rejected by asymmetric verifier.")
        if kind == "asymmetric" and self.allow_symmetric_hmac:
            raise PermissionError("OIDC_KEY_TYPE_MISMATCH: Asymmetric key rejected by HMAC verifier.")
        _enforce_key_strength(key_obj)
        return key_obj

    def verify(self, token: str, *, now_epoch: float | None = None) -> dict[str, Any]:
        """Verify JWT signature and standard OIDC claims via PyJWT and return normalized identity."""
        cleaned = str(token or "").strip()
        if cleaned.count(".") != 2:
            raise ValueError("Malformed JWT token.")
        signing_key = self._resolve_signing_key(cleaned)

        # Always construct a fresh options dict per call (immune to CVE-2026-101917 options reuse).
        decode_options: dict[str, Any] = {
            "require": ["exp", "sub"],
            "verify_signature": True,
            "verify_exp": True,
            "verify_nbf": True,
            "verify_iss": bool(self.issuer),
            "verify_aud": bool(self.audience),
        }
        if now_epoch is not None:
            # Explicit clock override for deterministic unit testing while preserving full signature/iss/aud checks.
            decode_options["verify_exp"] = False
            decode_options["verify_nbf"] = False

        # Accept exact issuer or trailing-slash-trimmed variant for IdPs that emit trailing slashes (e.g. Authentik).
        iss_check: Any = list(dict.fromkeys([self.issuer, self.issuer.rstrip("/")])) if self.issuer else None
        try:
            claims = jwt.decode(
                cleaned,
                signing_key,
                algorithms=list(self.algorithms),
                audience=self.audience or None,
                issuer=iss_check,
                leeway=self.clock_skew_seconds,
                options=decode_options,
            )
        except (PyJWTError, TypeError) as exc:
            raise PermissionError(f"OIDC_TOKEN_INVALID: {exc}") from exc

        subject = str(claims.get("sub") or "").strip() if isinstance(claims.get("sub"), str) else ""
        if not subject:
            raise PermissionError("OIDC_TOKEN_INVALID: Token 'sub' claim must be a non-empty string.")

        if now_epoch is not None:
            now = float(now_epoch)
            exp = float(claims.get("exp", 0))
            if exp + self.clock_skew_seconds < now:
                raise PermissionError("OIDC_TOKEN_EXPIRED")
            if "nbf" in claims and float(claims["nbf"]) - self.clock_skew_seconds > now:
                raise PermissionError("OIDC_TOKEN_NOT_YET_VALID")

        return {
            "authenticated": True,
            "mode": "oidc_jwks",
            "subject": subject,
            "groups": _extract_idp_groups(claims),
            "claims": claims,
        }


def discover_oidc_jwks_uri(
    issuer: str,
    *,
    ca_file: str | None = None,
    allow_http_loopback: bool = False,
    timeout: float = 5.0,
) -> str:
    """Resolve ``jwks_uri`` from standard OIDC Discovery (``/.well-known/openid-configuration``)."""
    safe_issuer = _validate_https_url(issuer.rstrip("/"), allow_http_loopback=allow_http_loopback)
    discovery_url = f"{safe_issuer}/.well-known/openid-configuration"
    ssl_ctx = ssl.create_default_context(cafile=ca_file) if (ca_file and Path(ca_file).is_file()) else ssl.create_default_context()
    req = Request(discovery_url, headers={"Accept": "application/json"}, method="GET")
    with urlopen(req, timeout=timeout, context=ssl_ctx) as resp:  # noqa: S310
        doc = json.loads(resp.read().decode("utf-8"))
    jwks_uri = str(doc.get("jwks_uri") or "").strip()
    if not jwks_uri:
        raise ValueError(f"OIDC discovery document at '{discovery_url}' did not specify 'jwks_uri'.")
    return _validate_https_url(jwks_uri, allow_http_loopback=allow_http_loopback)


def build_oidc_verifier_from_env(env: Mapping[str, str] | None = None) -> OIDCTokenVerifier | None:
    """Construct an asymmetric OIDC JWKS verifier from ``OMNIBUS_OIDC_*`` env vars."""
    source = os.environ if env is None else env
    issuer = str(source.get("OMNIBUS_OIDC_ISSUER") or "").strip()
    if not issuer:
        return None
    audience = str(source.get("OMNIBUS_OIDC_AUDIENCE") or "omnibus-api").strip()
    ca_file = str(source.get("OMNIBUS_OIDC_CA_FILE") or source.get("SSL_CERT_FILE") or "").strip() or None
    ssl_ctx = ssl.create_default_context(cafile=ca_file) if (ca_file and Path(ca_file).is_file()) else ssl.create_default_context()
    jwks_uri = str(source.get("OMNIBUS_OIDC_JWKS_URI") or "").strip()
    if not jwks_uri:
        jwks_uri = discover_oidc_jwks_uri(issuer, ca_file=ca_file)
    raw_algs = str(source.get("OMNIBUS_OIDC_ALGORITHMS") or "").strip()
    algs = (
        tuple(a.strip() for a in raw_algs.split(",") if a.strip())
        if raw_algs
        else ALLOWED_ASYMMETRIC_ALGS
    )
    return OIDCTokenVerifier(
        issuer=issuer,
        audience=audience,
        jwks_uri=jwks_uri,
        algorithms=algs,
        ssl_context=ssl_ctx,
    )


def is_truthy_env(value: str | None) -> bool:
    """Return True iff an environment variable string represents an enabled flag."""
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def parse_allowed_hosts_env(env: Mapping[str, str] | None = None) -> set[str]:
    """Parse comma-separated allowed HTTP Host entries from ``OMNIBUS_ALLOWED_HOSTS``."""
    source = os.environ if env is None else env
    raw = str(source.get("OMNIBUS_ALLOWED_HOSTS") or "").strip()
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def resolve_configured_auth_modes(env: Mapping[str, str] | None = None) -> list[str]:
    """Return ordered list of enabled Live API bearer auth modes."""
    source = os.environ if env is None else env
    raw = str(source.get("OMNIBUS_LIVE_API_AUTH_MODES") or source.get("OMNIBUS_API_AUTH_MODES") or "").strip()
    if raw:
        return [m.strip().lower() for m in raw.split(",") if m.strip()]
    modes: list[str] = []
    if source.get("OMNIBUS_API_TOKEN", "").strip() or source.get("OMNIBUS_LIVE_API_TOKEN", "").strip():
        modes.append("static_token")
    if source.get("OMNIBUS_OIDC_ISSUER", "").strip():
        modes.append("oidc_jwks")
    if is_truthy_env(source.get("OMNIBUS_K8S_TOKENREVIEW_ENABLED")) or Path(
        "/var/run/secrets/kubernetes.io/serviceaccount/token"
    ).is_file():
        modes.append("k8s_tokenreview")
    return modes


def build_k8s_token_reviewer(
    env: Mapping[str, str] | None = None,
    *,
    opener: Callable[[Request, ssl.SSLContext | None, float], tuple[int, bytes]] | None = None,
    cache_ttl_seconds: float = 30.0,
) -> Callable[[str], dict[str, Any] | None]:
    """Build a fail-closed Kubernetes ``authentication.k8s.io/v1`` TokenReview verifier."""
    source = os.environ if env is None else env
    k8s_host = str(source.get("KUBERNETES_SERVICE_HOST") or "").strip()
    k8s_port = str(source.get("KUBERNETES_SERVICE_PORT") or "443").strip()
    api_server = str(source.get("OMNIBUS_K8S_API_SERVER") or "").strip().rstrip("/")
    if not api_server and k8s_host:
        host_fmt = f"[{k8s_host}]" if ":" in k8s_host and not k8s_host.startswith("[") else k8s_host
        api_server = f"https://{host_fmt}:{k8s_port}"
    if api_server and opener is None:
        api_server = _validate_https_url(api_server, allow_http_loopback=True).rstrip("/")
    review_url = f"{api_server}/apis/authentication.k8s.io/v1/tokenreviews" if api_server else ""

    reviewer_token_file = Path(
        str(source.get("OMNIBUS_K8S_REVIEWER_TOKEN_FILE") or "/var/run/secrets/kubernetes.io/serviceaccount/token")
    )
    ca_file_raw = str(source.get("OMNIBUS_K8S_CA_FILE") or "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt").strip()
    audience = str(source.get("OMNIBUS_K8S_TOKENREVIEW_AUDIENCE") or "omnibus-live-api").strip()
    allowed_subjects = {
        s.strip()
        for s in str(source.get("OMNIBUS_K8S_ALLOWED_SUBJECTS") or "").split(",")
        if s.strip()
    }
    lock = threading.Lock()
    verdict_cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def _read_reviewer_token() -> str:
        explicit = str(source.get("OMNIBUS_K8S_REVIEWER_TOKEN") or "").strip()
        if explicit:
            return explicit
        try:
            return reviewer_token_file.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def _review(candidate_token: str) -> dict[str, Any] | None:
        cleaned = candidate_token.strip()
        if not cleaned or not review_url:
            return {"authenticated": False, "reason": "k8s_tokenreview_unconfigured"}

        digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
        now = time.monotonic()
        with lock:
            cached = verdict_cache.get(digest)
            if cached is not None and cached[0] > now:
                return dict(cached[1])

        reviewer_token = _read_reviewer_token()
        if not reviewer_token:
            return {"authenticated": False, "reason": "reviewer_token_missing"}

        spec: dict[str, Any] = {"token": cleaned}
        if audience:
            spec["audiences"] = [audience]
        payload = json.dumps(
            {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": spec}
        ).encode("utf-8")
        req = Request(
            review_url,
            data=payload,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {reviewer_token}",
            },
            method="POST",
        )
        ssl_ctx: ssl.SSLContext | None = None
        if ca_file_raw and Path(ca_file_raw).is_file():
            ssl_ctx = ssl.create_default_context(cafile=ca_file_raw)
        elif opener is None:
            ssl_ctx = ssl.create_default_context()

        try:
            if opener is not None:
                status_code, body_bytes = opener(req, ssl_ctx, 5.0)
            else:
                with urlopen(req, timeout=5.0, context=ssl_ctx) as resp:  # noqa: S310
                    status_code = int(getattr(resp, "status", 200))
                    body_bytes = resp.read()
        except (HTTPError, URLError, OSError, ValueError):
            return {"authenticated": False, "reason": "tokenreview_unreachable"}

        if status_code < 200 or status_code >= 300:
            return {"authenticated": False, "reason": f"tokenreview_http_{status_code}"}
        try:
            doc = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except ValueError:
            return {"authenticated": False, "reason": "tokenreview_invalid_json"}

        status_block = doc.get("status") if isinstance(doc, dict) else {}
        if not isinstance(status_block, dict) or not status_block.get("authenticated"):
            return {"authenticated": False, "reason": "tokenreview_rejected"}

        user_block = status_block.get("user") if isinstance(status_block.get("user"), dict) else {}
        username = str(user_block.get("username") or "").strip()
        groups = [str(g) for g in (user_block.get("groups") or []) if str(g).strip()]
        if allowed_subjects and username not in allowed_subjects:
            return {"authenticated": False, "reason": "subject_not_allowed", "username": username}

        verdict = {"authenticated": True, "username": username or "k8s-serviceaccount", "groups": groups}
        if cache_ttl_seconds > 0:
            with lock:
                if len(verdict_cache) >= 256:
                    verdict_cache.clear()
                verdict_cache[digest] = (now + cache_ttl_seconds, verdict)
        return dict(verdict)

    return _review


def has_configured_live_api_auth(env: Mapping[str, str] | None = None) -> bool:
    """Return True iff at least one bearer authentication provider is configured."""
    return len(resolve_configured_auth_modes(env)) > 0


def verify_live_api_bearer(
    token: str,
    *,
    static_tokens: set[str] | None = None,
    oidc_verifier: OIDCTokenVerifier | None = None,
    k8s_reviewer: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Verify a Bearer credential across static_token, oidc_jwks, and k8s_tokenreview."""
    candidate = token.strip()
    if not candidate:
        return {"authenticated": False, "reason": "missing_bearer"}

    for allowed in static_tokens or set():
        if allowed and hmac.compare_digest(candidate, allowed):
            return {"authenticated": True, "mode": "static_token", "subject": "static-operator", "groups": ["admin"]}

    if oidc_verifier is not None:
        try:
            return oidc_verifier.verify(candidate)
        except (ValueError, PermissionError):
            pass

    if k8s_reviewer is not None:
        reviewed = k8s_reviewer(candidate)
        if isinstance(reviewed, dict) and reviewed.get("authenticated"):
            return {
                "authenticated": True,
                "mode": "k8s_tokenreview",
                "subject": str(reviewed.get("username") or "k8s-serviceaccount"),
                "groups": list(reviewed.get("groups") or []),
            }

    return {"authenticated": False, "reason": "invalid_bearer"}


def is_allowed_host_header(
    host_header: str | None,
    *,
    bound_host: str = "127.0.0.1",
    extra_allowed: set[str] | None = None,
) -> bool:
    """Prevent DNS-rebinding attacks by validating the HTTP Host header."""
    if not host_header:
        return False
    host = host_header.strip().lower()
    host_only = (host.split("]", 1)[0] + "]") if host.startswith("[") else host.split(":", 1)[0]
    allowed = {"localhost", "127.0.0.1", "[::1]", "testserver", bound_host.lower()}
    wildcards: set[str] = set()
    if extra_allowed:
        for raw_entry in extra_allowed:
            cleaned = raw_entry.strip().lower()
            if not cleaned:
                continue
            if cleaned.startswith("*.") and len(cleaned) > 2:
                wildcards.add(cleaned[1:])
            else:
                allowed.add(cleaned)
    if bound_host == "0.0.0.0":
        if not extra_allowed:
            return bool(host_only) and "/" not in host_only and " " not in host_only
        if host_only.endswith(".svc.cluster.local") or host_only.endswith(".cluster.local"):
            return True
        try:
            ip_val = ipaddress.ip_address(host_only.strip("[]"))
            # Permit RFC1918/loopback kubelet probe and ClusterIP literals while blocking link-local IMDS IPs.
            if (ip_val.is_private or ip_val.is_loopback) and not (
                ip_val.is_link_local or ip_val.is_multicast or ip_val.is_unspecified
            ):
                return True
        except ValueError:
            pass
    if host_only in allowed:
        return True
    return any(host_only.endswith(suffix) and len(host_only) > len(suffix) for suffix in wildcards)


def is_allowed_origin(origin_header: str | None, allowed_origins: set[str] | None = None) -> bool:
    """Validate Origin header strictly via RFC-3986 parsing for mutating CSRF-sensitive requests."""
    if not origin_header:
        return True
    raw = origin_header.strip()
    if raw.lower() == "null" or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower()
    # Reject non-HTTP(S) schemes, credentials, paths/queries/fragments, or missing hostnames.
    if (
        scheme not in {"http", "https"}
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        return False
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    normalized_no_port = f"{scheme}://{host}"
    default_port = 80 if scheme == "http" else 443
    normalized_exact = normalized_no_port if (port is None or port == default_port) else f"{normalized_no_port}:{port}"

    default_local_bases = {"http://127.0.0.1", "http://localhost", "http://[::1]", "http://testserver"}
    if normalized_no_port in default_local_bases:
        return True
    if allowed_origins:
        cleaned_allowed = {o.strip().rstrip("/").lower() for o in allowed_origins if o.strip()}
        return normalized_exact in cleaned_allowed or normalized_no_port in cleaned_allowed
    return False


def extract_delegated_tokens(headers: Mapping[str, str]) -> dict[str, str]:
    """Extract optional per-request delegated upstream tokens without mutating headers."""
    tokens: dict[str, str] = {}
    for key, val in headers.items():
        low = key.lower()
        raw_val = str(val or "").strip()
        if not raw_val:
            continue
        if low in _DELEGATED_JSON_HEADERS and len(raw_val) <= 8192:
            try:
                parsed = json.loads(raw_val)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                for provider, tok in parsed.items():
                    if isinstance(provider, str) and isinstance(tok, str) and provider.strip() and tok.strip():
                        tokens.setdefault(provider.strip().lower(), tok.strip())
            continue
        mapped = _DELEGATED_HEADER_MAP.get(low)
        if mapped:
            # Prefer canonical X-Omnibus-Delegated-Token over legacy aliases when both appear.
            if mapped == "default" and low == "x-omnibus-delegated-token":
                tokens[mapped] = raw_val
            else:
                tokens.setdefault(mapped, raw_val)
    return tokens


def is_live_api_authorized(
    headers: Mapping[str, str],
    *,
    static_tokens: set[str] | None = None,
    oidc_verifier: OIDCTokenVerifier | None = None,
    k8s_reviewer: Callable[[str], dict[str, Any] | None] | None = None,
    allow_anonymous: bool = False,
) -> dict[str, Any]:
    """Authorize an HTTP request header map and return identity claims."""
    auth_header = ""
    for k, v in headers.items():
        if k.lower() == "authorization":
            auth_header = str(v).strip()
            break
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        return verify_live_api_bearer(
            token,
            static_tokens=static_tokens,
            oidc_verifier=oidc_verifier,
            k8s_reviewer=k8s_reviewer,
        )
    if allow_anonymous:
        return {"authenticated": True, "mode": "anonymous", "subject": "local-dev", "groups": []}
    return {"authenticated": False, "reason": "missing_authorization_header"}
