# SPDX-License-Identifier: Apache-2.0
"""Omnibus central sync service, MLS writer enforcement, lease verification, and AEAD local cache."""

from __future__ import annotations

import base64
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import ssl
import threading
import time
from typing import Any, Callable, Iterable, Mapping
from urllib import error as urllib_error, parse as urllib_parse, request as urllib_request

import jwt

from omnibus_engine.harvesters._http import guarded_urlopen
from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.platform.crypto import MIN_RSA_KEY_BITS, rsa
from omnibus_engine.security.boundary_linter import enforce_graph_boundary_gate
from omnibus_engine.security.mls_lattice import (
    AccessLease, ClassificationPolicyRegistry, HostRating, MLSViolationError, SecurityLabel, issue_access_lease, verify_access_lease,
)
from omnibus_engine.store.factory import read_json_safe, write_json_atomic
from omnibus_engine.store.protocol import OmnibusStateStore

SLICE_SCHEMA_VERSION = "omnibus-central-slice/v1"
CACHE_SCHEMA_VERSION = "omnibus-local-cache/v1"
CACHE_ENVELOPE_FILE = "slice.aead.json"
CACHE_MANIFEST_FILE = "manifest.json"
LEASE_HEADER = "X-Omnibus-Lease"
LEGACY_LEASE_HEADER = "X-Brain-Lease"
LEASE_SECRET_ENV = "OMNIBUS_CENTRAL_LEASE_SECRET"
LEGACY_LEASE_SECRET_ENV = "BRAIN_CENTRAL_LEASE_SECRET"
LOCAL_CACHE_KEY_ENV = "OMNIBUS_LOCAL_CACHE_KEY"
DEFAULT_TOKEN_ENV = "OMNIBUS_OIDC_TOKEN"
CENTRAL_TIERS = ("company", "group")
MAX_FETCH_BYTES = 1024 * 1024
MAX_SLICE_BYTES = 16 * 1024 * 1024
MIN_LEASE_SECRET_BYTES = 32
_UNREACHABLE_LABEL = SecurityLabel(100, frozenset({"__malformed_classification__"}))
_MLS_CARRIER_KEYS = ("security_label", "mls_label", "mls", "classification")


class OIDCVerificationError(PermissionError):
    """Raised when an ID token or lease fails signature or claim validation."""


class CentralSyncError(RuntimeError):
    """Raised by the client when the central server rejects or fails a request."""

    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class CentralWriteError(ValueError):
    """Raised for invalid (400) central write requests."""


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode((segment + "=" * (-len(segment) % 4)).encode("ascii"))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def is_loopback_host_addr(host: str) -> bool:
    cleaned = str(host or "").strip().strip("[]").lower()
    try:
        return cleaned == "localhost" or ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def require_secure_url(url: str, allow_insecure_http: bool = False) -> str:
    parsed = urllib_parse.urlparse(str(url or "").strip())
    if parsed.scheme == "https" and parsed.hostname:
        return parsed.geturl()
    # Plain HTTP is only permitted for loopback dev servers or explicit --allow-insecure-http opt-in.
    if parsed.scheme == "http" and parsed.hostname and (is_loopback_host_addr(parsed.hostname) or allow_insecure_http):
        return parsed.geturl()
    raise ValueError(f"Refusing non-HTTPS URL '{url}' (only loopback http is allowed without opt-in)")


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """Refuse HTTP redirects so bearer tokens, leases, and OIDC requests never follow 3xx hops."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib_error.URLError(f"HTTP redirects are forbidden (HTTP {code})")


def build_no_redirect_opener(ssl_context: ssl.SSLContext | None) -> urllib_request.OpenerDirector:
    return urllib_request.build_opener(urllib_request.HTTPHandler(), urllib_request.HTTPSHandler(context=ssl_context), _NoRedirectHandler())


def _fetch_json(url: str, timeout: float, ssl_context: ssl.SSLContext | None) -> dict[str, Any]:
    req = urllib_request.Request(url, headers={"Accept": "application/json"})
    with build_no_redirect_opener(ssl_context).open(req, timeout=timeout) as resp:  # noqa: S310
        raw = resp.read(MAX_FETCH_BYTES + 1)
    if len(raw) > MAX_FETCH_BYTES:
        raise ValueError(f"Response from {url} exceeds {MAX_FETCH_BYTES} bytes")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object from {url}")
    return data


def _claim_values(claims: Mapping[str, Any], dotted_path: str) -> list[str]:
    node: Any = claims
    for part in str(dotted_path or "").split("."):
        if not isinstance(node, Mapping):
            return []
        node = node.get(part)
    return [node] if isinstance(node, str) else ([str(v) for v in node if isinstance(v, (str, int))] if isinstance(node, list) else [])


def _label_from_dict(raw: Any) -> SecurityLabel:
    if not isinstance(raw, Mapping):
        return SecurityLabel(0)
    comps = frozenset(str(c).strip().lower() for c in (raw.get("compartments") or []) if str(c).strip())
    return SecurityLabel(rank=int(raw.get("rank", 0)), compartments=comps)


def classification_label(attrs: Any, default_label: SecurityLabel) -> SecurityLabel:
    """Return a node/edge MLS label; malformed classifications fail closed (unreachable)."""
    if not isinstance(attrs, Mapping):
        return default_label
    raw = attrs.get("classification") if "classification" in attrs else attrs.get("security_label")
    if raw is None:
        return default_label
    try:
        return _label_from_dict(raw) if isinstance(raw, Mapping) else _UNREACHABLE_LABEL
    except (TypeError, ValueError):
        return _UNREACHABLE_LABEL


class CentralOIDCVerifier:
    """Rotating JWKS RS256 OIDC ID-token verifier backed by PyJWT + PyCA cryptography."""

    def __init__(
        self, issuer: str, audience: str, *, jwks_uri: str = "", allow_insecure_http: bool = False,
        ssl_context: ssl.SSLContext | None = None, jwks_fetcher: Callable[[], dict[str, Any]] | None = None,
        leeway_seconds: float = 60.0, ttl_seconds: float = 300.0,
    ) -> None:
        if not issuer or not audience:
            raise ValueError("OIDC issuer and audience are required.")
        self.issuer = require_secure_url(issuer, allow_insecure_http).rstrip("/")
        self.audience, self.jwks_uri = audience, jwks_uri
        self.allow_insecure_http, self.ssl_context = bool(allow_insecure_http), ssl_context
        self.leeway, self._ttl, self._custom_fetcher = float(leeway_seconds), float(ttl_seconds), jwks_fetcher
        self._lock, self._keys, self._fetched_at = threading.Lock(), {}, 0.0

    def _fetch_jwks(self) -> dict[str, Any]:
        if self._custom_fetcher is not None:
            return self._custom_fetcher()
        uri = self.jwks_uri or str(_fetch_json(f"{self.issuer}/.well-known/openid-configuration", 10.0, self.ssl_context).get("jwks_uri") or "")
        return _fetch_json(require_secure_url(uri, self.allow_insecure_http), 10.0, self.ssl_context)

    def _refresh(self, now: float) -> None:
        parsed: dict[str, Any] = {}
        for entry in self._fetch_jwks().get("keys") or []:
            # Accept only RSA signing keys using RS256 (or unspecified use/alg) meeting MIN_RSA_KEY_BITS.
            if not isinstance(entry, dict) or entry.get("kty") != "RSA" or entry.get("use") not in (None, "sig") or entry.get("alg") not in (None, "RS256"):
                continue
            key_obj = jwt.PyJWK.from_dict(entry).key
            if not (isinstance(key_obj, rsa.RSAPublicKey) and key_obj.key_size < MIN_RSA_KEY_BITS):
                parsed[str(entry.get("kid") or "")] = key_obj
        self._keys, self._fetched_at = parsed, now

    def _get_key(self, kid: str) -> Any:
        now = time.time()
        with self._lock:
            if not self._keys or now - self._fetched_at > self._ttl:
                self._refresh(now)
            key = self._keys.get(kid)
            if key is None and now - self._fetched_at >= 5.0:
                self._refresh(now)
                key = self._keys.get(kid)
            # Single-key JWKS fallback when the token header omits kid.
            if key is None and not kid and len(self._keys) == 1:
                key = next(iter(self._keys.values()))
            return key

    def verify(self, token: str) -> dict[str, Any]:
        cleaned = str(token or "").strip()
        if cleaned.count(".") != 2:
            raise OIDCVerificationError("malformed token")
        try:
            header = jwt.get_unverified_header(cleaned)
        except jwt.PyJWTError as exc:
            raise OIDCVerificationError("undecodable token") from exc
        if header.get("alg") != "RS256":
            raise OIDCVerificationError(f"unsupported alg '{header.get('alg')}'")
        key = self._get_key(str(header.get("kid") or ""))
        if key is None:
            raise OIDCVerificationError("unknown signing key")
        try:
            opts = {"require": ["exp", "sub"], "verify_signature": True, "verify_exp": True, "verify_iss": True, "verify_aud": True}
            claims = jwt.decode(cleaned, key, algorithms=["RS256"], audience=self.audience, issuer=self.issuer, leeway=self.leeway, options=opts)
        except (jwt.PyJWTError, TypeError, ValueError) as exc:
            raise OIDCVerificationError(str(exc)) from exc
        if not str(claims.get("sub") or "").strip():
            raise OIDCVerificationError("missing sub")
        return dict(claims)


@dataclass
class CentralSyncPolicy:
    """Authoritative central server OIDC + MLS clearance policy."""

    issuer: str
    audience: str
    jwks_uri: str = ""
    groups_claim: str = "groups"
    default_label: SecurityLabel = field(default_factory=lambda: SecurityLabel(0))
    group_mappings: dict[str, SecurityLabel] = field(default_factory=dict)
    unlabeled_node_label: SecurityLabel = field(default_factory=lambda: SecurityLabel(10))
    stream_only_min_rank: int = 40
    lease_ttl_seconds: int = 900
    writer_groups: tuple[str, ...] = ()
    client_id: str = ""
    allow_insecure_http: bool = False

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CentralSyncPolicy":
        oidc, mappings_raw = data.get("oidc") or {}, data.get("group_mappings") or {}
        if not isinstance(mappings_raw, Mapping):
            raise ValueError("group_mappings must be an object mapping group -> {rank, compartments}")
        return cls(
            issuer=str(oidc.get("issuer") or ""), audience=str(oidc.get("audience") or ""),
            jwks_uri=str(oidc.get("jwks_uri") or ""), groups_claim=str(data.get("groups_claim") or "groups"),
            default_label=_label_from_dict(data.get("default_label")),
            group_mappings={str(g): _label_from_dict(lbl) for g, lbl in mappings_raw.items()},
            unlabeled_node_label=_label_from_dict(data.get("unlabeled_node_label") or {"rank": 10}),
            stream_only_min_rank=int(data.get("stream_only_min_rank", 40)), lease_ttl_seconds=int(data.get("lease_ttl_seconds", 900)),
            writer_groups=tuple(str(g) for g in (data.get("writer_groups") or ())),
            client_id=str(oidc.get("client_id") or oidc.get("audience") or ""), allow_insecure_http=bool(oidc.get("allow_insecure_http", False)),
        )

    def public_client_config(self) -> dict[str, Any]:
        return {"schema_version": "omnibus-central-config/v1", "issuer": self.issuer, "client_id": self.client_id, "audience": self.audience, "scope": "openid profile offline_access"}

    def can_write(self, claims: Mapping[str, Any]) -> bool:
        return bool(self.writer_groups) and bool(set(_claim_values(claims, self.groups_claim)) & set(self.writer_groups))

    def clearance_for_claims(self, claims: Mapping[str, Any]) -> SecurityLabel:
        label = self.default_label
        for group in _claim_values(claims, self.groups_claim):
            mapped = self.group_mappings.get(group)
            if mapped is not None:
                label = label.join(mapped)
        return label


def load_central_policy(path: Path) -> CentralSyncPolicy:
    return CentralSyncPolicy.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def _iter_nodes(graph_doc: Mapping[str, Any]) -> Iterable[tuple[str, dict[str, Any]]]:
    nodes = graph_doc.get("nodes")
    if isinstance(nodes, dict):
        yield from ((str(nid), attrs) for nid, attrs in nodes.items() if isinstance(attrs, dict))
    elif isinstance(nodes, list):
        yield from ((str(attrs["id"]), attrs) for attrs in nodes if isinstance(attrs, dict) and attrs.get("id"))


def build_filtered_slice(
    graph_doc: Mapping[str, Any], clearance: SecurityLabel,
    unlabeled_node_label: SecurityLabel, stream_only_min_rank: int = 40,
) -> dict[str, Any]:
    """Return strictly dominated nodes/edges with zero withheld IDs or counts."""
    visible: dict[str, dict[str, Any]] = {}
    for node_id, attrs in _iter_nodes(graph_doc):
        label = classification_label(attrs, unlabeled_node_label)
        if not clearance.dominates(label):
            continue
        out = deepcopy(attrs)
        out.pop("id", None)
        out["classification"], out["storage"] = label.to_dict(), ("stream_only" if label.rank >= stream_only_min_rank else "cacheable")
        visible[node_id] = out
    # Keep edge only when both endpoints and edge label are dominated by caller clearance.
    edges = [
        deepcopy(e) for e in (graph_doc.get("edges") or [])
        if isinstance(e, dict) and str(e.get("source") or "") in visible and str(e.get("target") or "") in visible
        and clearance.dominates(classification_label(e, SecurityLabel(0)))
    ]
    return {
        "schema_version": SLICE_SCHEMA_VERSION, "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "clearance": clearance.to_dict(), "stream_only_min_rank": int(stream_only_min_rank), "nodes": visible, "edges": edges,
    }


def encode_lease_header(lease_dict: Mapping[str, Any]) -> str:
    return _b64url_encode(json.dumps(dict(lease_dict), sort_keys=True, separators=(",", ":")).encode("utf-8"))


def decode_lease_header(raw: str) -> AccessLease:
    data = json.loads(_b64url_decode(str(raw or "").strip()))
    if not isinstance(data, dict):
        raise ValueError("malformed lease payload")
    return AccessLease(
        lease_id=str(data["lease_id"]), subject=str(data["subject"]), host_id=str(data["host_id"]),
        effective_label=_label_from_dict(data.get("effective_label")), issued_at=str(data["issued_at"]),
        expires_at=str(data["expires_at"]), signature=str(data["signature"]),
    )


class GraphStore:
    """Serialized read-modify-write authoritative graph store."""

    def __init__(self) -> None:
        self._lock = threading.RLock()

    def _read(self) -> dict[str, Any]:
        raise NotImplementedError

    def _write(self, doc: dict[str, Any]) -> None:
        raise NotImplementedError

    def audit(self, entry: dict[str, Any]) -> None:
        pass

    def load(self) -> dict[str, Any]:
        with self._lock:
            return self._read()

    def mutate(self, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            doc = deepcopy(self._read())
            raw_nodes = doc.get("nodes")
            if isinstance(raw_nodes, list):
                doc["nodes"] = {str(n["id"]): {k: v for k, v in n.items() if k != "id"} for n in raw_nodes if isinstance(n, dict) and n.get("id")}
            elif not isinstance(raw_nodes, dict):
                doc["nodes"] = {}
            doc.setdefault("edges", [])
            result = fn(doc)
            self._write(doc)
            return result


class MemoryGraphStore(GraphStore):
    def __init__(self, doc: dict[str, Any] | None = None) -> None:
        super().__init__()
        self.doc = deepcopy(doc) if doc else {"nodes": {}, "edges": []}
        self.audit_log: list[dict[str, Any]] = []

    def _read(self) -> dict[str, Any]:
        return self.doc

    def _write(self, doc: dict[str, Any]) -> None:
        self.doc = doc

    def audit(self, entry: dict[str, Any]) -> None:
        self.audit_log.append(dict(entry))


class FileGraphStore(GraphStore):
    """JSON-file authoritative graph store with atomic updates and JSONL audit log."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path, self.audit_path = Path(path), Path(path).with_name(f"{Path(path).name}.audit.jsonl")
        self._mtime: float | None = None
        self._doc: dict[str, Any] = {"nodes": {}, "edges": []}

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"nodes": {}, "edges": []}
        mtime = self.path.stat().st_mtime
        if self._mtime != mtime:
            loaded = read_json_safe(self.path, None)
            self._doc, self._mtime = (loaded if isinstance(loaded, dict) else {"nodes": {}, "edges": []}), mtime
        return self._doc

    def _write(self, doc: dict[str, Any]) -> None:
        write_json_atomic(self.path, doc)
        self._doc, self._mtime = doc, self.path.stat().st_mtime

    def audit(self, entry: dict[str, Any]) -> None:
        with self._lock:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            get_platform_adapter().chmod_if_supported(self.audit_path, 0o600)


class CentralSyncService:
    """Authoritative MLS-enforced Central Sync server logic (leases, slices, guarded writes)."""

    def __init__(self, policy: CentralSyncPolicy, verifier: CentralOIDCVerifier, lease_secret: bytes, graph_store: GraphStore) -> None:
        if len(lease_secret or b"") < MIN_LEASE_SECRET_BYTES:
            raise ValueError(f"lease secret must be at least {MIN_LEASE_SECRET_BYTES} bytes")
        self.policy, self.verifier, self._lease_secret, self.store = policy, verifier, bytes(lease_secret), graph_store

    def authenticate(self, authorization_header: str) -> dict[str, Any]:
        scheme, _, token = str(authorization_header or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise OIDCVerificationError("missing bearer token")
        return self.verifier.verify(token.strip())

    def issue_lease(self, claims: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        user_label = self.policy.clearance_for_claims(claims)
        host_label = user_label.meet(_label_from_dict(request["host_label"])) if isinstance(request.get("host_label"), Mapping) else user_label
        agent_label = user_label.meet(_label_from_dict(request["agent_label"])) if isinstance(request.get("agent_label"), Mapping) else user_label
        return issue_access_lease(
            subject=str(claims["sub"]), user_clearance=user_label,
            host_rating=HostRating(host_id=str(request.get("machine_id") or "workstation")[:128], max_label=host_label.meet(agent_label)),
            signing_key=self._lease_secret, ttl_seconds=self.policy.lease_ttl_seconds,
        ).to_dict()

    def _verified_clearance(self, claims: Mapping[str, Any], lease_header: str) -> tuple[AccessLease, SecurityLabel]:
        try:
            lease = decode_lease_header(lease_header)
        except (KeyError, TypeError, ValueError) as exc:
            raise OIDCVerificationError("malformed lease") from exc
        if not verify_access_lease(lease, self._lease_secret):
            raise OIDCVerificationError("lease invalid or expired")
        if lease.subject != str(claims.get("sub")):
            raise OIDCVerificationError("lease subject does not match token subject")
        # Meet lease clearance with live OIDC claims so group revocation applies immediately.
        return lease, lease.effective_label.meet(self.policy.clearance_for_claims(claims))

    def slice_for(self, claims: Mapping[str, Any], lease_header: str) -> dict[str, Any]:
        lease, clearance = self._verified_clearance(claims, lease_header)
        result = build_filtered_slice(self.store.load(), clearance, self.policy.unlabeled_node_label, self.policy.stream_only_min_rank)
        result["lease_exp_epoch"] = datetime.fromisoformat(lease.expires_at.replace("Z", "+00:00")).timestamp()
        result["subject"], result["can_write"] = lease.subject, self.policy.can_write(claims)
        return result

    def _writer_clearance(self, claims: Mapping[str, Any], lease_header: str) -> SecurityLabel:
        _, clearance = self._verified_clearance(claims, lease_header)
        if not self.policy.can_write(claims):
            raise OIDCVerificationError("caller is not in a writer group")
        return clearance

    def _audit(self, claims: Mapping[str, Any], action: str, node_id: str, label: SecurityLabel | None) -> None:
        self.store.audit({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "sub": str(claims.get("sub")), "action": action, "node_id": node_id, "label": label.to_dict() if label is not None else None})

    def upsert_node(self, claims: Mapping[str, Any], lease_header: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clearance = self._writer_clearance(claims, lease_header)
        node_id, tier = str(body.get("node_id") or "").strip(), str(body.get("tier") or "").strip()
        if not node_id:
            raise CentralWriteError("node_id is required")
        if tier not in CENTRAL_TIERS:
            raise CentralWriteError(f"central tier must be one of {CENTRAL_TIERS}")
        raw_attrs = dict(body.get("attrs") or {}) if isinstance(body.get("attrs"), Mapping) else {}
        raw_label = body.get("classification")
        new_label = _label_from_dict(raw_label) if isinstance(raw_label, Mapping) else self.policy.unlabeled_node_label
        if not clearance.dominates(new_label):
            raise OIDCVerificationError("cannot write above own clearance")
        filtered_attrs = {k: v for k, v in raw_attrs.items() if k not in {"classification", "security_label"}}
        attrs = {"label": node_id, "kind": "knowledge_article", **filtered_attrs, "tier": tier, "classification": new_label.to_dict(), "updated_by": str(claims.get("sub"))}
        edges = body.get("edges") if isinstance(body.get("edges"), list) else []

        def _apply(doc: dict[str, Any]) -> dict[str, Any]:
            existing = doc["nodes"].get(node_id)
            if isinstance(existing, dict):
                old_label = classification_label(existing, self.policy.unlabeled_node_label)
                # Overwriting requires visibility and must never downgrade classification without declassification.
                if not clearance.dominates(old_label) or not new_label.dominates(old_label):
                    raise OIDCVerificationError("cannot overwrite or downgrade this node")
            new_edges: list[dict[str, str]] = []
            for spec in edges:
                target, relation = str((spec or {}).get("target") or "").strip(), str((spec or {}).get("relation") or "").strip()
                target_attrs = doc["nodes"].get(target)
                # Reject edge attachment if relation is blank or target node is missing or above caller clearance.
                if not relation or not isinstance(target_attrs, dict) or not clearance.dominates(classification_label(target_attrs, self.policy.unlabeled_node_label)):
                    raise OIDCVerificationError("edge target missing or not visible")
                new_edges.append({"source": node_id, "target": target, "relation": relation})
            doc["nodes"][node_id] = attrs
            for edge in new_edges:
                if edge not in doc["edges"]:
                    doc["edges"].append(edge)
            return {"ok": True, "node_id": node_id, "created": existing is None, "edges_added": len(new_edges)}

        res = self.store.mutate(_apply)
        self._audit(claims, "upsert_node", node_id, new_label)
        return res

    def add_edge(self, claims: Mapping[str, Any], lease_header: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clearance = self._writer_clearance(claims, lease_header)
        src, dst, relation = str(body.get("source") or "").strip(), str(body.get("target") or "").strip(), str(body.get("relation") or "").strip()
        # Require distinct non-empty endpoints and a non-empty relation name.
        if not src or not dst or not relation or src == dst:
            raise CentralWriteError("source, target, and relation are required and must differ")

        def _apply(doc: dict[str, Any]) -> dict[str, Any]:
            for nid in (src, dst):
                attrs = doc["nodes"].get(nid)
                if not isinstance(attrs, dict) or not clearance.dominates(classification_label(attrs, self.policy.unlabeled_node_label)):
                    raise OIDCVerificationError("edge endpoint missing or not visible")
            edge = {"source": src, "target": dst, "relation": relation}
            added = edge not in doc["edges"]
            if added:
                doc["edges"].append(edge)
            return {"ok": True, "edge": edge, "added": added}

        res = self.store.mutate(_apply)
        self._audit(claims, "add_edge", f"{src}->{dst}", None)
        return res

    def remove_node(self, claims: Mapping[str, Any], lease_header: str, body: Mapping[str, Any]) -> dict[str, Any]:
        clearance = self._writer_clearance(claims, lease_header)
        node_id = str(body.get("node_id") or "").strip()

        def _apply(doc: dict[str, Any]) -> dict[str, Any]:
            attrs = doc["nodes"].get(node_id)
            # Identical error for missing and invisible nodes prevents hidden-ID existence probing.
            if not isinstance(attrs, dict) or not clearance.dominates(classification_label(attrs, self.policy.unlabeled_node_label)):
                raise OIDCVerificationError("node missing or not visible")
            kept_edges, visible_removed = [], 0
            for e in doc["edges"]:
                if not isinstance(e, dict) or node_id not in (e.get("source"), e.get("target")):
                    kept_edges.append(e)
                    continue
                other_attrs = doc["nodes"].get(str(e.get("target") if e.get("source") == node_id else e.get("source")))
                # Count removed edges only when peer node and edge label are visible to caller clearance.
                if isinstance(other_attrs, dict) and clearance.dominates(classification_label(other_attrs, self.policy.unlabeled_node_label)) and clearance.dominates(classification_label(e, SecurityLabel(0))):
                    visible_removed += 1
            doc["nodes"].pop(node_id)
            doc["edges"] = kept_edges
            return {"ok": True, "node_id": node_id, "edges_removed": visible_removed}

        res = self.store.mutate(_apply)
        self._audit(claims, "remove_node", node_id, None)
        return res


# Re-export client/AEAD helpers from central_client; override policy/service/client/cache with hardened versions.
from omnibus_engine.api.central_client import (  # noqa: E402, F401
    CentralOmnibusClient as _BaseCentralOmnibusClient, CentralOmnibusService as _BaseCentralOmnibusService,
    CentralPolicy as _BaseCentralPolicy, CentralSyncClient, central_kg_write, central_mode_settings,
    filter_local_tier_paths, is_central_mode, load_aead_local_cache, load_central_view, load_local_cache,
    purge_aead_local_cache, purge_local_cache, search_central_graph, split_central_slice, sync_aead_local_cache,
)


def _resolve_mls_item_label(item: Mapping[str, Any], registry: ClassificationPolicyRegistry) -> SecurityLabel:
    """Resolve and monotonically join all 4 MLS label carrier keys; fail closed on malformed values."""
    item_label = SecurityLabel(0)
    for key in _MLS_CARRIER_KEYS:
        if key not in item or item.get(key) is None:
            continue
        try:
            item_label = item_label.join(registry.resolve_label(item.get(key)))
        except (ValueError, TypeError) as exc:
            # Fail closed on malformed MLS carrier values so they can never downgrade to public.
            raise MLSViolationError(f"Malformed MLS label in '{key}': {exc}") from exc
    return item_label


@dataclass(frozen=True)
class CentralPolicy(_BaseCentralPolicy):
    """Governance policy for store-backed Omnibus sync endpoints."""

    enforce_mr_policy: bool = False


class CentralOmnibusClient(_BaseCentralOmnibusClient):
    """SSRF-guarded HTTP client enforcing redirect validation and bounded reads."""

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        self._guard.validate_outbound_url(url)
        headers = {"Accept": "application/json", **({"Authorization": f"Bearer {self._token}"} if self._token else {})}
        raw_body = json.dumps(body, sort_keys=True).encode("utf-8") if body is not None else None
        if raw_body is not None:
            headers["Content-Type"] = "application/json"
        if self._fetcher is not None:
            status, resp_bytes = self._fetcher(method, url, headers, raw_body)
        else:
            status, resp_bytes = guarded_urlopen(urllib_request.Request(url, data=raw_body, headers=headers, method=method), guard=self._guard, timeout=10.0)
        return {"status": status, "data": json.loads(resp_bytes.decode("utf-8")) if resp_bytes else {}}


class CentralOmnibusService(_BaseCentralOmnibusService):
    """Store-backed Omnibus lease, MLS slice, and policy/boundary/clearance-enforced KG service."""

    def __init__(self, store: OmnibusStateStore, *, signing_key: bytes, policy: CentralPolicy | None = None, registry: ClassificationPolicyRegistry | None = None) -> None:
        super().__init__(store, signing_key=signing_key, policy=policy or CentralPolicy(), registry=registry)

    def _validate_write_tier(self, tier: str) -> str:
        norm_tier = str(tier or "").strip().lower()
        allowed = {str(t).strip().lower() for t in self.policy.allowed_tiers if str(t).strip()}
        if not norm_tier or norm_tier not in allowed:
            raise ValueError(f"Unsupported KG tier '{tier}'. Allowed tiers: {sorted(allowed)}.")
        if norm_tier == "personal" and not self.policy.allow_personal_writes:
            raise PermissionError("Personal tier writes are disabled by CentralPolicy.")
        # Block direct writes to shared tiers only when explicit MR enforcement is opted in.
        if norm_tier != "personal" and getattr(self.policy, "enforce_mr_policy", False) and self.policy.require_mr_for_shared_tiers:
            raise PermissionError(f"Direct write to shared tier '{norm_tier}' requires a Merge Request.")
        return norm_tier

    def _resolve_item_label(self, item: Mapping[str, Any]) -> SecurityLabel:
        return _resolve_mls_item_label(item, self._registry)

    def _assert_clearance_dominates(self, clearance: SecurityLabel, item: Mapping[str, Any], *, context: str) -> None:
        item_label = self._resolve_item_label(item)
        if not clearance.dominates(item_label):
            raise MLSViolationError(f"Caller clearance {clearance.to_dict()} does not dominate {context} label {item_label.to_dict()}.")

    def _assert_existing_dominates(self, clearance: SecurityLabel, node_id: str, *, label_prefix: str) -> None:
        existing = self._store.get_kg_node(node_id) if node_id else None
        if existing is not None:
            self._assert_clearance_dominates(clearance, existing, context=f"{label_prefix} '{node_id}'")

    def upsert_node(self, node: dict[str, Any], *, tier: str = "personal", clearance: SecurityLabel | None = None) -> dict[str, Any]:
        norm_tier = self._validate_write_tier(tier)
        enforce_graph_boundary_gate({"nodes": [node]}, target_tier=norm_tier)
        if clearance is not None:
            self._assert_clearance_dominates(clearance, node, context="incoming node")
            self._assert_existing_dominates(clearance, str(node.get("id") or "").strip(), label_prefix="existing node")
        saved = self._store.upsert_kg_node({**node, "tier": norm_tier}, tier=norm_tier)
        self._store.append_dynamic_event({"event_type": "kg_node_upserted", "node_id": saved["id"], "tier": norm_tier})
        return saved

    def add_edge(self, edge: dict[str, Any], *, tier: str = "personal", clearance: SecurityLabel | None = None) -> dict[str, Any]:
        norm_tier = self._validate_write_tier(tier)
        enforce_graph_boundary_gate({"edges": [edge]}, target_tier=norm_tier)
        if clearance is not None:
            self._assert_clearance_dominates(clearance, edge, context="incoming edge")
            for ep in (str(edge.get("source") or edge.get("from") or "").strip(), str(edge.get("target") or edge.get("to") or "").strip()):
                self._assert_existing_dominates(clearance, ep, label_prefix="endpoint node")
        saved = self._store.add_kg_edge({**edge, "tier": norm_tier}, tier=norm_tier)
        self._store.append_dynamic_event({"event_type": "kg_edge_added", "source": saved["source"], "target": saved["target"], "tier": norm_tier})
        return saved

    def delete_node(self, node_id: str, *, clearance: SecurityLabel | None = None) -> bool:
        if clearance is not None:
            self._assert_existing_dominates(clearance, node_id, label_prefix="existing node")
        deleted = self._store.delete_kg_node(node_id)
        if deleted:
            self._store.append_dynamic_event({"event_type": "kg_node_deleted", "node_id": node_id})
        return deleted


def split_slice_by_storage(
    slice_payload: dict[str, Any], *, registry: ClassificationPolicyRegistry | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Partition slice nodes by storage mode across all 4 MLS carrier keys (fail-closed)."""
    reg = registry or ClassificationPolicyRegistry()
    buckets: dict[str, list[dict[str, Any]]] = {"plain": [], "aead_envelope": [], "remote_only_enclave": []}
    for node in slice_payload.get("nodes", []):
        if not isinstance(node, dict):
            continue
        try:
            mode = reg.storage_mode_for(_resolve_mls_item_label(node, reg))
        except MLSViolationError:
            # Fail closed: malformed MLS labels are isolated in remote_only_enclave, never plain.
            mode = "remote_only_enclave"
        buckets.setdefault(mode, []).append(node)
    return buckets


def sync_local_cache(cache_path: Path, slice_payload: dict[str, Any]) -> dict[str, Any]:
    """Persist only plain-eligible nodes and plain-endpoint edges to local disk cache."""
    buckets = split_slice_by_storage(slice_payload)
    plain_ids = {str(n["id"]) for n in buckets["plain"] if isinstance(n, dict) and n.get("id")}
    # Drop edges referencing AEAD or remote_only_enclave nodes so excluded IDs never leak to local disk.
    safe_edges = [
        e for e in slice_payload.get("edges", [])
        if isinstance(e, dict) and str(e.get("source") or e.get("from") or "") in plain_ids and str(e.get("target") or e.get("to") or "") in plain_ids
    ]
    safe_cache = {
        "schema_version": "2.0.0", "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "graph_revision": slice_payload.get("graph_revision", ""), "nodes": buckets["plain"], "edges": safe_edges,
        "excluded_aead_count": len(buckets["aead_envelope"]), "excluded_enclave_count": len(buckets["remote_only_enclave"]),
    }
    write_json_atomic(Path(cache_path), safe_cache)
    return safe_cache
