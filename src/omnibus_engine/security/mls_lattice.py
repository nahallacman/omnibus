# SPDX-License-Identifier: Apache-2.0
"""Multi-Level Security (MLS) Bell-LaPadula lattice and lease policy engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

_AWS_IMDS_V6_NET = ipaddress.ip_network("fd00:ec2::/32")
_ALIBABA_IMDS_V4 = ipaddress.ip_address("100.100.100.200")
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_TRANSLATED_NET = ipaddress.ip_network("0:0:0:0:ffff:0:0:0/96")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")
_UNSAFE_LEASE_CHARS = frozenset({"|", "\r", "\n", "\x00"})
_UNSAFE_COMP_CHARS = frozenset({"|", ",", "\r", "\n", "\x00"})
_FORBIDDEN_LOCAL_URL_SCHEMES = frozenset({"file", "javascript", "data", "vbscript"})
_SAFE_DNS_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_NUMERIC_OR_HEX_LABEL_RE = re.compile(r"^(?:\d+|0x[0-9a-f]+)$", re.IGNORECASE)


class MLSViolationError(PermissionError):
    """Raised when an operation violates Bell-LaPadula MLS lattice rules."""


class LeaseExpiredError(MLSViolationError):
    """Raised when an access lease has expired or failed verification."""


@dataclass(frozen=True, order=False)
class SecurityLabel:
    """Lattice element ``(rank, compartments)`` with Bell-LaPadula dominance."""

    rank: int = 0
    compartments: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if isinstance(self.rank, bool):
            raise ValueError("SecurityLabel rank cannot be a boolean.")
        norm_rank = int(self.rank)
        if norm_rank < 0 or norm_rank > 100:
            raise ValueError(f"SecurityLabel rank must be in [0, 100], got {norm_rank}")
        if isinstance(self.compartments, (str, bytes)):
            raise TypeError("SecurityLabel compartments must be a collection of strings, not str or bytes.")
        cleaned_comps: set[str] = set()
        for raw_comp in self.compartments:
            comp = str(raw_comp).strip().lower()
            if not comp:
                continue
            if any(ch in _UNSAFE_COMP_CHARS for ch in comp):
                raise ValueError(f"SecurityLabel compartment contains forbidden delimiter characters: {comp!r}")
            cleaned_comps.add(comp)
        object.__setattr__(self, "rank", norm_rank)
        object.__setattr__(self, "compartments", frozenset(cleaned_comps))

    def dominates(self, other: SecurityLabel) -> bool:
        """Return True iff ``self >= other`` in the MLS lattice."""
        return self.rank >= other.rank and other.compartments.issubset(self.compartments)

    def join(self, other: SecurityLabel) -> SecurityLabel:
        """Least upper bound (high-water mark) of two labels."""
        return SecurityLabel(
            rank=max(self.rank, other.rank),
            compartments=self.compartments | other.compartments,
        )

    def meet(self, other: SecurityLabel) -> SecurityLabel:
        """Greatest lower bound of two labels."""
        return SecurityLabel(
            rank=min(self.rank, other.rank),
            compartments=self.compartments & other.compartments,
        )

    def to_dict(self) -> dict[str, Any]:
        return {"rank": self.rank, "compartments": sorted(self.compartments)}

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | SecurityLabel | None) -> SecurityLabel:
        if isinstance(raw, cls):
            return raw
        if not isinstance(raw, dict):
            return cls(0, frozenset())
        comps = raw.get("compartments") or ()
        if isinstance(comps, (str, bytes)) or not isinstance(comps, (list, tuple, set, frozenset)):
            raise ValueError("MLS compartments must be a collection of strings.")
        raw_rank = raw.get("rank")
        if raw_rank is None:
            raw_rank = raw.get("classification_rank", 0)
        if isinstance(raw_rank, bool):
            raise ValueError("MLS rank cannot be a boolean.")
        return cls(rank=int(raw_rank), compartments=frozenset(comps))


@dataclass(frozen=True)
class RankBandPolicy:
    """Storage and egress policy bound to a minimum MLS rank."""

    name: str
    min_rank: int
    max_rank: int
    storage_mode: str  # "plain" | "aead_envelope" | "remote_only_enclave"
    allow_external_cloud: bool
    require_human_quorum_to_lower: bool = False


DEFAULT_RANK_BANDS: tuple[RankBandPolicy, ...] = (
    RankBandPolicy("public", 0, 9, "plain", allow_external_cloud=True),
    RankBandPolicy("internal", 10, 19, "plain", allow_external_cloud=True),
    RankBandPolicy("confidential", 20, 29, "aead_envelope", allow_external_cloud=False, require_human_quorum_to_lower=True),
    RankBandPolicy("restricted", 30, 39, "aead_envelope", allow_external_cloud=False, require_human_quorum_to_lower=True),
    RankBandPolicy("secret", 40, 49, "remote_only_enclave", allow_external_cloud=False, require_human_quorum_to_lower=True),
    RankBandPolicy("top_secret", 50, 100, "remote_only_enclave", allow_external_cloud=False, require_human_quorum_to_lower=True),
)

_BAND_BY_NAME: dict[str, RankBandPolicy] = {b.name: b for b in DEFAULT_RANK_BANDS}


class ClassificationPolicyRegistry:
    """Resolves label aliases and storage/egress bands from rank."""

    def __init__(self, bands: Iterable[RankBandPolicy] = DEFAULT_RANK_BANDS) -> None:
        self._bands = tuple(sorted(bands, key=lambda b: b.min_rank))
        self._by_name = {b.name.lower(): b for b in self._bands}

    def band_for_rank(self, rank: int) -> RankBandPolicy:
        for band in self._bands:
            if band.min_rank <= rank <= band.max_rank:
                return band
        return self._bands[-1]

    def resolve_label(self, raw: str | dict[str, Any] | SecurityLabel | None) -> SecurityLabel:
        if raw is None:
            return SecurityLabel(0)
        if isinstance(raw, SecurityLabel):
            return raw
        if isinstance(raw, dict):
            has_rank = "rank" in raw or "classification_rank" in raw
            raw_name = raw.get("classification") if raw.get("classification") is not None else raw.get("level")
            if has_rank:
                rank_label = SecurityLabel.from_dict(raw)
                # Fail closed on conflicting rank + classification fields by taking their monotonic join.
                if raw_name is not None and str(raw_name).strip():
                    band_name = str(raw_name).strip().lower()
                    band = self._by_name.get(band_name)
                    if band is None:
                        raise ValueError(f"Unknown classification label '{band_name}'.")
                    return rank_label.join(SecurityLabel(rank=band.min_rank))
                return rank_label
            name = str(raw_name or "public").strip().lower()
            comps = raw.get("compartments") or ()
            if isinstance(comps, (str, bytes)) or not isinstance(comps, (list, tuple, set, frozenset)):
                raise ValueError("Malformed MLS compartments container.")
            band = self._by_name.get(name)
            if band is None:
                raise ValueError(f"Unknown classification label '{name}'.")
            return SecurityLabel(rank=band.min_rank, compartments=frozenset(comps))
        if isinstance(raw, str):
            text = raw.strip().lower()
            if not text:
                return SecurityLabel(0)
            parts = [p.strip() for p in text.split(":") if p.strip()]
            if not parts:
                raise ValueError(f"Malformed MLS label '{raw}'.")
            head = parts[0]
            comps = frozenset(parts[1:]) if len(parts) > 1 else frozenset()
            if head.isdigit():
                return SecurityLabel(rank=int(head), compartments=comps)
            band = self._by_name.get(head)
            if band is None:
                raise ValueError(f"Unknown classification label '{raw}'.")
            return SecurityLabel(rank=band.min_rank, compartments=comps)
        raise ValueError(f"Malformed MLS label carrier: {type(raw).__name__}")

    def storage_mode_for(self, label: SecurityLabel) -> str:
        return self.band_for_rank(label.rank).storage_mode

    def allows_external_cloud(self, label: SecurityLabel) -> bool:
        return self.band_for_rank(label.rank).allow_external_cloud


@dataclass(frozen=True)
class HostRating:
    """Security ceiling assigned to a workstation or execution runner."""

    host_id: str
    max_label: SecurityLabel
    disk_encrypted: bool = True
    network_zone: str = "private"


@dataclass(frozen=True)
class AccessLease:
    """Short-lived signed clearance lease bounded by ``min(user, host)``."""

    lease_id: str
    subject: str
    host_id: str
    effective_label: SecurityLabel
    issued_at: str
    expires_at: str
    signature: str

    def is_expired(self, *, now: datetime | None = None) -> bool:
        ref = now or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        try:
            exp = datetime.fromisoformat(str(self.expires_at).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return True
        if exp.tzinfo is None:
            return True
        return ref >= exp

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "subject": self.subject,
            "host_id": self.host_id,
            "effective_label": self.effective_label.to_dict(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
        }


def _has_valid_lease_fields(
    lease_id: str,
    subject: str,
    host_id: str,
    issued_at: str,
    expires_at: str,
) -> bool:
    for val in (lease_id, subject, host_id, issued_at, expires_at):
        # Require non-empty strings without canonicalization delimiters or control bytes.
        if not isinstance(val, str) or not val.strip() or any(ch in _UNSAFE_LEASE_CHARS for ch in val):
            return False
    return True


def _sign_lease_fields(
    signing_key: bytes,
    lease_id: str,
    subject: str,
    host_id: str,
    effective_label: SecurityLabel,
    issued_at: str,
    expires_at: str,
) -> str:
    body = (
        f"{lease_id}|{subject}|{host_id}|{effective_label.rank}|"
        f"{','.join(sorted(effective_label.compartments))}|{issued_at}|{expires_at}"
    ).encode("utf-8")
    return hmac.new(signing_key, body, hashlib.sha256).hexdigest()


def issue_access_lease(
    *,
    subject: str,
    user_clearance: SecurityLabel,
    host_rating: HostRating,
    signing_key: bytes,
    ttl_seconds: int = 3600,
    now: datetime | None = None,
) -> AccessLease:
    """Issue a signed lease clamped to the lattice meet of user and host."""
    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
        raise ValueError("Lease signing_key must be non-empty bytes.")
    if isinstance(ttl_seconds, bool):
        raise ValueError("Lease ttl_seconds cannot be a boolean.")
    issued = now or datetime.now(timezone.utc)
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    expires = issued + timedelta(seconds=max(60, int(ttl_seconds)))
    effective = user_clearance.meet(host_rating.max_label)
    lease_id = f"lease-{secrets.token_hex(8)}"
    issued_s = issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_s = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    if not _has_valid_lease_fields(lease_id, subject, host_rating.host_id, issued_s, expires_s):
        raise ValueError("Lease fields must be non-empty strings without delimiter characters.")
    sig = _sign_lease_fields(bytes(signing_key), lease_id, subject, host_rating.host_id, effective, issued_s, expires_s)
    return AccessLease(
        lease_id=lease_id,
        subject=subject,
        host_id=host_rating.host_id,
        effective_label=effective,
        issued_at=issued_s,
        expires_at=expires_s,
        signature=sig,
    )


def verify_access_lease(lease: AccessLease, signing_key: bytes, *, now: datetime | None = None) -> bool:
    """Verify HMAC signature and expiry of an ``AccessLease``."""
    # Fail closed on empty signing key, non-ASCII signature, or malformed delimiter-injected fields.
    if (
        not isinstance(signing_key, (bytes, bytearray))
        or len(signing_key) == 0
        or not isinstance(lease.signature, str)
        or not lease.signature.isascii()
    ):
        return False
    if not _has_valid_lease_fields(lease.lease_id, lease.subject, lease.host_id, lease.issued_at, lease.expires_at):
        return False
    expected = _sign_lease_fields(
        bytes(signing_key),
        lease.lease_id,
        lease.subject,
        lease.host_id,
        lease.effective_label,
        lease.issued_at,
        lease.expires_at,
    )
    if not hmac.compare_digest(expected, lease.signature):
        return False
    return not lease.is_expired(now=now)


def resolve_mcp_session_clearance(
    env: Mapping[str, str] | None = None,
    *,
    is_cloud_host: bool = True,
) -> SecurityLabel:
    """Resolve effective MCP session MLS clearance from environment, failing closed on errors."""
    src: Mapping[str, str] = os.environ if env is None else env
    cloud_host = bool(is_cloud_host)
    cloud_flag = str(src.get("OMNIBUS_MCP_CLOUD_HOST") or "").strip().lower()
    if cloud_flag in {"1", "true", "yes", "on"}:
        cloud_host = True
    elif cloud_flag in {"0", "false", "no", "off"}:
        cloud_host = False

    reg = ClassificationPolicyRegistry()
    resolved_labels: list[SecurityLabel] = []

    raw_lease: str | None = None
    for lease_key in ("OMNIBUS_MCP_LEASE", "OMNIBUS_ACCESS_LEASE"):
        candidate = src.get(lease_key)
        if candidate is not None and str(candidate).strip():
            raw_lease = str(candidate).strip()
            break

    if raw_lease is not None:
        try:
            lease_data = json.loads(raw_lease)
            if not isinstance(lease_data, dict):
                return SecurityLabel(0)
            raw_eff = lease_data.get("effective_label")
            if not isinstance(raw_eff, (dict, str)):
                return SecurityLabel(0)
            eff_label = reg.resolve_label(raw_eff)
            raw_expires = lease_data.get("expires_at")
            if not isinstance(raw_expires, str) or not raw_expires.strip():
                return SecurityLabel(0)
            lease_obj = AccessLease(
                lease_id=str(lease_data.get("lease_id") or ""),
                subject=str(lease_data.get("subject") or ""),
                host_id=str(lease_data.get("host_id") or ""),
                effective_label=eff_label,
                issued_at=str(lease_data.get("issued_at") or ""),
                expires_at=raw_expires,
                signature=str(lease_data.get("signature") or ""),
            )
            signing_key_raw = src.get("OMNIBUS_LEASE_SIGNING_KEY")
            if signing_key_raw is not None and str(signing_key_raw).strip():
                key_bytes = (
                    bytes(signing_key_raw)
                    if isinstance(signing_key_raw, (bytes, bytearray))
                    else str(signing_key_raw).encode("utf-8")
                )
                if not verify_access_lease(lease_obj, key_bytes):
                    return SecurityLabel(0)
            elif lease_obj.is_expired():
                return SecurityLabel(0)
            resolved_labels.append(eff_label)
        except (ValueError, TypeError, json.JSONDecodeError):
            return SecurityLabel(0)

    raw_clearance: str | None = None
    for clearance_key in (
        "OMNIBUS_MCP_CLEARANCE",
        "OMNIBUS_MCP_CLEARANCE_RANK",
        "OMNIBUS_CLEARANCE",
        "OMNIBUS_CLEARANCE_RANK",
    ):
        candidate = src.get(clearance_key)
        if candidate is not None and str(candidate).strip():
            raw_clearance = str(candidate).strip()
            break

    if raw_clearance is not None:
        try:
            clearance_label = reg.resolve_label(raw_clearance)
            raw_comps: str | None = None
            for comp_key in ("OMNIBUS_MCP_CLEARANCE_COMPARTMENTS", "OMNIBUS_CLEARANCE_COMPARTMENTS"):
                candidate = src.get(comp_key)
                if candidate is not None and str(candidate).strip():
                    raw_comps = str(candidate).strip()
                    break
            if raw_comps is not None:
                extra_comps = [part.strip() for part in raw_comps.split(",") if part.strip()]
                clearance_label = SecurityLabel(
                    rank=clearance_label.rank,
                    compartments=clearance_label.compartments | frozenset(extra_comps),
                )
            resolved_labels.append(clearance_label)
        except (ValueError, TypeError):
            return SecurityLabel(0)

    if not resolved_labels:
        label = SecurityLabel(rank=19)
    else:
        label = resolved_labels[0]
        for other in resolved_labels[1:]:
            label = label.meet(other)

    if cloud_host and label.rank >= 20:
        label = SecurityLabel(rank=19, compartments=label.compartments)
    return label


def apply_visibility_filter(
    items: Iterable[dict[str, Any]],
    clearance: SecurityLabel,
    *,
    registry: ClassificationPolicyRegistry | None = None,
) -> list[dict[str, Any]]:
    """Return only objects whose MLS label is dominated by ``clearance`` (fail closed on malformed labels)."""
    reg = registry or ClassificationPolicyRegistry()
    visible: list[dict[str, Any]] = []
    carrier_keys = ("security_label", "mls_label", "mls", "classification")
    for item in items:
        if not isinstance(item, dict):
            continue
        item_label = SecurityLabel(0)
        malformed = False
        for key in carrier_keys:
            if key not in item or item.get(key) is None:
                continue
            try:
                item_label = item_label.join(reg.resolve_label(item.get(key)))
            except (ValueError, TypeError):
                # Fail closed: malformed MLS labels are never downgraded to public.
                malformed = True
                break
        if malformed:
            continue
        if clearance.dominates(item_label):
            visible.append(item)
    return visible


def stamp_session_output(payload: dict[str, Any], high_water: SecurityLabel) -> dict[str, Any]:
    """Attach canonical MLS banner metadata to a session response."""
    stamped = dict(payload)
    stamped["mls_high_water"] = high_water.to_dict()
    stamped["mls_banner"] = (
        f"RANK-{high_water.rank}"
        if not high_water.compartments
        else f"RANK-{high_water.rank}//{','.join(sorted(high_water.compartments)).upper()}"
    )
    return stamped


def unwrap_ip_address(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP literal and unwrap IPv4-mapped / 6to4 / Teredo IPv6 addresses."""
    host = raw_host.strip().strip("[]")
    if "%" in host:
        host = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
        if addr.teredo is not None:
            return addr.teredo[1]
        # Unwrap NAT64 (RFC 6052/8215), SIIT (RFC 2765), and deprecated IPv4-compatible IPv6 prefixes.
        if (
            addr in _NAT64_WELL_KNOWN_NET
            or addr in _NAT64_LOCAL_NET
            or addr in _SIIT_TRANSLATED_NET
            or (addr in _IPV4_COMPAT_NET and not addr.is_unspecified and not addr.is_loopback)
        ):
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def is_forbidden_ssrf_ip(raw_host: str) -> bool:
    """Return True if ``raw_host`` is IMDS, link-local, unspecified, multicast, or obfuscated numeric IP."""
    cleaned = str(raw_host or "").strip().lower().strip("[]").rstrip(".")
    if not cleaned:
        return True
    addr = unwrap_ip_address(cleaned)
    if addr is None:
        # Reject octal/decimal/hex/short IPv4 obfuscations (e.g. 0251.0376.0251.0376, 2852039166, 0xA9FEA9FE).
        last_label = cleaned.rsplit(".", 1)[-1]
        if _NUMERIC_OR_HEX_LABEL_RE.fullmatch(last_label) or not _SAFE_DNS_HOST_RE.fullmatch(cleaned):
            return True
        return False
    # Block link-local (169.254.0.0/16, fe80::/10), AWS IPv6 IMDS (fd00:ec2::/32), Alibaba IMDS, unspecified, multicast.
    return bool(
        addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr == _ALIBABA_IMDS_V4
        or (isinstance(addr, ipaddress.IPv6Address) and addr in _AWS_IMDS_V6_NET)
    )


def is_local_or_incluster_url(url: str) -> bool:
    """Return True iff ``url`` targets loopback, RFC1918 LAN, or cluster-local DNS."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() in _FORBIDDEN_LOCAL_URL_SCHEMES:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or is_forbidden_ssrf_ip(host):
        return False
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith((".local", ".internal", ".cluster.local")):
        return True
    addr = unwrap_ip_address(host)
    if addr is None:
        return False
    return bool((addr.is_loopback or addr.is_private) and not addr.is_link_local)
