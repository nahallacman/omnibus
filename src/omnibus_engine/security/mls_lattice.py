# SPDX-License-Identifier: Apache-2.0
"""Multi-Level Security (MLS) Bell-LaPadula lattice and lease policy engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import re
import secrets
from typing import Any, Iterable
from urllib.parse import urlparse

_AWS_IMDS_V6_NET = ipaddress.ip_network("fd00:ec2::/32")
_ALIBABA_IMDS_V4 = ipaddress.ip_address("100.100.100.200")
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
        norm_rank = int(self.rank)
        if norm_rank < 0 or norm_rank > 100:
            raise ValueError(f"SecurityLabel rank must be in [0, 100], got {norm_rank}")
        norm_comps = frozenset(str(c).strip().lower() for c in self.compartments if str(c).strip())
        object.__setattr__(self, "rank", norm_rank)
        object.__setattr__(self, "compartments", norm_comps)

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
    RankBandPolicy("confidential", 20, 29, "aead_envelope", allow_external_cloud=True),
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
            if "rank" in raw or "classification_rank" in raw:
                return SecurityLabel.from_dict(raw)
            name = str(raw.get("classification") or raw.get("level") or "public").strip().lower()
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
        exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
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
    issued = now or datetime.now(timezone.utc)
    expires = issued + timedelta(seconds=max(60, int(ttl_seconds)))
    effective = user_clearance.meet(host_rating.max_label)
    lease_id = f"lease-{secrets.token_hex(8)}"
    issued_s = issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_s = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    sig = _sign_lease_fields(signing_key, lease_id, subject, host_rating.host_id, effective, issued_s, expires_s)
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
    expected = _sign_lease_fields(
        signing_key,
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
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith((".local", ".internal", ".cluster.local")):
        return True
    addr = unwrap_ip_address(host)
    if addr is None:
        return False
    return bool((addr.is_loopback or addr.is_private) and not addr.is_link_local)
