# SPDX-License-Identifier: Apache-2.0
"""Monotonic session tainting, DLP scanning, and M-of-N human declassification capsules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import re
from typing import Any, Iterable

from omnibus_engine.security.mls_lattice import MLSViolationError, SecurityLabel

_DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("generic_bearer_secret", re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{24,}")),
)


def scan_payload_for_dlp(text: str) -> list[dict[str, str]]:
    """Scan serialized text for accidental credential or private-key leakage."""
    findings: list[dict[str, str]] = []
    for rule_name, pattern in _DLP_PATTERNS:
        if pattern.search(text):
            findings.append({"rule": rule_name, "severity": "critical"})
    return findings


class SessionTaintTracker:
    """Monotonic Bell-LaPadula high-water mark tracker for an active agent session."""

    def __init__(self, initial: SecurityLabel | None = None) -> None:
        self._high_water = initial or SecurityLabel(0)
        self._history: list[dict[str, Any]] = []

    @property
    def high_water(self) -> SecurityLabel:
        return self._high_water

    @property
    def history(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._history)

    def observe(self, label: SecurityLabel, *, source: str = "read") -> SecurityLabel:
        """Raise the session high-water mark monotonically (never lowers)."""
        self._high_water = self._high_water.join(label)
        self._history.append({"source": source, "observed": label.to_dict(), "high_water": self._high_water.to_dict()})
        return self._high_water

    def can_write_to(self, target_label: SecurityLabel) -> bool:
        """Bell-LaPadula *-property (No-Write-Down): target must dominate high-water mark."""
        return target_label.dominates(self._high_water)

    def assert_can_write_to(self, target_label: SecurityLabel, *, destination: str = "sink") -> None:
        if not self.can_write_to(target_label):
            raise MLSViolationError(
                f"MLS_NO_WRITE_DOWN: Session high-water {self._high_water.to_dict()} cannot write to "
                f"lower sink '{destination}' ({target_label.to_dict()}) without an M-of-N declassification capsule."
            )


@dataclass(frozen=True)
class ApproverSignature:
    """Single human approver signature bound to a declassification capsule."""

    approver_id: str
    approver_kind: str  # Must be "human" (AI/agent signatures are always rejected)
    signature_hex: str


@dataclass(frozen=True)
class DeclassificationCapsule:
    """Explicit M-of-N human-signed payload declassification authorization."""

    capsule_id: str
    source_label: SecurityLabel
    target_label: SecurityLabel
    payload_sha256: str
    justification: str
    quorum_m: int
    expires_at: str
    signatures: tuple[ApproverSignature, ...] = field(default_factory=tuple)

    def canonical_message(self) -> bytes:
        msg = (
            f"{self.capsule_id}|{self.source_label.rank}:{','.join(sorted(self.source_label.compartments))}|"
            f"{self.target_label.rank}:{','.join(sorted(self.target_label.compartments))}|"
            f"{self.payload_sha256}|{self.quorum_m}|{self.expires_at}"
        )
        return msg.encode("utf-8")


def sign_capsule_as_human(
    capsule: DeclassificationCapsule,
    *,
    approver_id: str,
    approver_secret: bytes,
) -> ApproverSignature:
    """Produce a human HMAC-SHA256 signature for ``capsule``."""
    sig = hmac.new(approver_secret, capsule.canonical_message(), hashlib.sha256).hexdigest()
    return ApproverSignature(approver_id=approver_id, approver_kind="human", signature_hex=sig)


class DeclassificationCapsuleGate:
    """Validates human-only M-of-N quorum, payload pinning, expiry, DLP, and replay protection."""

    def __init__(self, human_signer_keys: dict[str, bytes], *, min_quorum: int = 2) -> None:
        self._signer_keys = dict(human_signer_keys)
        self._min_quorum = max(1, int(min_quorum))
        self._consumed_ids: set[str] = set()

    def verify_and_consume(
        self,
        capsule: DeclassificationCapsule,
        payload_bytes: bytes,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify all capsule invariants and mark ``capsule_id`` consumed (single-use)."""
        if capsule.capsule_id in self._consumed_ids:
            raise MLSViolationError(f"CAPSULE_REPLAY_BLOCKED: Capsule '{capsule.capsule_id}' already consumed.")

        ref_now = now or datetime.now(timezone.utc)
        exp = datetime.fromisoformat(capsule.expires_at.replace("Z", "+00:00"))
        if ref_now >= exp:
            raise MLSViolationError(f"CAPSULE_EXPIRED: Capsule '{capsule.capsule_id}' expired at {capsule.expires_at}.")

        actual_sha = hashlib.sha256(payload_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha, capsule.payload_sha256):
            raise MLSViolationError("CAPSULE_PAYLOAD_MISMATCH: Payload SHA-256 does not match signed capsule digest.")

        dlp_hits = scan_payload_for_dlp(payload_bytes.decode("utf-8", errors="replace"))
        if dlp_hits:
            raise MLSViolationError(f"CAPSULE_DLP_BLOCKED: Payload contains sensitive material ({dlp_hits}).")

        required = max(self._min_quorum, int(capsule.quorum_m))
        valid_humans: set[str] = set()
        message = capsule.canonical_message()
        for sig in capsule.signatures:
            # Reject AI/bot/service signers and unknown human identities unconditionally.
            if sig.approver_kind != "human" or sig.approver_id not in self._signer_keys:
                continue
            expected = hmac.new(self._signer_keys[sig.approver_id], message, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, sig.signature_hex):
                valid_humans.add(sig.approver_id)

        if len(valid_humans) < required:
            raise MLSViolationError(
                f"CAPSULE_QUORUM_UNMET: Verified {len(valid_humans)}/{required} distinct human signatures."
            )

        self._consumed_ids.add(capsule.capsule_id)
        return {
            "status": "declassified",
            "capsule_id": capsule.capsule_id,
            "verified_humans": sorted(valid_humans),
            "source_label": capsule.source_label.to_dict(),
            "target_label": capsule.target_label.to_dict(),
            "payload_sha256": actual_sha,
        }

    def list_consumed_ids(self) -> list[str]:
        return sorted(self._consumed_ids)


def check_quorum_available(approver_ids: Iterable[str], required_m: int) -> bool:
    """Helper confirming enough distinct human approvers exist for M-of-N signoff."""
    return len({str(a).strip() for a in approver_ids if str(a).strip()}) >= max(1, int(required_m))
