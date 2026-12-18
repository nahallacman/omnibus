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
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{8,}\b")),
    ("github_pat", re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})\b")),
    ("ai_api_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{12,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("vault_token", re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_\-]{16,}\b")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{20,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    (
        "azure_sas",
        re.compile(r"(?i)(?:sv=\d{4}-\d{2}-\d{2}&[^\s\"']*sig=[A-Za-z0-9%+/=]{16,}|SharedAccessSignature\s+sr=[^\s\"']+)"),
    ),
    ("generic_bearer_secret", re.compile(r"(?i)(?:authorization\s*:\s*)?bearer\s+[A-Za-z0-9._\-+/=]{12,}")),
    ("basic_auth_header", re.compile(r"(?i)authorization\s*:\s*basic\s+[A-Za-z0-9+/=]{8,}")),
)
DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = _DLP_PATTERNS
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)?",
    re.DOTALL,
)
_DLP_REDACTION_REPLACEHOLDERS: dict[str, str] = {
    "private_key_block": "[REDACTED_PRIVATE_KEY]",
    "aws_access_key": "[REDACTED_AWS_KEY]",
    "ai_api_key": "[REDACTED_KEY]",
    "gcp_api_key": "[REDACTED_KEY]",
    "generic_bearer_secret": "Bearer [REDACTED]",
    "basic_auth_header": "Authorization: Basic [REDACTED]",
}
_UNSAFE_CAPSULE_CHARS = frozenset({"|", "\r", "\n", "\x00"})


def scan_payload_for_dlp(text: str) -> list[dict[str, str]]:
    """Scan serialized text for accidental credential or private-key leakage."""
    findings: list[dict[str, str]] = []
    for rule_name, pattern in _DLP_PATTERNS:
        if pattern.search(text):
            findings.append({"rule": rule_name, "severity": "critical"})
    return findings


def redact_dlp_secrets(text: str) -> str:
    """Redact multi-line private key blocks and all known DLP secret patterns from ``text``."""
    redacted = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    for rule_name, pattern in _DLP_PATTERNS:
        if rule_name == "private_key_block":
            continue
        replacement = _DLP_REDACTION_REPLACEHOLDERS.get(rule_name, "[REDACTED_TOKEN]")
        redacted = pattern.sub(replacement, redacted)
    return redacted


class SessionTaintTracker:
    """Monotonic Bell-LaPadula high-water mark tracker for an active agent session."""

    def __init__(self, initial: SecurityLabel | None = None) -> None:
        if initial is not None and not isinstance(initial, SecurityLabel):
            raise TypeError(f"Expected SecurityLabel or None, got {type(initial).__name__}")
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
        if not isinstance(label, SecurityLabel):
            raise TypeError(f"Expected SecurityLabel, got {type(label).__name__}")
        self._high_water = self._high_water.join(label)
        self._history.append({"source": source, "observed": label.to_dict(), "high_water": self._high_water.to_dict()})
        return self._high_water

    def can_write_to(self, target_label: SecurityLabel) -> bool:
        """Bell-LaPadula *-property (No-Write-Down): target must dominate high-water mark."""
        if not isinstance(target_label, SecurityLabel):
            raise TypeError(f"Expected SecurityLabel, got {type(target_label).__name__}")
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

    def __post_init__(self) -> None:
        # Reject empty or delimiter-injected capsule IDs to prevent canonical-message ambiguity.
        if (
            not isinstance(self.capsule_id, str)
            or not self.capsule_id.strip()
            or any(ch in _UNSAFE_CAPSULE_CHARS for ch in self.capsule_id)
        ):
            raise ValueError("DeclassificationCapsule capsule_id must be a non-empty safe string.")
        if isinstance(self.quorum_m, bool) or int(self.quorum_m) < 1:
            raise ValueError("DeclassificationCapsule quorum_m must be an integer >= 1.")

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
    if not isinstance(approver_secret, (bytes, bytearray)) or len(approver_secret) == 0:
        raise ValueError("Human approver_secret must be non-empty bytes.")
    sig = hmac.new(bytes(approver_secret), capsule.canonical_message(), hashlib.sha256).hexdigest()
    return ApproverSignature(approver_id=approver_id, approver_kind="human", signature_hex=sig)


class DeclassificationCapsuleGate:
    """Validates human-only M-of-N quorum, payload pinning, expiry, DLP, and replay protection."""

    def __init__(self, human_signer_keys: dict[str, bytes], *, min_quorum: int = 2) -> None:
        normalized_keys: dict[str, bytes] = {}
        seen_lower: dict[str, str] = {}
        for signer_id, secret in human_signer_keys.items():
            sid = str(signer_id).strip()
            if not sid:
                raise ValueError("Human signer ID cannot be empty.")
            if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
                raise ValueError(f"Human signer '{sid}' requires a non-empty secret key.")
            lowered = sid.lower()
            if lowered in seen_lower:
                raise ValueError(f"Duplicate case-insensitive human signer identity: '{sid}'.")
            seen_lower[lowered] = sid
            normalized_keys[sid] = bytes(secret)
        self._signer_keys = normalized_keys
        self._min_quorum = max(1, int(min_quorum))
        self._consumed_ids: set[str] = set()

    def verify_and_consume(
        self,
        capsule: DeclassificationCapsule,
        payload_bytes: bytes,
        *,
        now: datetime | None = None,
        expected_source_label: SecurityLabel | None = None,
        expected_target_label: SecurityLabel | None = None,
    ) -> dict[str, Any]:
        """Verify all capsule invariants and mark ``capsule_id`` consumed (single-use)."""
        if capsule.capsule_id in self._consumed_ids:
            raise MLSViolationError(f"CAPSULE_REPLAY_BLOCKED: Capsule '{capsule.capsule_id}' already consumed.")

        ref_now = now or datetime.now(timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=timezone.utc)
        try:
            exp = datetime.fromisoformat(str(capsule.expires_at).replace("Z", "+00:00"))
        except (ValueError, TypeError) as exc:
            raise MLSViolationError(f"CAPSULE_INVALID_EXPIRY: Malformed expires_at '{capsule.expires_at}'.") from exc
        if exp.tzinfo is None:
            raise MLSViolationError(f"CAPSULE_INVALID_EXPIRY: Capsule '{capsule.capsule_id}' requires timezone-aware expires_at.")
        if ref_now >= exp:
            raise MLSViolationError(f"CAPSULE_EXPIRED: Capsule '{capsule.capsule_id}' expired at {capsule.expires_at}.")

        if expected_source_label is not None and not capsule.source_label.dominates(expected_source_label):
            raise MLSViolationError("CAPSULE_SOURCE_MISMATCH: Capsule source_label does not cover session high-water.")
        if expected_target_label is not None and not expected_target_label.dominates(capsule.target_label):
            raise MLSViolationError("CAPSULE_TARGET_MISMATCH: Capsule target_label exceeds destination clearance.")

        actual_sha = hashlib.sha256(payload_bytes).hexdigest()
        # Verify ASCII string type before compare_digest so non-ASCII tampered digests fail cleanly.
        if (
            not isinstance(capsule.payload_sha256, str)
            or not capsule.payload_sha256.isascii()
            or not hmac.compare_digest(actual_sha, capsule.payload_sha256)
        ):
            raise MLSViolationError("CAPSULE_PAYLOAD_MISMATCH: Payload SHA-256 does not match signed capsule digest.")

        dlp_hits = scan_payload_for_dlp(payload_bytes.decode("utf-8", errors="replace"))
        if dlp_hits:
            raise MLSViolationError(f"CAPSULE_DLP_BLOCKED: Payload contains sensitive material ({dlp_hits}).")

        required = max(self._min_quorum, int(capsule.quorum_m))
        valid_humans: dict[str, str] = {}
        message = capsule.canonical_message()
        for sig in capsule.signatures:
            # Reject AI/bot/service signers, unknown human identities, and non-ASCII forged signatures.
            if (
                sig.approver_kind != "human"
                or sig.approver_id not in self._signer_keys
                or not isinstance(sig.signature_hex, str)
                or not sig.signature_hex.isascii()
            ):
                continue
            expected = hmac.new(self._signer_keys[sig.approver_id], message, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, sig.signature_hex):
                valid_humans[sig.approver_id.strip().lower()] = sig.approver_id

        if len(valid_humans) < required:
            raise MLSViolationError(
                f"CAPSULE_QUORUM_UNMET: Verified {len(valid_humans)}/{required} distinct human signatures."
            )

        self._consumed_ids.add(capsule.capsule_id)
        return {
            "status": "declassified",
            "capsule_id": capsule.capsule_id,
            "verified_humans": sorted(valid_humans.values()),
            "source_label": capsule.source_label.to_dict(),
            "target_label": capsule.target_label.to_dict(),
            "payload_sha256": actual_sha,
        }

    def list_consumed_ids(self) -> list[str]:
        return sorted(self._consumed_ids)


def check_quorum_available(approver_ids: Iterable[str], required_m: int) -> bool:
    """Helper confirming enough distinct human approvers exist for M-of-N signoff."""
    return len({str(a).strip() for a in approver_ids if str(a).strip()}) >= max(1, int(required_m))
