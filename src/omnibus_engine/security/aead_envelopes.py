# SPDX-License-Identifier: Apache-2.0
"""AEAD local encrypted envelopes (AES-256-GCM + HKDF-SHA256) and remote enclave adapter."""

from __future__ import annotations

import base64
import binascii
import ctypes
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
from typing import Any, Callable

from omnibus_engine.platform.crypto import AESGCM, HKDF, hashes
from omnibus_engine.security.mls_lattice import (
    AccessLease,
    ClassificationPolicyRegistry,
    LeaseExpiredError,
    MLSViolationError,
    SecurityLabel,
    verify_access_lease,
)
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

AEAD_SCHEME = "aes-256-gcm-hkdf-sha256-v2"
_AEAD_NONCE_BYTES = 12
_AEAD_MIN_SALT_BYTES = 16
_AEAD_MIN_TAG_BYTES = 16


def zeroize_bytearray(buf: bytearray) -> None:
    """Best-effort in-place memory wipe for sensitive key or plaintext buffers."""
    if not buf:
        return
    try:
        raw_ptr = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(raw_ptr, 0, len(buf))
    except (TypeError, ValueError):
        for idx in range(len(buf)):
            buf[idx] = 0


def derive_subkey_hkdf(master_key: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive a per-envelope AES-256 DEK using HKDF-SHA256."""
    if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 16:
        raise ValueError("Master key must be at least 16 bytes.")
    # Reject booleans and enforce derived DEK length between 128 and 512 bits.
    if isinstance(length, bool) or length < 16 or length > 64:
        raise ValueError("Derived subkey length must be between 16 and 64 bytes.")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    return hkdf.derive(bytes(master_key))


def _canonical_aad(object_id: str, label: SecurityLabel) -> bytes:
    payload = {"object_id": object_id, "security_label": label.to_dict(), "scheme": AEAD_SCHEME}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_envelope_with_dek(
    *,
    object_id: str,
    plaintext: bytes,
    label: SecurityLabel,
    master_key: bytes,
) -> dict[str, Any]:
    """Seal ``plaintext`` into an authenticated v2 envelope bound to ``label`` via AAD."""
    if not isinstance(object_id, str) or not object_id.strip():
        raise ValueError("Envelope object_id must be a non-empty string.")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("Envelope plaintext must be bytes or bytearray.")
    if not isinstance(label, SecurityLabel):
        raise TypeError("Envelope label must be a SecurityLabel.")
    raw_plain = bytes(plaintext)
    salt = secrets.token_bytes(_AEAD_MIN_SALT_BYTES)
    nonce = secrets.token_bytes(_AEAD_NONCE_BYTES)
    aad = _canonical_aad(object_id, label)
    dek = bytearray(derive_subkey_hkdf(master_key, salt=salt, info=aad))
    try:
        ciphertext = AESGCM(bytes(dek)).encrypt(nonce, raw_plain, aad)
    finally:
        zeroize_bytearray(dek)
    return {
        "scheme": AEAD_SCHEME,
        "object_id": object_id,
        "security_label": label.to_dict(),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "plaintext_sha256": hashlib.sha256(raw_plain).hexdigest(),
        "sealed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _decode_b64_strict(envelope: dict[str, Any], field_name: str) -> bytes:
    raw = envelope.get(field_name)
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"Missing or invalid base64 field '{field_name}'.")
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"Malformed base64 field '{field_name}'.") from exc


def open_envelope_with_dek(
    envelope: dict[str, Any],
    master_key: bytes,
    *,
    expected_object_id: str | None = None,
) -> bytearray:
    """Decrypt and verify a v2 AEAD envelope, returning a wipeable ``bytearray``."""
    if not isinstance(envelope, dict) or envelope.get("scheme") != AEAD_SCHEME:
        scheme = envelope.get("scheme") if isinstance(envelope, dict) else type(envelope).__name__
        raise ValueError(f"Unsupported AEAD envelope scheme: {scheme!r}")
    object_id = envelope.get("object_id")
    if not isinstance(object_id, str) or not object_id.strip():
        raise ValueError("AEAD envelope missing valid object_id.")
    if expected_object_id is not None and object_id != expected_object_id:
        raise ValueError(f"AEAD envelope object_id mismatch: expected '{expected_object_id}', got '{object_id}'.")
    if not isinstance(envelope.get("security_label"), dict):
        raise ValueError("AEAD envelope missing valid security_label mapping.")
    label = SecurityLabel.from_dict(envelope["security_label"])
    salt = _decode_b64_strict(envelope, "salt_b64")
    nonce = _decode_b64_strict(envelope, "nonce_b64")
    ciphertext = _decode_b64_strict(envelope, "ciphertext_b64")
    # Enforce NIST 96-bit GCM nonce, minimum 128-bit HKDF salt, and minimum 128-bit GCM tag size.
    if len(salt) < _AEAD_MIN_SALT_BYTES or len(nonce) != _AEAD_NONCE_BYTES or len(ciphertext) < _AEAD_MIN_TAG_BYTES:
        raise ValueError("AEAD envelope has invalid salt, nonce, or ciphertext length.")
    aad = _canonical_aad(object_id, label)
    dek = bytearray(derive_subkey_hkdf(master_key, salt=salt, info=aad))
    try:
        plaintext = AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)
    finally:
        zeroize_bytearray(dek)
    buf = bytearray(plaintext)
    declared_sha = envelope.get("plaintext_sha256")
    if declared_sha is not None:
        actual_sha = hashlib.sha256(buf).hexdigest()
        # Reject metadata tampering when declared plaintext_sha256 does not match decrypted bytes.
        if not isinstance(declared_sha, str) or not declared_sha.isascii() or not hmac.compare_digest(actual_sha, declared_sha):
            zeroize_bytearray(buf)
            raise ValueError("AEAD envelope plaintext_sha256 metadata mismatch.")
    return buf


class AEADEnvelopeStore:
    """Disk-backed AEAD envelope vault with lease-gated zeroizable RAM buffers."""

    def __init__(
        self,
        root_dir: Path,
        master_key: bytes,
        *,
        registry: ClassificationPolicyRegistry | None = None,
        lease_signing_key: bytes | None = None,
    ) -> None:
        if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 16:
            raise ValueError("AEADEnvelopeStore master_key must be at least 16 bytes.")
        # Mandate a non-empty lease_signing_key so every lease is cryptographically verified.
        if not isinstance(lease_signing_key, (bytes, bytearray)) or len(lease_signing_key) == 0:
            raise ValueError("AEADEnvelopeStore requires a non-empty lease_signing_key.")
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._master_key = bytearray(master_key)
        self._lease_signing_key = bytearray(lease_signing_key)
        self._registry = registry or ClassificationPolicyRegistry()
        self._active_buffers: dict[str, list[bytearray]] = {}
        self._closed = False

    def _envelope_path(self, object_id: str) -> Path:
        digest = hashlib.sha256(object_id.encode("utf-8")).hexdigest()[:24]
        return self.root_dir / f"{digest}.aead.json"

    def put(self, object_id: str, payload: dict[str, Any] | bytes, label: SecurityLabel) -> dict[str, Any]:
        """Encrypt and persist an object if its rank allows local envelope storage."""
        if self._closed:
            raise RuntimeError("AEADEnvelopeStore has been zeroized and cannot be used.")
        mode = self._registry.storage_mode_for(label)
        if mode == "remote_only_enclave":
            raise MLSViolationError(
                f"MLS_REMOTE_ONLY_ENCLAVE: Rank {label.rank} object '{object_id}' cannot be written to local disk."
            )
        target_path = self._envelope_path(object_id)
        if target_path.is_symlink():
            raise PermissionError(f"Refusing to write AEAD envelope through symlink '{target_path}'.")
        raw = payload if isinstance(payload, bytes) else json.dumps(payload, sort_keys=True).encode("utf-8")
        envelope = seal_envelope_with_dek(
            object_id=object_id,
            plaintext=raw,
            label=label,
            master_key=bytes(self._master_key),
        )
        write_json_atomic(target_path, envelope)
        return envelope

    def get_with_lease(
        self,
        object_id: str,
        lease: AccessLease,
        *,
        lease_signing_key: bytes | None = None,
    ) -> bytearray:
        """Decrypt an object into a tracked RAM buffer after checking MLS lease signature and dominance."""
        if self._closed:
            raise RuntimeError("AEADEnvelopeStore has been zeroized and cannot be used.")
        if lease_signing_key is not None:
            if not isinstance(lease_signing_key, (bytes, bytearray)) or len(lease_signing_key) == 0:
                raise ValueError("AEADEnvelopeStore lease_signing_key must be non-empty bytes.")
            eff_signing_key = bytes(lease_signing_key)
        else:
            eff_signing_key = bytes(self._lease_signing_key)
        if not eff_signing_key:
            raise ValueError("AEADEnvelopeStore requires a non-empty lease_signing_key.")
        if not verify_access_lease(lease, eff_signing_key):
            raise LeaseExpiredError(
                f"MLS_LEASE_INVALID: Lease '{lease.lease_id}' failed HMAC verification or is expired."
            )
        target_path = self._envelope_path(object_id)
        if target_path.is_symlink():
            raise PermissionError(f"Refusing to read AEAD envelope through symlink '{target_path}'.")
        envelope = read_json_safe(target_path, None)
        if not isinstance(envelope, dict):
            raise KeyError(f"AEAD envelope '{object_id}' not found.")
        if not isinstance(envelope.get("security_label"), dict):
            raise MLSViolationError(f"MLS_ENVELOPE_CORRUPT: Envelope '{object_id}' is missing security_label.")
        obj_label = SecurityLabel.from_dict(envelope["security_label"])
        if not lease.effective_label.dominates(obj_label):
            raise MLSViolationError(
                f"MLS_CLEARANCE_DENIED: Lease '{lease.lease_id}' does not dominate label {obj_label.to_dict()}."
            )
        buf = open_envelope_with_dek(envelope, bytes(self._master_key), expected_object_id=object_id)
        self._active_buffers.setdefault(lease.lease_id, []).append(buf)
        return buf

    def revoke_lease(self, lease_id: str) -> int:
        """Zeroize all active RAM buffers previously opened under ``lease_id``."""
        buffers = self._active_buffers.pop(lease_id, [])
        for buf in buffers:
            zeroize_bytearray(buf)
        return len(buffers)

    def zeroize_all(self) -> None:
        """Zeroize all active RAM buffers and in-memory key copies."""
        self._closed = True
        for lease_id in list(self._active_buffers.keys()):
            self.revoke_lease(lease_id)
        zeroize_bytearray(self._master_key)
        zeroize_bytearray(self._lease_signing_key)


class RemoteEnclaveStreamAdapter:
    """In-memory-only stream client for ``remote_only_enclave`` high-rank objects."""

    def __init__(
        self,
        fetcher: Callable[[str, AccessLease], bytes],
        *,
        lease_signing_key: bytes | None = None,
    ) -> None:
        # Mandate a non-empty lease_signing_key so every lease is cryptographically verified.
        if not isinstance(lease_signing_key, (bytes, bytearray)) or len(lease_signing_key) == 0:
            raise ValueError("RemoteEnclaveStreamAdapter requires a non-empty lease_signing_key.")
        self._fetcher = fetcher
        self._lease_signing_key = bytes(lease_signing_key)

    def stream_object(
        self,
        object_id: str,
        label: SecurityLabel,
        lease: AccessLease,
        *,
        lease_signing_key: bytes | None = None,
    ) -> bytearray:
        """Fetch an enclave payload directly into a zeroizable ``bytearray`` without disk I/O."""
        if lease_signing_key is not None:
            if not isinstance(lease_signing_key, (bytes, bytearray)) or len(lease_signing_key) == 0:
                raise ValueError("RemoteEnclaveStreamAdapter lease_signing_key must be non-empty bytes.")
            eff_signing_key = bytes(lease_signing_key)
        else:
            eff_signing_key = self._lease_signing_key
        if not eff_signing_key:
            raise ValueError("RemoteEnclaveStreamAdapter requires a non-empty lease_signing_key.")
        if not verify_access_lease(lease, eff_signing_key):
            raise LeaseExpiredError(
                f"MLS_LEASE_INVALID: Lease '{lease.lease_id}' failed HMAC verification or is expired."
            )
        if not lease.effective_label.dominates(label):
            raise MLSViolationError(
                f"MLS_ENCLAVE_DENIED: Lease does not dominate remote object label {label.to_dict()}."
            )
        return bytearray(self._fetcher(object_id, lease))
