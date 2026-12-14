# SPDX-License-Identifier: Apache-2.0
"""AEAD local encrypted envelopes (AES-256-GCM + HKDF-SHA256) and remote enclave adapter."""

from __future__ import annotations

import base64
import ctypes
from datetime import datetime, timezone
import hashlib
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
    if len(master_key) < 16:
        raise ValueError("Master key must be at least 16 bytes.")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    return hkdf.derive(master_key)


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
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    aad = _canonical_aad(object_id, label)
    dek = bytearray(derive_subkey_hkdf(master_key, salt=salt, info=aad))
    try:
        ciphertext = AESGCM(bytes(dek)).encrypt(nonce, plaintext, aad)
    finally:
        zeroize_bytearray(dek)
    return {
        "scheme": AEAD_SCHEME,
        "object_id": object_id,
        "security_label": label.to_dict(),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "sealed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def open_envelope_with_dek(envelope: dict[str, Any], master_key: bytes) -> bytearray:
    """Decrypt and verify a v2 AEAD envelope, returning a wipeable ``bytearray``."""
    if envelope.get("scheme") != AEAD_SCHEME:
        raise ValueError(f"Unsupported AEAD envelope scheme: {envelope.get('scheme')!r}")
    object_id = str(envelope["object_id"])
    label = SecurityLabel.from_dict(envelope.get("security_label"))
    salt = base64.b64decode(envelope["salt_b64"])
    nonce = base64.b64decode(envelope["nonce_b64"])
    ciphertext = base64.b64decode(envelope["ciphertext_b64"])
    aad = _canonical_aad(object_id, label)
    dek = bytearray(derive_subkey_hkdf(master_key, salt=salt, info=aad))
    try:
        plaintext = AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)
    finally:
        zeroize_bytearray(dek)
    return bytearray(plaintext)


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
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._master_key = bytearray(master_key)
        self._lease_signing_key = bytearray(lease_signing_key) if lease_signing_key is not None else None
        self._registry = registry or ClassificationPolicyRegistry()
        self._active_buffers: dict[str, list[bytearray]] = {}

    def _envelope_path(self, object_id: str) -> Path:
        digest = hashlib.sha256(object_id.encode("utf-8")).hexdigest()[:24]
        return self.root_dir / f"{digest}.aead.json"

    def put(self, object_id: str, payload: dict[str, Any] | bytes, label: SecurityLabel) -> dict[str, Any]:
        """Encrypt and persist an object if its rank allows local envelope storage."""
        mode = self._registry.storage_mode_for(label)
        if mode == "remote_only_enclave":
            raise MLSViolationError(
                f"MLS_REMOTE_ONLY_ENCLAVE: Rank {label.rank} object '{object_id}' cannot be written to local disk."
            )
        raw = payload if isinstance(payload, bytes) else json.dumps(payload, sort_keys=True).encode("utf-8")
        envelope = seal_envelope_with_dek(
            object_id=object_id,
            plaintext=raw,
            label=label,
            master_key=bytes(self._master_key),
        )
        write_json_atomic(self._envelope_path(object_id), envelope)
        return envelope

    def get_with_lease(
        self,
        object_id: str,
        lease: AccessLease,
        *,
        lease_signing_key: bytes | None = None,
    ) -> bytearray:
        """Decrypt an object into a tracked RAM buffer after checking MLS lease signature and dominance."""
        eff_signing_key = (
            bytes(lease_signing_key)
            if lease_signing_key is not None
            else (bytes(self._lease_signing_key) if self._lease_signing_key is not None else None)
        )
        if eff_signing_key is not None:
            if not verify_access_lease(lease, eff_signing_key):
                raise LeaseExpiredError(
                    f"MLS_LEASE_INVALID: Lease '{lease.lease_id}' failed HMAC verification or is expired."
                )
        elif lease.is_expired():
            raise LeaseExpiredError(f"Lease '{lease.lease_id}' is expired.")
        envelope = read_json_safe(self._envelope_path(object_id), None)
        if not isinstance(envelope, dict):
            raise KeyError(f"AEAD envelope '{object_id}' not found.")
        obj_label = SecurityLabel.from_dict(envelope.get("security_label"))
        if not lease.effective_label.dominates(obj_label):
            raise MLSViolationError(
                f"MLS_CLEARANCE_DENIED: Lease '{lease.lease_id}' does not dominate label {obj_label.to_dict()}."
            )
        buf = open_envelope_with_dek(envelope, bytes(self._master_key))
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
        for lease_id in list(self._active_buffers.keys()):
            self.revoke_lease(lease_id)
        zeroize_bytearray(self._master_key)
        if self._lease_signing_key is not None:
            zeroize_bytearray(self._lease_signing_key)


class RemoteEnclaveStreamAdapter:
    """In-memory-only stream client for ``remote_only_enclave`` high-rank objects."""

    def __init__(
        self,
        fetcher: Callable[[str, AccessLease], bytes],
        *,
        lease_signing_key: bytes | None = None,
    ) -> None:
        self._fetcher = fetcher
        self._lease_signing_key = bytes(lease_signing_key) if lease_signing_key is not None else None

    def stream_object(
        self,
        object_id: str,
        label: SecurityLabel,
        lease: AccessLease,
        *,
        lease_signing_key: bytes | None = None,
    ) -> bytearray:
        """Fetch an enclave payload directly into a zeroizable ``bytearray`` without disk I/O."""
        eff_key = lease_signing_key if lease_signing_key is not None else self._lease_signing_key
        if eff_key is not None:
            if not verify_access_lease(lease, eff_key):
                raise LeaseExpiredError(
                    f"MLS_LEASE_INVALID: Lease '{lease.lease_id}' failed HMAC verification or is expired."
                )
        elif lease.is_expired():
            raise LeaseExpiredError(f"Lease '{lease.lease_id}' is expired.")
        if not lease.effective_label.dominates(label):
            raise MLSViolationError(
                f"MLS_ENCLAVE_DENIED: Lease does not dominate remote object label {label.to_dict()}."
            )
        return bytearray(self._fetcher(object_id, lease))
