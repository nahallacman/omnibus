# SPDX-License-Identifier: Apache-2.0
"""Audited cryptographic primitives for Omnibus backed strictly by PyCA ``cryptography``.

Omnibus never rolls custom RSA, HKDF, or ctypes OpenSSL fallback cryptography.
If ``cryptography`` is unavailable, imports fail closed immediately.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CRYPTO_BACKEND = "cryptography"
MIN_RSA_KEY_BITS = 2048

__all__ = [
    "AESGCM",
    "CRYPTO_BACKEND",
    "HKDF",
    "InvalidSignature",
    "InvalidTag",
    "MIN_RSA_KEY_BITS",
    "ec",
    "ed25519",
    "hashes",
    "padding",
    "rsa",
    "serialization",
]
