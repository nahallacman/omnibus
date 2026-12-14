# SPDX-License-Identifier: Apache-2.0
"""Signed operational benchmark and Meshworks golf evaluation attestation."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any

from omnibus_engine.integrations import meshworks_client


def run_attested_golf_eval(
    *,
    signing_key: bytes,
    suite_name: str = "operational-golf-v2",
) -> dict[str, Any]:
    """Run ``meshworks.golf`` benchmark and wrap the scorecard in an HMAC attestation."""
    benchmark = meshworks_client.run_golf_benchmark()
    receipt: dict[str, Any] = {
        "schema_version": "2.0.0",
        "suite": suite_name,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "benchmark": benchmark,
    }
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt["signature_hmac_sha256"] = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return receipt


def verify_eval_attestation(receipt: dict[str, Any], signing_key: bytes) -> bool:
    """Verify the HMAC signature on an evaluation attestation receipt."""
    sig = str(receipt.get("signature_hmac_sha256") or "")
    if not sig:
        return False
    body = {k: v for k, v in receipt.items() if k != "signature_hmac_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
