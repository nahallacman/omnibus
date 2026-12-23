# SPDX-License-Identifier: Apache-2.0
"""MLS lattice, access leases, M-of-N declassification capsules, boundary linting, and benchmarks."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import time
import uuid
from typing import Any

from omnibus_engine.security.boundary_linter import lint_file
from omnibus_engine.security.capsules import (
    ApproverSignature,
    DeclassificationCapsule,
    DeclassificationCapsuleGate,
    scan_payload_for_dlp,
    sign_capsule_as_human,
)
from omnibus_engine.security.mls_lattice import (
    AccessLease,
    ClassificationPolicyRegistry,
    HostRating,
    SecurityLabel,
    apply_visibility_filter,
    issue_access_lease,
    verify_access_lease,
)
from omnibus_engine.security.public_hygiene import (
    configure_hygiene_parser,
    execute_hygiene_args,
)
from omnibus_engine.store.factory import read_json_safe, write_json_atomic


def _emit(payload: Any) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def _read_secret_env(env_name: str, *, fallback_key: str = "") -> bytes:
    raw = os.environ.get(env_name, "").strip()
    if raw:
        return raw.encode("utf-8")
    if fallback_key:
        return fallback_key.encode("utf-8")
    raise ValueError(f"Secret environment variable '{env_name}' is not set.")


def _capsule_to_dict(cap: DeclassificationCapsule) -> dict[str, Any]:
    return {
        "schema_version": "2.0.0",
        "capsule_id": cap.capsule_id,
        "source_label": cap.source_label.to_dict(),
        "target_label": cap.target_label.to_dict(),
        "payload_sha256": cap.payload_sha256,
        "justification": cap.justification,
        "quorum_m": cap.quorum_m,
        "expires_at": cap.expires_at,
        "signatures": [
            {
                "approver_id": s.approver_id,
                "approver_kind": s.approver_kind,
                "signature_hex": s.signature_hex,
            }
            for s in cap.signatures
        ],
    }


def _capsule_from_dict(doc: dict[str, Any]) -> DeclassificationCapsule:
    reg = ClassificationPolicyRegistry()
    sigs = tuple(
        ApproverSignature(
            approver_id=str(item.get("approver_id") or ""),
            approver_kind=str(item.get("approver_kind") or ""),
            signature_hex=str(item.get("signature_hex") or ""),
        )
        for item in (doc.get("signatures") or [])
        if isinstance(item, dict)
    )
    return DeclassificationCapsule(
        capsule_id=str(doc.get("capsule_id") or ""),
        source_label=reg.resolve_label(doc.get("source_label") or {"rank": 0}),
        target_label=reg.resolve_label(doc.get("target_label") or {"rank": 0}),
        payload_sha256=str(doc.get("payload_sha256") or ""),
        justification=str(doc.get("justification") or ""),
        quorum_m=int(doc.get("quorum_m") or 2),
        expires_at=str(doc.get("expires_at") or ""),
        signatures=sigs,
    )


def register_mls_commands(subparsers: Any) -> None:
    p_mls = subparsers.add_parser("mls", help="MLS lattice dominance checks, leases, capsules, and boundary linting.")
    mls_sub = p_mls.add_subparsers(dest="mls_action", required=True)

    p_chk = mls_sub.add_parser("check", help="Check whether subject clearance dominates object label.")
    p_chk.add_argument("--subject", required=True, help="Clearance label, e.g. restricted:finance or 30:ops")
    p_chk.add_argument("--object", required=True, help="Object label, e.g. confidential:finance or 20")
    p_chk.set_defaults(handler=_cmd_mls_check)

    p_lint = mls_sub.add_parser("lint", help="Lint a JSON KG file for boundary, DLP, and credential leaks.")
    p_lint.add_argument("file_path")
    p_lint.add_argument("--tier", default="company")
    p_lint.set_defaults(handler=_cmd_mls_lint)

    p_hygiene = mls_sub.add_parser(
        "hygiene-lint",
        help="Scan staged files, commit messages, Git remotes, or history using generic and optional local-only hygiene rules.",
    )
    configure_hygiene_parser(p_hygiene)
    p_hygiene.set_defaults(handler=_cmd_mls_hygiene_lint)

    p_lease = mls_sub.add_parser("issue-lease", help="Issue a signed clearance lease clamped to min(user, host).")
    p_lease.add_argument("--subject", required=True)
    p_lease.add_argument("--user-clearance", required=True)
    p_lease.add_argument("--host-id", required=True)
    p_lease.add_argument("--host-max", required=True)
    p_lease.add_argument("--ttl-seconds", type=int, default=3600)
    p_lease.add_argument("--signing-key-env", default="OMNIBUS_LEASE_SIGNING_KEY")
    p_lease.add_argument("--output", default=None)
    p_lease.set_defaults(handler=_cmd_mls_issue_lease)

    p_vlease = mls_sub.add_parser("verify-lease", help="Verify a signed AccessLease JSON file.")
    p_vlease.add_argument("--lease-file", required=True)
    p_vlease.add_argument("--signing-key-env", default="OMNIBUS_LEASE_SIGNING_KEY")
    p_vlease.set_defaults(handler=_cmd_mls_verify_lease)

    p_cc = mls_sub.add_parser("capsule-create", help="Create an M-of-N human declassification capsule draft.")
    p_cc.add_argument("--source", required=True)
    p_cc.add_argument("--target", required=True)
    p_cc.add_argument("--payload-file", required=True)
    p_cc.add_argument("--justification", required=True)
    p_cc.add_argument("--quorum", type=int, default=2)
    p_cc.add_argument("--ttl-seconds", type=int, default=3600)
    p_cc.add_argument("--output", required=True)
    p_cc.set_defaults(handler=_cmd_mls_capsule_create)

    p_cs = mls_sub.add_parser("capsule-sign", help="Attach a human HMAC signature to a declassification capsule.")
    p_cs.add_argument("--capsule-file", required=True)
    p_cs.add_argument("--approver-id", required=True)
    p_cs.add_argument("--approver-secret-env", default="OMNIBUS_APPROVER_SECRET")
    p_cs.set_defaults(handler=_cmd_mls_capsule_sign)

    p_cr = mls_sub.add_parser("capsule-release", help="Verify quorum, payload digest, and DLP to consume a capsule.")
    p_cr.add_argument("--capsule-file", required=True)
    p_cr.add_argument("--payload-file", required=True)
    p_cr.add_argument("--signer-key", action="append", default=[], help="Repeatable approver_id=ENV_VAR mapping.")
    p_cr.add_argument("--min-quorum", type=int, default=2)
    p_cr.set_defaults(handler=_cmd_mls_capsule_release)

    p_bench = mls_sub.add_parser("benchmark", help="Benchmark MLS dominance, visibility filtering, and DLP throughput.")
    p_bench.add_argument("--iterations", type=int, default=1000)
    p_bench.set_defaults(handler=_cmd_mls_benchmark)


def _cmd_mls_check(args: argparse.Namespace) -> int:
    reg = ClassificationPolicyRegistry()
    subj = reg.resolve_label(args.subject)
    obj = reg.resolve_label(args.object)
    dominates = subj.dominates(obj)
    _emit({
        "subject": subj.to_dict(),
        "object": obj.to_dict(),
        "dominates": dominates,
        "object_storage_mode": reg.storage_mode_for(obj),
        "allows_external_cloud": reg.allows_external_cloud(obj),
    })
    return 0 if dominates else 1


def _cmd_mls_lint(args: argparse.Namespace) -> int:
    report = lint_file(Path(args.file_path), target_tier=args.tier)
    _emit(report)
    return 0 if report["ok"] else 1


def _cmd_mls_hygiene_lint(args: argparse.Namespace) -> int:
    return execute_hygiene_args(args)


def _cmd_mls_issue_lease(args: argparse.Namespace) -> int:
    reg = ClassificationPolicyRegistry()
    user_label = reg.resolve_label(args.user_clearance)
    host_label = reg.resolve_label(args.host_max)
    signing_key = _read_secret_env(args.signing_key_env)
    lease = issue_access_lease(
        subject=args.subject,
        user_clearance=user_label,
        host_rating=HostRating(host_id=args.host_id, max_label=host_label),
        signing_key=signing_key,
        ttl_seconds=args.ttl_seconds,
    )
    payload = lease.to_dict()
    if args.output:
        write_json_atomic(Path(args.output), payload)
    return _emit(payload)


def _cmd_mls_verify_lease(args: argparse.Namespace) -> int:
    doc = read_json_safe(Path(args.lease_file), None)
    if not isinstance(doc, dict):
        _emit({"valid": False, "error": "Invalid or missing lease JSON file."})
        return 1
    reg = ClassificationPolicyRegistry()
    lease = AccessLease(
        lease_id=str(doc.get("lease_id") or ""),
        subject=str(doc.get("subject") or ""),
        host_id=str(doc.get("host_id") or ""),
        effective_label=reg.resolve_label(doc.get("effective_label") or {"rank": 0}),
        issued_at=str(doc.get("issued_at") or ""),
        expires_at=str(doc.get("expires_at") or ""),
        signature=str(doc.get("signature") or ""),
    )
    signing_key = _read_secret_env(args.signing_key_env)
    valid = verify_access_lease(lease, signing_key)
    _emit({"valid": valid, "lease_id": lease.lease_id, "effective_label": lease.effective_label.to_dict()})
    return 0 if valid else 1


def _cmd_mls_capsule_create(args: argparse.Namespace) -> int:
    reg = ClassificationPolicyRegistry()
    payload_bytes = Path(args.payload_file).read_bytes()
    expires = (datetime.now(timezone.utc) + timedelta(seconds=max(60, int(args.ttl_seconds)))).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    capsule = DeclassificationCapsule(
        capsule_id=f"cap-{uuid.uuid4().hex[:12]}",
        source_label=reg.resolve_label(args.source),
        target_label=reg.resolve_label(args.target),
        payload_sha256=hashlib.sha256(payload_bytes).hexdigest(),
        justification=args.justification.strip(),
        quorum_m=int(args.quorum),
        expires_at=expires,
    )
    doc = _capsule_to_dict(capsule)
    write_json_atomic(Path(args.output), doc)
    return _emit(doc)


def _cmd_mls_capsule_sign(args: argparse.Namespace) -> int:
    cap_path = Path(args.capsule_file)
    doc = read_json_safe(cap_path, None)
    if not isinstance(doc, dict):
        _emit({"ok": False, "error": f"Capsule file not found or invalid: {cap_path}"})
        return 1
    capsule = _capsule_from_dict(doc)
    secret = _read_secret_env(args.approver_secret_env)
    sig = sign_capsule_as_human(capsule, approver_id=args.approver_id, approver_secret=secret)
    updated = DeclassificationCapsule(
        capsule_id=capsule.capsule_id,
        source_label=capsule.source_label,
        target_label=capsule.target_label,
        payload_sha256=capsule.payload_sha256,
        justification=capsule.justification,
        quorum_m=capsule.quorum_m,
        expires_at=capsule.expires_at,
        signatures=capsule.signatures + (sig,),
    )
    out = _capsule_to_dict(updated)
    write_json_atomic(cap_path, out)
    return _emit({"ok": True, "capsule_id": updated.capsule_id, "signature_count": len(updated.signatures)})


def _cmd_mls_capsule_release(args: argparse.Namespace) -> int:
    doc = read_json_safe(Path(args.capsule_file), None)
    if not isinstance(doc, dict):
        _emit({"ok": False, "error": "Invalid or missing capsule file."})
        return 1
    capsule = _capsule_from_dict(doc)
    signer_keys: dict[str, bytes] = {}
    for entry in args.signer_key or []:
        if "=" not in entry:
            continue
        approver_id, env_name = entry.split("=", 1)
        signer_keys[approver_id.strip()] = _read_secret_env(env_name.strip())
    gate = DeclassificationCapsuleGate(signer_keys, min_quorum=args.min_quorum)
    payload_bytes = Path(args.payload_file).read_bytes()
    result = gate.verify_and_consume(capsule, payload_bytes)
    return _emit(result)


def _cmd_mls_benchmark(args: argparse.Namespace) -> int:
    iters = max(10, int(args.iterations))
    subj = SecurityLabel(30, frozenset({"ops", "finance"}))
    objs = [
        {"id": f"n-{i}", "security_label": {"rank": (i % 4) * 10, "compartments": ["ops"] if i % 2 == 0 else []}}
        for i in range(20)
    ]
    sample_text = "Deployment runbook for svc:gateway port 8091 with zero secrets."

    t0 = time.perf_counter()
    for _ in range(iters):
        subj.dominates(SecurityLabel(20, frozenset({"ops"})))
    dom_sec = time.perf_counter() - t0

    t1 = time.perf_counter()
    vis_iters = max(10, iters // 10)
    for _ in range(vis_iters):
        apply_visibility_filter(objs, subj)
    vis_sec = time.perf_counter() - t1

    t2 = time.perf_counter()
    for _ in range(vis_iters):
        scan_payload_for_dlp(sample_text)
    dlp_sec = time.perf_counter() - t2

    return _emit({
        "iterations": iters,
        "dominance_ops_per_sec": round(iters / max(dom_sec, 1e-9), 1),
        "visibility_filter_20nodes_us": round((vis_sec / vis_iters) * 1_000_000, 2),
        "dlp_scan_us": round((dlp_sec / vis_iters) * 1_000_000, 2),
    })
