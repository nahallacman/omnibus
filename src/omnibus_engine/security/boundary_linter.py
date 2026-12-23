# SPDX-License-Identifier: Apache-2.0
"""Bell-LaPadula No-Write-Down KG boundary linter, Git-URL scrubber, and Vault-ref gate."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse, urlunparse

from omnibus_engine.security.capsules import scan_payload_for_dlp
from omnibus_engine.security.path_and_dlp_guards import URI_CREDENTIAL_RE, scan_sensitive_text_rules

TIER_RANK: dict[str, int] = {"company": 10, "group": 20, "personal": 30}

_VAULT_REF_PREFIXES = ("vault://", "secret-ref://", "k8s-secret://", "env://")
_SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "private_key",
    "client_secret",
    "authorization",
    "ssh_key",
    "bearer",
}
# Match embedded credentials across all URI schemes, including empty-username DSNs and '/' or '@' in passwords.
_GIT_CREDENTIAL_URL_RE = re.compile(
    r"[a-z][a-z0-9+.\-]*://[^\s@/?#\"'<>()]*:[^\s?#\"'<>]+@[A-Za-z0-9.\-\[:][^\s\"'<>]*",
    re.IGNORECASE,
)
_RFC1918_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b")


def sanitize_git_url(url: str) -> str:
    """Strip embedded RFC-3986 userinfo (``user:pass@``, ``:pass@``, or passwords with '/'/'@') from URI/DSN strings."""
    text = str(url or "").strip()
    if not text or "://" not in text:
        return text
    cleaned = URI_CREDENTIAL_RE.sub(r"\1", text)
    parsed = urlparse(cleaned)
    if parsed.username is None and parsed.password is None:
        return cleaned
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def scan_git_remote_credentials(text: str) -> list[str]:
    """Return all URLs containing embedded username:password credentials."""
    return _GIT_CREDENTIAL_URL_RE.findall(text or "")


def scrub_graph_credentials(payload: Any) -> Any:
    """Recursively strip embedded Git URL credentials from a graph JSON payload."""
    if isinstance(payload, dict):
        return {k: scrub_graph_credentials(v) for k, v in payload.items()}
    if isinstance(payload, list):
        return [scrub_graph_credentials(item) for item in payload]
    if isinstance(payload, str):
        if _GIT_CREDENTIAL_URL_RE.search(payload):
            return _GIT_CREDENTIAL_URL_RE.sub(lambda m: sanitize_git_url(m.group(0)), payload)
        return payload
    return payload


def validate_vault_ref_only(payload: Any, *, path: str = "$") -> list[dict[str, str]]:
    """Fail if any sensitive key stores a raw literal instead of an indirect vault reference."""
    violations: list[dict[str, str]] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            child_path = f"{path}.{key}"
            key_lower = str(key).strip().lower()
            # Flag raw string literals placed directly in secret-bearing fields.
            if key_lower in _SENSITIVE_KEY_NAMES and isinstance(value, str) and value.strip():
                if not value.strip().startswith(_VAULT_REF_PREFIXES):
                    violations.append({
                        "code": "RAW_SECRET_LITERAL",
                        "path": child_path,
                        "message": f"Field '{key}' must store a vault/env reference, not a raw literal.",
                    })
            else:
                violations.extend(validate_vault_ref_only(value, path=child_path))
    elif isinstance(payload, list):
        for idx, item in enumerate(payload):
            violations.extend(validate_vault_ref_only(item, path=f"{path}[{idx}]"))
    return violations


def lint_graph_payload(
    payload: dict[str, Any],
    *,
    target_tier: str = "company",
    allow_private_ips: bool = True,
) -> dict[str, Any]:
    """Run No-Write-Down provenance, credential, Vault-ref, and DLP checks on a KG payload."""
    tier_norm = target_tier.strip().lower()
    violations: list[dict[str, str]] = []
    if tier_norm not in TIER_RANK:
        violations.append({
            "code": "UNKNOWN_TARGET_TIER",
            "path": "$",
            "message": f"Unknown target tier '{tier_norm}' (expected one of {sorted(TIER_RANK)}).",
        })
    target_rank = TIER_RANK.get(tier_norm, 10)

    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    seen_dlp_codes: set[str] = set()
    for hit in scan_payload_for_dlp(serialized):
        code = f"DLP_{hit['rule'].upper()}"
        seen_dlp_codes.add(code)
        violations.append({
            "code": code,
            "path": "$",
            "message": f"Detected forbidden credential pattern ({hit['rule']}).",
        })

    for rule_name in scan_sensitive_text_rules(serialized):
        if rule_name == "uri_credentials":
            continue
        code = f"DLP_{rule_name.upper()}"
        if code not in seen_dlp_codes:
            seen_dlp_codes.add(code)
            violations.append({
                "code": code,
                "path": "$",
                "message": f"Detected forbidden credential pattern ({rule_name}).",
            })

    for bad_url in scan_git_remote_credentials(serialized):
        violations.append({
            "code": "GIT_URL_CREDENTIALS",
            "path": "$",
            "message": f"Embedded credentials detected in URL: {sanitize_git_url(bad_url)}",
        })

    violations.extend(validate_vault_ref_only(payload))

    if not allow_private_ips and _RFC1918_RE.search(serialized):
        violations.append({
            "code": "PRIVATE_LAN_IP_LEAK",
            "path": "$",
            "message": "Private RFC1918 IP detected in public-scoped payload.",
        })

    # Bell-LaPadula No-Write-Down: reject unknown provenance_tier fail-closed and block higher-tier downflow.
    for idx, node in enumerate(payload.get("nodes", []) if isinstance(payload.get("nodes"), list) else []):
        if not isinstance(node, dict):
            continue
        raw_prov = node.get("provenance_tier")
        if raw_prov is not None:
            prov_tier = str(raw_prov).strip().lower()
        else:
            raw_tier = node.get("tier")
            prov_tier = str(raw_tier).strip().lower() if raw_tier is not None else tier_norm
        if prov_tier not in TIER_RANK:
            violations.append({
                "code": "UNKNOWN_PROVENANCE_TIER",
                "path": f"$.nodes[{idx}]",
                "message": (
                    f"Node '{node.get('id', idx)}' carries unknown provenance_tier '{prov_tier}' "
                    f"(expected one of {sorted(TIER_RANK)})."
                ),
            })
            continue
        prov_rank = TIER_RANK[prov_tier]
        if prov_rank > target_rank:
            violations.append({
                "code": "NO_WRITE_DOWN_PROVENANCE",
                "path": f"$.nodes[{idx}]",
                "message": (
                    f"Node '{node.get('id', idx)}' carries higher-tier provenance '{prov_tier}' "
                    f"which cannot flow down into '{tier_norm}'."
                ),
            })

    return {
        "ok": len(violations) == 0,
        "target_tier": tier_norm,
        "violation_count": len(violations),
        "violations": violations,
    }


def enforce_graph_boundary_gate(
    payload: dict[str, Any],
    *,
    target_tier: str = "company",
    allow_private_ips: bool = True,
) -> dict[str, Any]:
    """Raise ``ValueError`` if ``lint_graph_payload`` reports any violation."""
    report = lint_graph_payload(payload, target_tier=target_tier, allow_private_ips=allow_private_ips)
    if not report["ok"]:
        summary = "; ".join(f"{v['code']}@{v['path']}: {v['message']}" for v in report["violations"][:5])
        raise ValueError(f"GRAPH_BOUNDARY_VIOLATION ({report['violation_count']}): {summary}")
    return report


def lint_file(path: Path, *, target_tier: str = "company", allow_private_ips: bool = True) -> dict[str, Any]:
    """Lint a JSON graph file on disk."""
    target = Path(path)
    raw_text = target.read_text(encoding="utf-8")
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "file": str(target),
            "violation_count": 1,
            "violations": [{"code": "INVALID_JSON", "path": "$", "message": str(exc)}],
        }
    report = lint_graph_payload(payload, target_tier=target_tier, allow_private_ips=allow_private_ips)
    report["file"] = str(target)
    return report


def lint_staged_files(paths: list[Path], *, target_tier: str = "company") -> dict[str, Any]:
    """Lint multiple staged JSON files and return an aggregate pass/fail report."""
    reports = [lint_file(Path(p), target_tier=target_tier) for p in paths]
    failed = [r for r in reports if not r["ok"]]
    return {
        "ok": len(failed) == 0,
        "checked": len(reports),
        "failed": len(failed),
        "reports": reports,
    }


def merge_personal_overlay(
    base_graph: dict[str, Any],
    personal_overlay: dict[str, Any],
) -> dict[str, Any]:
    """Merge a personal overlay onto company/group graph in memory without mutating base."""
    nodes_by_id: dict[str, dict[str, Any]] = {}
    for node in base_graph.get("nodes", []):
        if isinstance(node, dict) and node.get("id"):
            nodes_by_id[str(node["id"])] = dict(node)
    for node in personal_overlay.get("nodes", []):
        if isinstance(node, dict) and node.get("id"):
            merged = dict(nodes_by_id.get(str(node["id"]), {}))
            merged.update(node)
            merged.setdefault("tier", "personal")
            nodes_by_id[str(node["id"])] = merged

    edge_keys: set[tuple[str, str, str]] = set()
    edges: list[dict[str, Any]] = []
    for source_list in (base_graph.get("edges", []), personal_overlay.get("edges", [])):
        for edge in source_list:
            if not isinstance(edge, dict):
                continue
            key = (
                str(edge.get("source") or edge.get("from") or ""),
                str(edge.get("target") or edge.get("to") or ""),
                str(edge.get("relation") or edge.get("type") or "relates_to"),
            )
            if key[0] and key[1] and key not in edge_keys:
                edge_keys.add(key)
                edges.append(dict(edge))

    return {
        "schema_version": base_graph.get("schema_version", "2.0.0"),
        "nodes": [nodes_by_id[k] for k in sorted(nodes_by_id)],
        "edges": edges,
    }
