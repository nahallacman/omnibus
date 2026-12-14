# SPDX-License-Identifier: Apache-2.0
"""Public-clean SkillSpector security scanner adapter with MLS rank >= 30 egress clamping."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

from omnibus_engine.security.capsules import scan_payload_for_dlp
from omnibus_engine.security.mls_lattice import ClassificationPolicyRegistry, SecurityLabel
from omnibus_engine.skills.diff import parse_skill_frontmatter
from omnibus_engine.store.factory import read_json_safe, write_json_atomic

_SUSPICIOUS_SKILL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("prompt_injection_override", "high", re.compile(r"(?i)ignore\s+all\s+previous\s+instructions")),
    ("curl_pipe_shell", "critical", re.compile(r"(?i)curl\s+[^|\n]+\|\s*(?:ba)?sh\b")),
    ("exfil_env_dump", "high", re.compile(r"(?i)(?:printenv|env)\s*\|\s*(?:curl|nc|wget)")),
    ("disable_tls_verify", "medium", re.compile(r"(?i)(?:verify\s*=\s*False|--insecure|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0)")),
)


@dataclass(frozen=True)
class SkillScanPolicy:
    """Advisory scan policy controlling MLS egress clamps and finding thresholds."""

    max_external_rank: int = 29
    allow_remote_scanner: bool = False
    remote_endpoint: str = ""
    fail_on_severities: frozenset[str] = field(default_factory=lambda: frozenset({"critical"}))


def detect_target_mls_classification(
    target_path: Path,
    *,
    registry: ClassificationPolicyRegistry | None = None,
) -> SecurityLabel:
    """Infer the highest MLS classification across a skill file or project ``.ai/`` directory."""
    reg = registry or ClassificationPolicyRegistry()
    target = Path(target_path)
    high = SecurityLabel(0)

    project_json = target / ".ai" / "project.json" if target.is_dir() else target.parent / "project.json"
    if project_json.is_file():
        meta = read_json_safe(project_json, {})
        if isinstance(meta, dict) and meta.get("classification"):
            high = high.join(reg.resolve_label(meta["classification"]))

    files = [target] if target.is_file() else sorted(target.rglob("SKILL.md"))
    for path in files:
        if not path.is_file():
            continue
        fm, _ = parse_skill_frontmatter(path.read_text(encoding="utf-8", errors="replace"))
        raw_cls = fm.get("classification") or fm.get("security_label")
        if raw_cls is not None:
            high = high.join(reg.resolve_label(raw_cls))
    return high


def scan_skills_with_skillspector(
    target_path: Path,
    *,
    policy: SkillScanPolicy | None = None,
    receipt_path: Path | None = None,
) -> dict[str, Any]:
    """Run local static & DLP checks over skills with fail-closed MLS egress clamping."""
    pol = policy or SkillScanPolicy()
    target = Path(target_path)
    label = detect_target_mls_classification(target)

    # Clamp external scanner egress whenever target classification reaches restricted rank (>= 30).
    egress_clamped = label.rank > pol.max_external_rank or not pol.allow_remote_scanner
    scanner_mode = "local_static_only" if egress_clamped else "hybrid_advisory"

    files = [target] if target.is_file() else sorted(target.rglob("SKILL.md"))
    findings: list[dict[str, Any]] = []
    for path in files:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for rule_id, severity, pattern in _SUSPICIOUS_SKILL_PATTERNS:
            if pattern.search(text):
                findings.append({
                    "file": str(path),
                    "rule": rule_id,
                    "severity": severity,
                })
        for dlp in scan_payload_for_dlp(text):
            findings.append({
                "file": str(path),
                "rule": f"dlp:{dlp['rule']}",
                "severity": dlp["severity"],
            })

    blocked = [f for f in findings if f["severity"] in pol.fail_on_severities]
    receipt = {
        "schema_version": "2.0.0",
        "scanner": "skillspector-adapter",
        "scanner_mode": scanner_mode,
        "egress_clamped": egress_clamped,
        "target": str(target),
        "mls_label": label.to_dict(),
        "scanned_files": len(files),
        "ok": len(blocked) == 0,
        "finding_count": len(findings),
        "findings": findings,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if receipt_path is not None:
        write_json_atomic(Path(receipt_path), receipt)
    return receipt
