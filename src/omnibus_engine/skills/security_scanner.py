# SPDX-License-Identifier: Apache-2.0
"""SkillSpector CLI & local static/DLP security scanner adapter with MLS rank >= 30 egress clamping."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import subprocess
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

_SARIF_LEVEL_TO_SEV = {"error": "critical", "warning": "high", "note": "medium"}


@dataclass(frozen=True)
class SkillScanPolicy:
    """Advisory scan policy controlling MLS egress clamps, external CLI invocation, and finding thresholds."""

    max_external_rank: int = 29
    allow_remote_scanner: bool = False
    remote_endpoint: str = ""
    fail_on_severities: frozenset[str] = field(default_factory=lambda: frozenset({"critical"}))
    osv_db_path: str = ""
    max_risk_score: int | None = None
    quarantine_dir: str = ""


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


def parse_sarif_findings(sarif_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized severity/rule/file findings from a SARIF 2.1.0 JSON report."""
    findings: list[dict[str, Any]] = []
    for run in sarif_doc.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "skillspector-finding")
            level = str(res.get("level") or "warning").lower()
            sev = _SARIF_LEVEL_TO_SEV.get(level, "medium")
            loc_uri = ""
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                loc_uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
            msg = str((res.get("message") or {}).get("text") or "")
            findings.append({"file": loc_uri, "rule": f"skillspector:{rule_id}", "severity": sev, "message": msg[:200]})
    return findings


def _run_skillspector_cli(target: Path, pol: SkillScanPolicy) -> tuple[bool, list[dict[str, Any]], str]:
    """Invoke external ``skillspector`` CLI in offline/SARIF mode when available on PATH."""
    binary = shutil.which("skillspector")
    if not binary:
        return False, [], "skillspector_not_on_path"
    cmd = [binary, "scan", str(target), "--format", "sarif"]
    if pol.osv_db_path:
        cmd.extend(["--osv-db-path", pol.osv_db_path])
    if pol.max_risk_score is not None:
        cmd.extend(["--max-risk-score", str(int(pol.max_risk_score))])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if proc.stdout.strip():
        try:
            sarif = json.loads(proc.stdout)
            if isinstance(sarif, dict):
                return True, parse_sarif_findings(sarif), "skillspector_sarif"
        except json.JSONDecodeError:
            pass
    return False, [], f"skillspector_non_sarif_exit_{proc.returncode}"


def scan_skills_with_skillspector(
    target_path: Path,
    *,
    policy: SkillScanPolicy | None = None,
    receipt_path: Path | None = None,
    use_external_cli: bool = True,
) -> dict[str, Any]:
    """Run local static/DLP checks plus optional ``skillspector`` SARIF scan with MLS egress clamping."""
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
                findings.append({"file": str(path), "rule": rule_id, "severity": severity})
        for dlp in scan_payload_for_dlp(text):
            findings.append({"file": str(path), "rule": f"dlp:{dlp['rule']}", "severity": dlp["severity"]})

    cli_used = False
    cli_status = "skipped_egress_clamped" if egress_clamped else "disabled"
    # Allow offline skillspector CLI with local OSV DB even when network egress is clamped.
    if use_external_cli and (not egress_clamped or bool(pol.osv_db_path)):
        cli_used, cli_findings, cli_status = _run_skillspector_cli(target, pol)
        findings.extend(cli_findings)

    blocked = [f for f in findings if f["severity"] in pol.fail_on_severities]
    quarantined: list[str] = []
    if blocked and pol.quarantine_dir:
        qdir = Path(pol.quarantine_dir)
        qdir.mkdir(parents=True, exist_ok=True)
        for bf in blocked:
            src_f = Path(str(bf.get("file") or ""))
            if src_f.is_file():
                dst = qdir / f"{src_f.parent.name}_{src_f.name}"
                shutil.copy2(src_f, dst)
                quarantined.append(str(dst))

    receipt = {
        "schema_version": "2.0.0",
        "scanner": "skillspector-adapter",
        "scanner_mode": scanner_mode,
        "skillspector_cli_used": cli_used,
        "skillspector_cli_status": cli_status,
        "egress_clamped": egress_clamped,
        "target": str(target),
        "mls_label": label.to_dict(),
        "scanned_files": len(files),
        "ok": len(blocked) == 0,
        "finding_count": len(findings),
        "findings": findings,
        "quarantined_files": sorted(set(quarantined)),
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if receipt_path is not None:
        write_json_atomic(Path(receipt_path), receipt)
    return receipt
