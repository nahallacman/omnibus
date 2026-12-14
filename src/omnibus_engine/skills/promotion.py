# SPDX-License-Identifier: Apache-2.0
"""Y-fork skill promotion governance, DLP gate, and human approval engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from omnibus_engine.security.capsules import scan_payload_for_dlp
from omnibus_engine.skills.diff import build_review_summary, diff_skill, parse_skill_frontmatter


def classify_skill_tier(skill_markdown: str, *, default_tier: str = "group") -> str:
    """Infer target promotion tier from frontmatter metadata."""
    fm, _ = parse_skill_frontmatter(skill_markdown)
    tier = str(fm.get("target_tier") or fm.get("tier") or default_tier).strip().lower()
    if tier in {"company", "group", "personal", "project"}:
        return tier
    return default_tier


def scan_skill_dlp(skill_markdown: str) -> dict[str, Any]:
    """Run credential/PII DLP checks before proposing a skill promotion."""
    findings = scan_payload_for_dlp(skill_markdown)
    return {"ok": len(findings) == 0, "findings": findings}


@dataclass
class SkillReviewEngine:
    """Computes required human approvals (1 vs 2) for skill promotion MRs."""

    company_quorum: int = 2
    group_quorum: int = 1
    approvals: dict[str, set[str]] = field(default_factory=dict)

    def required_approvals(self, *, target_tier: str, impact: str, breaking: bool) -> int:
        # Company-wide or breaking changes always require two distinct human reviewers.
        if target_tier == "company" or breaking or impact == "major":
            return self.company_quorum
        return self.group_quorum

    def record_human_approval(self, proposal_id: str, reviewer_id: str, *, is_human: bool = True) -> dict[str, Any]:
        if not is_human:
            raise PermissionError("SKILL_APPROVAL_HUMAN_ONLY: AI agents may not approve skill promotions.")
        reviewers = self.approvals.setdefault(proposal_id, set())
        reviewers.add(reviewer_id.strip())
        return {"proposal_id": proposal_id, "approved_by": sorted(reviewers), "count": len(reviewers)}


def propose_skill_mr(
    *,
    skill_id: str,
    before_markdown: str,
    after_markdown: str,
    target_tier: str = "group",
    review_engine: SkillReviewEngine | None = None,
) -> dict[str, Any]:
    """Validate DLP, compute semantic diff, and prepare a human-review promotion proposal."""
    dlp = scan_skill_dlp(after_markdown)
    if not dlp["ok"]:
        raise ValueError(f"SKILL_PROMOTION_DLP_BLOCKED: {dlp['findings']}")
    diff_report = diff_skill(before_markdown, after_markdown, skill_id=skill_id)
    engine = review_engine or SkillReviewEngine()
    required = engine.required_approvals(
        target_tier=target_tier,
        impact=diff_report["impact"],
        breaking=diff_report["breaking"],
    )
    return {
        "skill_id": skill_id,
        "target_tier": target_tier,
        "diff": diff_report,
        "review_summary_markdown": build_review_summary(diff_report),
        "required_human_approvals": required,
        "auto_merge_enabled": False,
    }
