# SPDX-License-Identifier: Apache-2.0
"""Semantic Markdown & YAML frontmatter differ for governed AI skills."""

from __future__ import annotations

import difflib
import re
from typing import Any

import yaml

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)


def parse_skill_frontmatter(markdown_text: str) -> tuple[dict[str, Any], str]:
    """Split optional YAML frontmatter (``---``) from Markdown body."""
    normalized = markdown_text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return {}, normalized
    end_idx = normalized.find("\n---", 4)
    if end_idx == -1:
        return {}, normalized
    raw_yaml = normalized[4:end_idx]
    body_start = end_idx + 4
    if body_start < len(normalized) and normalized[body_start] == "\n":
        body_start += 1
    body = normalized[body_start:]
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError:
        parsed = {}
    return (parsed if isinstance(parsed, dict) else {}), body


def split_body_sections(body: str) -> dict[str, str]:
    """Partition a Markdown body into ordered ``heading -> content`` sections."""
    sections: dict[str, str] = {}
    matches = list(_HEADING_RE.finditer(body))
    if not matches:
        stripped = body.strip()
        if stripped:
            sections["_preamble"] = stripped
        return sections

    preamble = body[: matches[0].start()].strip()
    if preamble:
        sections["_preamble"] = preamble

    for idx, match in enumerate(matches):
        title = match.group(2).strip()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        sections[title] = body[start:end].strip()
    return sections


def diff_frontmatter(old_fm: dict[str, Any], new_fm: dict[str, Any]) -> dict[str, Any]:
    """Compute added, removed, and modified frontmatter fields."""
    old_keys = set(old_fm.keys())
    new_keys = set(new_fm.keys())
    added = {k: new_fm[k] for k in sorted(new_keys - old_keys)}
    removed = {k: old_fm[k] for k in sorted(old_keys - new_keys)}
    changed: dict[str, dict[str, Any]] = {}
    for key in sorted(old_keys & new_keys):
        if old_fm[key] != new_fm[key]:
            changed[key] = {"before": old_fm[key], "after": new_fm[key]}
    return {"added": added, "removed": removed, "changed": changed}


def diff_body_sections(old_sections: dict[str, str], new_sections: dict[str, str]) -> dict[str, Any]:
    """Compute section-level additions, removals, and line-level unified diffs."""
    old_keys = set(old_sections.keys())
    new_keys = set(new_sections.keys())
    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    modified: dict[str, str] = {}
    for heading in sorted(old_keys & new_keys):
        if old_sections[heading] != new_sections[heading]:
            udiff = "\n".join(
                difflib.unified_diff(
                    old_sections[heading].splitlines(),
                    new_sections[heading].splitlines(),
                    fromfile=f"before:{heading}",
                    tofile=f"after:{heading}",
                    lineterm="",
                )
            )
            modified[heading] = udiff
    return {"added_sections": added, "removed_sections": removed, "modified_sections": modified}


def classify_breaking(fm_diff: dict[str, Any], body_diff: dict[str, Any]) -> list[str]:
    """Identify breaking governance changes (e.g., removing non_overridable or mandatory rules)."""
    reasons: list[str] = []
    changed = fm_diff.get("changed", {})
    removed_fm = fm_diff.get("removed", {})

    if "non_overridable" in removed_fm and removed_fm["non_overridable"] is True:
        reasons.append("Removed non_overridable=true lock.")
    if "non_overridable" in changed and changed["non_overridable"]["before"] is True and not changed["non_overridable"]["after"]:
        reasons.append("Downgraded non_overridable from true to false.")
    if "classification" in changed or "security_label" in changed:
        reasons.append("Modified skill MLS classification metadata.")
    if body_diff.get("removed_sections"):
        reasons.append(f"Removed sections: {', '.join(body_diff['removed_sections'])}.")
    return reasons


def compute_impact(fm_diff: dict[str, Any], body_diff: dict[str, Any]) -> str:
    """Classify semantic change impact as ``none``, ``patch``, ``minor``, or ``major``."""
    breaking = classify_breaking(fm_diff, body_diff)
    if breaking:
        return "major"
    has_fm = bool(fm_diff["added"] or fm_diff["removed"] or fm_diff["changed"])
    has_sections = bool(body_diff["added_sections"] or body_diff["removed_sections"])
    has_mods = bool(body_diff["modified_sections"])
    if has_fm or has_sections:
        return "minor"
    if has_mods:
        return "patch"
    return "none"


def diff_skill(before_text: str, after_text: str, *, skill_id: str = "skill") -> dict[str, Any]:
    """Compute a complete structured semantic diff between two versions of a skill."""
    old_fm, old_body = parse_skill_frontmatter(before_text)
    new_fm, new_body = parse_skill_frontmatter(after_text)
    fm_diff = diff_frontmatter(old_fm, new_fm)
    body_diff = diff_body_sections(split_body_sections(old_body), split_body_sections(new_body))
    breaking = classify_breaking(fm_diff, body_diff)
    impact = compute_impact(fm_diff, body_diff)
    return {
        "skill_id": skill_id,
        "impact": impact,
        "breaking": bool(breaking),
        "breaking_reasons": breaking,
        "frontmatter": fm_diff,
        "body": body_diff,
    }


def build_review_summary(diff_report: dict[str, Any]) -> str:
    """Render a concise Markdown review summary suitable for GitLab/GitHub MR comments."""
    lines = [
        f"### Skill Diff Summary: `{diff_report['skill_id']}`",
        f"- Impact: **{diff_report['impact']}** (breaking: `{diff_report['breaking']}`)",
    ]
    if diff_report.get("breaking_reasons"):
        lines.append("- Breaking reasons:")
        for reason in diff_report["breaking_reasons"]:
            lines.append(f"  - {reason}")
    body = diff_report.get("body", {})
    if body.get("added_sections"):
        lines.append(f"- Added sections: {', '.join(body['added_sections'])}")
    if body.get("removed_sections"):
        lines.append(f"- Removed sections: {', '.join(body['removed_sections'])}")
    if body.get("modified_sections"):
        lines.append(f"- Modified sections: {', '.join(sorted(body['modified_sections']))}")
    return "\n".join(lines) + "\n"
