# SPDX-License-Identifier: Apache-2.0
"""Shared types, validation helpers, and Markdown formatters for Omnibus knowledge writers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

from omnibus_engine.harvesters.obsidian import _redact_secrets, _sanitize_primary_url, _slugify
from omnibus_engine.harvesters.sources import load_sources_registry
from omnibus_engine.platform.keystore import omnibus_home
from omnibus_engine.security.mls_lattice import SecurityLabel
from omnibus_engine.security.path_and_dlp_guards import (
    is_junction_path_compat,
    redact_sensitive_text,
    reject_unc_or_device_path,
    sanitize_untrusted_text,
)
from omnibus_engine.store.factory import read_json_safe

VALID_LEVELS: tuple[str, ...] = ("company", "group", "personal", "project", "project_local")
SHARED_LEVELS: frozenset[str] = frozenset({"company", "group"})
_SAFE_SUBFOLDER_RE = re.compile(r"[^a-zA-Z0-9_\-/]+")

OBSIDIAN_KIND_FOLDERS: dict[str, str] = {
    "decision": "Decisions",
    "runbook": "Runbooks",
    "concept": "Architecture",
    "service": "Applications",
    "workflow": "Plans",
    "process": "Scripts",
    "moc": "Architecture",
    "knowledge_article": "Notes",
    "note": "Notes",
}
OBSIDIAN_DOMAIN_FOLDERS: dict[str, str] = {
    "deployments_k8s": "Applications",
    "hardware_topology": "Servers",
    "company_org": "Architecture",
    "processes_workflows": "Scripts",
    "observability": "Observability",
    "security": "Certificates",
    "testing": "Testing",
}
PROJECT_CATEGORY_BY_KIND: dict[str, str] = {
    "decision": "decisions",
    "concept": "architecture",
    "service": "architecture",
    "runbook": "operations",
    "workflow": "workflow",
    "process": "workflow",
}


@dataclass
class WriteRequest:
    """Normalized request to classify, organize, and persist knowledge across levels/adapters."""

    title: str
    content: str = ""
    summary: str = ""
    level: str = "auto"
    adapter: str = "auto"
    kind: str = "note"
    domain: str = ""
    id: str = ""
    tags: tuple[str, ...] = ()
    links: tuple[str, ...] = ()
    primary_url: str = ""
    control_plane_urls: tuple[dict[str, str], ...] = ()
    symptom: str = ""
    resolution: str = ""
    workspace: str = ""
    vault: str = ""
    docs_path: str = ""
    source_id: str = ""
    subfolder: str = ""
    mls_rank: int = 0
    compartments: tuple[str, ...] = ()
    rationale: str = ""
    proposed_by: str = ""
    auto_sync: bool = True
    auto_link: bool = True
    dry_run: bool = False


@dataclass
class WriteResult:
    """Compact structured receipt emitted by every knowledge writer adapter."""

    ok: bool
    level: str
    adapter: str
    action: str
    location: str
    path: str = ""
    ids: list[str] = field(default_factory=list)
    graph_revision: str = ""
    queue_id: str = ""
    linked_nodes: list[str] = field(default_factory=list)
    synced: bool = False
    validation: str = "ok"
    warnings: list[str] = field(default_factory=list)
    dry_run: bool = False
    routing_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "level": self.level,
            "adapter": self.adapter,
            "action": self.action,
            "location": self.location,
            "path": self.path,
            "ids": list(self.ids),
            "graph_revision": self.graph_revision,
            "queue_id": self.queue_id,
            "linked_nodes": list(self.linked_nodes),
            "synced": self.synced,
            "validation": self.validation,
            "warnings": list(self.warnings),
            "dry_run": self.dry_run,
            "routing_reason": self.routing_reason,
        }


class KnowledgeWriterAdapter(ABC):
    """Pluggable contract for writing knowledge to a tier, vault, repo, or review queue."""

    adapter_id: str = "base"
    description: str = ""
    supported_levels: tuple[str, ...] = ("personal",)
    requires_review_levels: tuple[str, ...] = ()

    def describe(self) -> dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "description": self.description,
            "supported_levels": list(self.supported_levels),
            "requires_review_levels": list(self.requires_review_levels),
        }

    @abstractmethod
    def write(
        self,
        req: WriteRequest,
        *,
        home: Path | None = None,
        clearance: SecurityLabel | None = None,
        security_mode: str | None = None,
    ) -> WriteResult:
        """Persist knowledge using this adapter and return a compact WriteResult."""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_text(raw: str, max_len: int = 0) -> str:
    redacted, _ = redact_sensitive_text(_redact_secrets(str(raw or "")))
    if max_len > 0:
        return sanitize_untrusted_text(redacted, max_len=max_len)
    return redacted.replace("\r\n", "\n").replace("\r", "\n")


def clean_tags(tags: tuple[str, ...] | list[str]) -> list[str]:
    out: set[str] = set()
    for raw in tags:
        cleaned = sanitize_untrusted_text(_redact_secrets(str(raw or "").lower()), max_len=64)
        if cleaned:
            out.add(cleaned)
    return sorted(out)[:32]


def check_write_clearance(req: WriteRequest, clearance: SecurityLabel | None) -> None:
    if clearance is None:
        return
    req_label = SecurityLabel(
        rank=max(0, min(100, int(req.mls_rank))),
        compartments=frozenset(str(c).strip().lower() for c in req.compartments if str(c).strip()),
    )
    if not clearance.dominates(req_label):
        raise PermissionError(
            f"MLS_CLEARANCE_DENIED: Caller clearance {clearance.to_dict()} cannot write label {req_label.to_dict()}."
        )


def validate_dir_root(raw_dir: str, label: str) -> Path:
    text = str(raw_dir or "").strip()
    if not text:
        raise ValueError(f"Missing required directory path for {label}.")
    reject_unc_or_device_path(text)
    candidate = Path(text)
    if candidate.is_symlink() or is_junction_path_compat(candidate):
        raise ValueError(f"Refused symlink or junction {label} directory: '{text}'.")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_dir() or resolved == resolved.parent:
        raise ValueError(f"Refused non-directory or filesystem root for {label}: '{resolved}'.")
    return resolved


def safe_child_target(root: Path, rel_parts: tuple[str, ...]) -> Path:
    target = root.joinpath(*rel_parts)
    cur = root
    for part in rel_parts[:-1]:
        cur = cur / part
        if cur.exists() and (cur.is_symlink() or is_junction_path_compat(cur)):
            raise ValueError(f"Refused symlink or junction inside target path: '{cur}'.")
    if target.exists() and (target.is_symlink() or is_junction_path_compat(target)):
        raise ValueError(f"Refused symlink or junction target file: '{target}'.")
    resolved = target.resolve(strict=False)
    if not resolved.is_relative_to(root):
        raise ValueError(f"Target path escapes allowed root '{root}': '{resolved}'.")
    return resolved


def sanitize_subfolder(raw: str) -> str:
    cleaned = str(raw or "").strip().replace("\\", "/").strip("/")
    if not cleaned:
        return ""
    parts: list[str] = []
    for seg in cleaned.split("/"):
        if not seg or seg in {".", ".."}:
            raise ValueError(f"Unsafe subfolder segment in '{raw}'.")
        safe = _SAFE_SUBFOLDER_RE.sub("-", seg).strip("-_")
        if safe:
            parts.append(safe)
    return "/".join(parts)


def yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()
    return f'"{escaped}"'


def sanitize_primary_url_or_raise(raw_url: str) -> str:
    safe_url, warn = _sanitize_primary_url(raw_url)
    if raw_url and (warn or not safe_url):
        raise ValueError(f"Invalid primary_url: {warn or 'must be http(s)'}")
    return safe_url


def sanitize_cp_urls(items: tuple[dict[str, str], ...] | list[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in items:
        if isinstance(item, dict) and item.get("url"):
            u_clean = sanitize_primary_url_or_raise(str(item["url"]))
            out.append({
                "label": sanitize_untrusted_text(item.get("label") or u_clean, max_len=160) or u_clean,
                "url": u_clean,
                "system": sanitize_untrusted_text(item.get("system") or "web", max_len=64) or "web",
            })
    return out


def format_markdown_note(
    req: WriteRequest,
    *,
    safe_title: str,
    safe_body: str,
    safe_tags: list[str],
    safe_links: list[str],
    safe_url: str,
) -> str:
    lines = ["---", f"title: {yaml_quote(safe_title)}", f"kind: {_slugify(req.kind or 'note', fallback='note')}"]
    if req.domain.strip():
        lines.append(f"domain: {_slugify(req.domain, fallback='processes_workflows')}")
    lines.append(f"mls_rank: {max(0, min(100, int(req.mls_rank)))}")
    clean_comps = sorted({str(c).strip().lower() for c in req.compartments if str(c).strip()})
    if clean_comps:
        lines.append(f"compartments: [{', '.join(clean_comps)}]")
    if safe_tags:
        lines.append(f"tags: [{', '.join(safe_tags)}]")
    if safe_url:
        lines.append(f"primary_url: {yaml_quote(safe_url)}")
    lines.extend([f"updated_at: {now_iso()}", "managed_by: omnibus", "---", "", f"# {safe_title}", ""])
    lines.append(safe_body.strip() or clean_text(req.summary))
    if safe_links:
        lines.extend(["", "## Related"])
        for link in safe_links:
            lines.append(f"- [[{link}]]" if ":" not in link and "/" not in link else f"- `{link}`")
    return "\n".join(lines).rstrip() + "\n"


def resolve_configured_obsidian_vault(explicit: str = "", *, home: Path | None = None) -> Path | None:
    if explicit.strip():
        return validate_dir_root(explicit, "obsidian_vault")
    reg = load_sources_registry(home=home)
    for src in reg.get("sources", []):
        if src.get("type") == "obsidian_vault" and bool(src.get("enabled", True)):
            raw = str((src.get("config") or {}).get("vault") or "").strip()
            if raw and Path(raw).is_dir():
                return validate_dir_root(raw, "obsidian_vault")
    base_home = Path(home) if home is not None else omnibus_home()
    cfg = read_json_safe(base_home / "config.json", None)
    if isinstance(cfg, dict):
        last_vault = str(cfg.get("last_obsidian_vault") or "").strip()
        if last_vault and Path(last_vault).is_dir():
            return validate_dir_root(last_vault, "obsidian_vault")
    return None


def pick_obsidian_subfolder(vault_root: Path, req: WriteRequest) -> str:
    if req.subfolder.strip():
        return sanitize_subfolder(req.subfolder)
    existing = {p.name.lower(): p.name for p in vault_root.iterdir() if p.is_dir() and not p.name.startswith(".")}
    candidates: list[str] = []
    if req.kind.strip().lower() in OBSIDIAN_KIND_FOLDERS:
        candidates.append(OBSIDIAN_KIND_FOLDERS[req.kind.strip().lower()])
    if req.domain.strip().lower() in OBSIDIAN_DOMAIN_FOLDERS:
        candidates.append(OBSIDIAN_DOMAIN_FOLDERS[req.domain.strip().lower()])
    candidates.extend(["Notes", "Architecture"])
    for cand in candidates:
        if cand.lower() in existing:
            return existing[cand.lower()]
    return candidates[0] if candidates else "Notes"


def find_matching_source_ids(target_dir: Path, source_types: frozenset[str], *, home: Path | None = None) -> list[str]:
    reg = load_sources_registry(home=home)
    matched: list[str] = []
    target_res = target_dir.resolve()
    for src in reg.get("sources", []):
        if not bool(src.get("enabled", True)) or str(src.get("type") or "") not in source_types:
            continue
        cfg = src.get("config") or {}
        for key in ("vault", "path", "company", "group", "personal", "project"):
            raw = str(cfg.get(key) or "").strip()
            if not raw:
                continue
            try:
                cfg_res = Path(raw).resolve()
            except OSError:
                continue
            if target_res == cfg_res or target_res.is_relative_to(cfg_res):
                matched.append(str(src["id"]))
                break
    return matched
