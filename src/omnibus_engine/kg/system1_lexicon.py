# SPDX-License-Identifier: Apache-2.0
"""Lexicon, stopwords, stemming, and typed System-1 intent predicate catalog."""

from __future__ import annotations

import math
import re
from typing import Any

SYSTEM1_ENGINE_ID = "omnibus-system1-tree-v1"
SYSTEM1_TREE_SCHEMA = "omnibus.system1-tree.v1"
DEFAULT_MIN_CONFIDENCE = 0.65
DEFAULT_HIGH_ENTROPY_THRESHOLD = 0.85

STOPWORDS = frozenset({
    "a", "about", "after", "all", "an", "and", "any", "are", "as", "at", "be", "been",
    "before", "being", "but", "by", "can", "could", "did", "do", "does", "during",
    "find", "for", "from", "get", "getting", "give", "had", "happen", "happens",
    "has", "have", "having", "here", "how", "i", "if", "in", "into", "is", "it",
    "its", "just", "list", "look", "me", "my", "need", "of", "on", "or", "our",
    "please", "should", "show", "some", "tell", "that", "the", "their", "them",
    "there", "these", "they", "this", "those", "to", "us", "use", "using", "want",
    "was", "we", "were", "what", "when", "where", "which", "while", "who", "why",
    "will", "with", "would", "you", "your",
})

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-_.:/]*")
CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
ERROR_CODE_RE = re.compile(
    r"\b(500|502|503|504|401|403|404|429|oom|oomkilled|crashloopbackoff|crashloop|"
    r"x509|tls|mtls|timeout|estale|econnrefused|nxdomain)\b",
    flags=re.IGNORECASE,
)

STEM_ALIASES: dict[str, str] = {
    "certs": "cert", "certificates": "cert", "certificate": "cert", "mtls": "tls",
    "retries": "retry", "retrying": "retry", "policies": "policy",
    "dependencies": "depend", "dependency": "depend", "depends": "depend",
    "failing": "fail", "failed": "fail", "failures": "fail", "failure": "fail",
    "breaking": "break", "breaks": "break", "broken": "break",
    "rotating": "rotate", "rotation": "rotate",
    "restarting": "restart", "restarts": "restart",
    "deploying": "deploy", "deployments": "deploy", "deployment": "deploy",
    "rollouts": "rollout", "overriding": "override", "overrides": "override",
    "overridden": "override", "owners": "owner", "owning": "owner",
    "owns": "owner", "owned": "owner", "services": "service",
    "runbooks": "runbook", "playbooks": "playbook", "alerts": "alert",
    "alerting": "alert", "webhooks": "webhook", "secrets": "secret",
    "pipelines": "pipeline", "clusters": "cluster", "namespaces": "namespace",
    "databases": "database", "notes": "note", "docs": "doc", "documents": "doc",
    "skills": "skill", "rules": "rule", "standards": "standard", "gates": "gate",
    "checks": "check", "keys": "key", "tokens": "token", "logs": "log",
    "metrics": "metric",
}

INTENT_PREDICATES: tuple[dict[str, Any], ...] = (
    {
        "id": "blast_radius",
        "label": "Blast Radius & Dependencies",
        "action": "traverse_relations_2hop",
        "priority": 1,
        "preferred_kinds": ("service", "component", "system", "repository", "database"),
        "phrases": (
            "what breaks", "blast radius", "depends on", "depend on", "impact of",
            "goes down", "go down", "affected by", "connected to", "consumers of",
            "upstream of", "downstream of",
        ),
        "keywords": (
            "breaks", "break", "impact", "blast", "downstream", "upstream",
            "dependency", "dependencies", "depends", "restart", "restarts",
            "affected", "consumers", "relations", "neighbors",
        ),
    },
    {
        "id": "incident_triage",
        "label": "Incident Triage & Troubleshooting",
        "action": "triage_observations_and_runbooks",
        "priority": 2,
        "preferred_kinds": ("runbook", "service", "component", "note", "skill"),
        "phrases": (
            "returning 503", "returning 502", "returning 500", "returning 401",
            "returning 403", "not working", "how to fix", "why is", "why did",
            "failing with", "cert expired", "certificate expired",
            "connection refused", "crash loop",
        ),
        "keywords": (
            "500", "502", "503", "504", "401", "403", "429", "error", "errors",
            "fail", "failing", "failed", "failure", "crash", "crashloop",
            "crashloopbackoff", "oom", "oomkilled", "timeout", "broken", "down",
            "outage", "expired", "x509", "debug", "troubleshoot", "fix",
            "incident", "symptom", "dlq", "dead-letter", "estale",
        ),
    },
    {
        "id": "runbook_how_to",
        "label": "Runbook & Operational Procedure",
        "action": "retrieve_runbook_and_skills",
        "priority": 3,
        "preferred_kinds": ("runbook", "skill", "doc", "note", "adr", "decision"),
        "phrases": (
            "how do we", "how do i", "how to", "step by step", "procedure for",
            "runbook for", "guide for", "steps to",
        ),
        "keywords": (
            "rotate", "rotation", "procedure", "runbook", "playbook", "deploy",
            "deployment", "rollout", "canary", "setup", "configure", "migrate",
            "migration", "guide", "steps", "checklist", "verify", "backup",
            "restore", "onboarding",
        ),
    },
    {
        "id": "ownership_lookup",
        "label": "Ownership & Team Routing",
        "action": "resolve_owners_and_catalog",
        "priority": 4,
        "preferred_kinds": ("service", "component", "repository", "team", "system"),
        "phrases": (
            "who owns", "owned by", "which team", "owning team",
            "point of contact", "responsible for", "on call", "on-call",
        ),
        "keywords": (
            "owner", "owns", "owned", "team", "maintainer", "maintainers",
            "contact", "oncall", "escalation", "responsible",
        ),
    },
    {
        "id": "governance_override",
        "label": "Governance, Overrides & Policy Locks",
        "action": "resolve_precedence_and_policies",
        "priority": 5,
        "preferred_kinds": ("skill", "policy", "decision", "adr", "doc"),
        "phrases": (
            "which rule wins", "which skill wins", "can we override",
            "non overridable", "security floor", "policy override",
            "tier precedence",
        ),
        "keywords": (
            "override", "overrides", "precedence", "locked", "non_overridable",
            "policy", "policies", "compliance", "pci", "mls", "floor",
            "standard", "standards", "governance", "skill", "skills", "rule",
        ),
    },
    {
        "id": "topology_lookup",
        "label": "Knowledge Graph Discovery",
        "action": "lookup_nodes_and_links",
        "priority": 6,
        "preferred_kinds": ("service", "component", "runbook", "note", "repository", "skill"),
        "phrases": ("where is", "what is", "tell me about", "show me", "docs for", "link to"),
        "keywords": ("architecture", "topology", "catalog", "repo", "repository", "docs", "link"),
    },
)


def shannon_entropy_bernoulli(prob_true: float) -> float:
    """Compute binary Shannon entropy H(p) in bits for a calibrated probability."""
    p = max(1e-6, min(1.0 - 1e-6, float(prob_true)))
    q = 1.0 - p
    return round(-(p * math.log2(p) + q * math.log2(q)), 4)


def logistic_calibrated_prob(log_odds: float) -> float:
    """Map log-odds score ``z`` to a calibrated probability in ``(0, 1)`` via logistic sigmoid."""
    z = max(-12.0, min(12.0, float(log_odds)))
    return round(1.0 / (1.0 + math.exp(-z)), 4)


def stem_token(token: str) -> str:
    """Deterministically normalize a single lowercase token to a lightweight stem."""
    tok = str(token or "").strip().lower()
    if tok in STEM_ALIASES:
        return STEM_ALIASES[tok]
    if len(tok) > 5 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 5 and tok.endswith("ing"):
        return tok[:-3]
    if len(tok) > 4 and tok.endswith("es") and not tok.endswith(("ses", "xes", "zes")):
        return tok[:-1]
    if len(tok) > 4 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
        return tok[:-1]
    return tok


def tokenize_natural_language(text: str, *, keep_stopwords: bool = False) -> list[str]:
    """Extract normalized compound and component search tokens from natural-language text."""
    expanded = CAMEL_RE.sub(r"\1 \2", str(text or ""))
    expanded = expanded.replace("'s", " ").replace("\u2019s", " ").lower()
    raw_matches = TOKEN_RE.findall(expanded)
    out: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        cleaned = tok.strip("._:/-")
        if len(cleaned) < 2:
            return
        if not keep_stopwords and cleaned in STOPWORDS:
            return
        if cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)

    for raw in raw_matches:
        _add(raw)
        if any(sep in raw for sep in ("-", "_", "/", ":", ".")):
            for part in re.split(r"[-_/:.]+", raw):
                _add(part)
    return out


def is_single_compound_identifier(query: str) -> bool:
    """Return True when ``query`` is a single whitespace-free identifier (e.g. ``PRIVATE_CANARY_EXCLUDED``)."""
    stripped = str(query or "").strip()
    return bool(stripped) and len(stripped.split()) == 1 and any(sep in stripped for sep in ("_", "-", ":", "/"))
