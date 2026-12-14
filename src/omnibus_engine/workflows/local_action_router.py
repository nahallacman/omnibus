# SPDX-License-Identifier: Apache-2.0
"""Air-gapped System-1 (Jev-style) + loopback local-LLM allowlisted action router.

Handles routine operational tasks (git status, fast-forward git pull, recent git log,
CI pipeline status, failed CI log summary, and Omnibus KG Q&A) with 0 cloud LLM tokens
via a 3-stage cascade:
  Stage 0: Deterministic calibrated lexical/predicate decision tree (0 LLM tokens)
  Stage 1: Optional strictly loopback local small model (127.0.0.1 Ollama / llama-server)
  Stage 2: Fail-closed System-2 escalation for complex, ambiguous, or unsafe requests
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
from pathlib import Path
import re
import time
from typing import Any, Sequence
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from omnibus_engine.workflows.local_action_executors import (
    ALLOWED_ACTION_IDS,
    CiFailedLogFetcher,
    CiStatusFetcher,
    LocalLlmCaller,
    MUTATING_ACTION_IDS,
    SAFE_REF_RE,
    execute_allowlisted_action,
    redact_router_output,
    resolve_allowed_repo,
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})

# Hard-block prompt injection, shell metacharacters, and destructive operations before any routing.
_INJECTION_AND_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("prompt_injection", re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?\b|<system>|\[/?inst\]")),
    ("shell_metachar", re.compile(r"(?:;|&&|\|\||`|\$\(|\r|\n|\x00|\|)")),
    ("destructive_git", re.compile(r"(?i)\b(?:reset\s+--hard|push\s+(?:-f|--force)|clean\s+-[a-z]*f|branch\s+-D|rebase\s+-i|checkout\s+--\s+\.)\b")),
    ("destructive_fs_or_k8s", re.compile(r"(?i)\b(?:rm\s+-rf|remove-item\s+-recurse|del\s+/[sqf]|format-volume|kubectl\s+(?:delete|exec|apply|patch)|helm\s+uninstall|drop\s+table)\b")),
    ("secret_exfil", re.compile(r"(?i)\b(?:dump|print|show|reveal|exfiltrate|cat|echo)\b.*\b(?:secret|password|private\s*key|api[_\s-]*key|token|\.env)\b")),
)

# Weighted deterministic Stage-0 predicates per allowlisted action (0 LLM tokens).
_ACTION_PHRASES: dict[str, tuple[tuple[str, float], ...]] = {
    "git_status": (
        ("git status", 4.2), ("working tree", 3.0), ("modified files", 3.0), ("uncommitted", 2.8),
        ("dirty files", 2.8), ("what changed in git", 3.4), ("whats modified", 3.2),
        ("what's modified", 3.2), ("current branch", 2.4), ("check status", 2.2),
    ),
    "git_pull_ff": (
        ("git pull", 4.4), ("pull latest", 3.8), ("pull changes", 3.4), ("fast-forward pull", 3.6),
        ("sync latest", 2.8), ("update repo", 2.5), ("pull origin", 3.4), ("pull main", 3.4),
    ),
    "git_recent_log": (
        ("git log", 4.4), ("recent commits", 3.8), ("last commits", 3.6), ("latest commits", 3.6),
        ("commit history", 3.4), ("latest commit", 3.2), ("show commits", 3.0),
    ),
    "ci_pipeline_status": (
        ("pipeline finish", 4.2), ("pipeline finished", 4.2), ("pipeline status", 4.2),
        ("check pipeline", 4.0), ("ci status", 3.8), ("ci finish", 3.8), ("ci finished", 3.8),
        ("build finish", 3.4), ("build finished", 3.4), ("mr pipeline", 3.4), ("check ci", 3.2),
    ),
    "ci_failed_job_summary": (
        ("why did pipeline fail", 4.6), ("why did the pipeline fail", 4.6), ("why did ci fail", 4.4),
        ("failed job log", 4.2), ("summarize ci failure", 4.4), ("summarize build failure", 4.2),
        ("summarize failed job", 4.2), ("ci failure", 3.6), ("pipeline failed", 3.4), ("failed pipeline log", 4.0),
    ),
    "omnibus_kg_ask": (
        ("knowledge graph", 3.8), ("ask omnibus", 4.0), ("what breaks if", 3.6), ("blast radius", 3.6),
        ("runbook for", 3.2), ("how do we rotate", 3.4), ("who owns", 3.2), ("which skill overrides", 3.6),
    ),
}

_ESTIMATED_CLOUD_TOKENS_PER_ACTION: dict[str, int] = {
    "git_status": 1800,
    "git_pull_ff": 2200,
    "git_recent_log": 2000,
    "ci_pipeline_status": 4500,
    "ci_failed_job_summary": 9500,
    "omnibus_kg_ask": 6000,
}


def validate_loopback_llm_url(url: str) -> str:
    """Enforce strict air-gap loopback-only local LLM endpoints (reject cloud/LAN/IMDS)."""
    cleaned = str(url or "").strip()
    if not cleaned or any(ch in cleaned for ch in ("\r", "\n", "\x00", " ")):
        raise PermissionError("AIRGAP_NON_LOOPBACK_LLM_BLOCKED: empty or malformed LLM URL.")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise PermissionError(f"AIRGAP_NON_LOOPBACK_LLM_BLOCKED: scheme '{parsed.scheme}' forbidden.")
    if parsed.username is not None or parsed.password is not None:
        raise PermissionError("AIRGAP_NON_LOOPBACK_LLM_BLOCKED: embedded credentials forbidden.")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise PermissionError("AIRGAP_NON_LOOPBACK_LLM_BLOCKED: missing host.")
    if host not in _LOOPBACK_HOSTS:
        try:
            ip_obj = ipaddress.ip_address(host.strip("[]"))
            if not ip_obj.is_loopback:
                raise PermissionError(f"AIRGAP_NON_LOOPBACK_LLM_BLOCKED: non-loopback IP '{host}'.")
        except ValueError as exc:
            raise PermissionError(f"AIRGAP_NON_LOOPBACK_LLM_BLOCKED: non-loopback host '{host}'.") from exc
    return cleaned.rstrip("/")


def detect_unsafe_or_injection_request(request_text: str) -> str | None:
    """Return a block reason code if ``request_text`` contains injection, shell meta, or destructive intent."""
    text = str(request_text or "")
    for code, pat in _INJECTION_AND_SHELL_PATTERNS:
        if pat.search(text):
            return code
    return None


def _compute_confidence_and_entropy(scores: dict[str, float]) -> tuple[str | None, float, float, dict[str, float]]:
    if not scores:
        return None, 0.0, 2.58, {}
    max_s = max(scores.values())
    if max_s <= 0.0:
        return None, 0.0, 2.58, {k: 0.0 for k in scores}
    exps = {k: math.exp((v - max_s) * 1.15) for k, v in scores.items()}
    total = sum(exps.values()) or 1.0
    probs = {k: v / total for k, v in exps.items()}
    top_action = max(probs, key=lambda k: probs[k])
    entropy = -sum(p * math.log2(p) for p in probs.values() if p > 1e-12)
    return top_action, round(probs[top_action], 4), round(entropy, 4), {k: round(v, 4) for k, v in probs.items()}


def classify_stage0_jev(request_text: str) -> dict[str, Any]:
    """Deterministic Stage-0 Jev decision tree classifier (0 LLM tokens, <20 ms)."""
    low = re.sub(r"\s+", " ", str(request_text or "").strip().lower())
    scores: dict[str, float] = {aid: 0.0 for aid in ALLOWED_ACTION_IDS}
    matched_signals: dict[str, list[str]] = {aid: [] for aid in ALLOWED_ACTION_IDS}

    for aid, phrases in _ACTION_PHRASES.items():
        for phrase, weight in phrases:
            if phrase in low:
                scores[aid] += weight
                matched_signals[aid].append(phrase)

    params: dict[str, Any] = {}
    num_m = re.search(r"\b(?:last|recent|top)\s+(\d{1,2})\b", low)
    if num_m:
        params["limit"] = max(1, min(20, int(num_m.group(1))))
    branch_m = re.search(r"\bbranch\s+([A-Za-z0-9._/\-]{1,80})\b", str(request_text or ""))
    if branch_m and SAFE_REF_RE.fullmatch(branch_m.group(1)):
        params["branch"] = branch_m.group(1)

    top_action, conf, entropy, probs = _compute_confidence_and_entropy(scores)
    top_score = scores.get(top_action or "", 0.0)
    resolved = bool(top_action and top_score >= 3.0 and conf >= 0.85 and entropy <= 0.65)
    return {
        "action_id": top_action if resolved else None,
        "candidate_action_id": top_action,
        "confidence": conf,
        "entropy_bits": entropy,
        "resolved": resolved,
        "signals": matched_signals.get(top_action or "", []),
        "params": params,
        "probabilities": probs,
    }


def _default_local_llm_call(
    base_url: str,
    model_name: str,
    prompt: str,
    timeout_sec: float = 8.0,
) -> tuple[dict[str, Any], int]:
    """Call loopback Ollama (/api/generate) or OpenAI-compatible llama-server (/v1/chat/completions)."""
    safe_base = validate_loopback_llm_url(base_url)
    opener = build_opener(ProxyHandler({}))
    is_openai_compat = safe_base.endswith("/v1") or "/v1/" in safe_base
    if is_openai_compat:
        endpoint = f"{safe_base}/chat/completions" if safe_base.endswith("/v1") else f"{safe_base}/v1/chat/completions"
        body = {
            "model": model_name,
            "temperature": 0.0,
            "max_tokens": 160,
            "messages": [{"role": "user", "content": prompt}],
        }
    else:
        endpoint = f"{safe_base}/api/generate"
        body = {
            "model": model_name,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0, "num_predict": 160},
        }
    req = Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(req, timeout=timeout_sec) as resp:  # noqa: S310
        raw = resp.read(65536).decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    if is_openai_compat:
        content = str((((parsed.get("choices") or [{}])[0].get("message") or {}).get("content")) or "").strip()
        usage = parsed.get("usage") or {}
        toks = int(usage.get("total_tokens") or (len(prompt) + len(content)) // 4)
    else:
        content = str(parsed.get("response") or "").strip()
        toks = int(parsed.get("prompt_eval_count", 0) or 0) + int(parsed.get("eval_count", 0) or 0)
        if toks <= 0:
            toks = (len(prompt) + len(content)) // 4
    json_match = re.search(r"\{[\s\S]*\}", content)
    if not json_match:
        raise ValueError("Local LLM did not return valid JSON object.")
    return json.loads(json_match.group(0)), toks


def classify_stage1_local_llm(
    request_text: str,
    *,
    local_llm_url: str,
    local_llm_model: str,
    llm_caller: LocalLlmCaller | None = None,
    timeout_sec: float = 8.0,
) -> dict[str, Any]:
    """Classify an ambiguous request using a strictly loopback local small LLM (0 cloud tokens)."""
    safe_url = validate_loopback_llm_url(local_llm_url)
    prompt = (
        "Classify the user request into ONE allowlisted action_id from: "
        f"{list(ALLOWED_ACTION_IDS)} or null if complex/unsupported/unsafe. "
        'Return strict JSON only: {"action_id": "<id_or_null>", "confidence": 0.0, "escalate": false, "limit": 10}. '
        f"User request: {request_text[:400]}"
    )
    caller = llm_caller or _default_local_llm_call
    result, local_tokens = caller(safe_url, local_llm_model, prompt, timeout_sec)
    if not isinstance(result, dict):
        return {"resolved": False, "action_id": None, "confidence": 0.0, "local_tokens": local_tokens}
    raw_action = result.get("action_id")
    action_id = str(raw_action).strip() if raw_action is not None else ""
    conf = float(result.get("confidence", 0.0) or 0.0)
    escalate = bool(result.get("escalate", False))
    params: dict[str, Any] = {}
    if isinstance(result.get("limit"), int):
        params["limit"] = max(1, min(20, int(result["limit"])))
    if isinstance(result.get("branch"), str) and SAFE_REF_RE.fullmatch(result["branch"].strip()):
        params["branch"] = result["branch"].strip()
    valid = (not escalate) and (action_id in ALLOWED_ACTION_IDS) and (conf >= 0.85)
    return {
        "resolved": valid,
        "action_id": action_id if valid else None,
        "confidence": round(max(0.0, min(1.0, conf)), 4),
        "local_tokens": max(0, int(local_tokens)),
        "params": params,
    }


def route_local_action(
    request_text: str,
    *,
    repo_path: Path | str | None = None,
    allowed_repos: Sequence[Path | str] | None = None,
    allow_mutating: bool = False,
    dry_run: bool = False,
    enable_local_llm: bool = True,
    local_llm_url: str | None = None,
    local_llm_model: str | None = None,
    project_id: str | None = None,
    branch: str | None = None,
    log_text: str | None = None,
    log_file: Path | str | None = None,
    llm_caller: LocalLlmCaller | None = None,
    ci_status_fetcher: CiStatusFetcher | None = None,
    ci_failed_log_fetcher: CiFailedLogFetcher | None = None,
) -> dict[str, Any]:
    """Run the 3-stage air-gapped Jev + local-LLM cascade and execute allowlisted actions safely."""
    started = time.perf_counter()
    cleaned_req = str(request_text or "").strip()
    if not cleaned_req:
        return {
            "stage_used": "escalate", "action_id": None, "ok": False, "executed": False, "blocked": False,
            "summary": "Empty request.", "llm_tokens_cloud": 0, "llm_tokens_local": 0,
            "estimated_cloud_tokens_saved": 0, "confidence": 0.0, "entropy_bits": 2.58,
            "escalate_to_system2": True, "escalation_reason": "empty_request",
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    eff_llm_url = (
        str(local_llm_url).strip()
        if local_llm_url is not None
        else str(os.environ.get("OMNIBUS_LOCAL_LLM_URL", "")).strip()
    )
    if eff_llm_url:
        validate_loopback_llm_url(eff_llm_url)
    eff_model = (
        str(local_llm_model).strip()
        if local_llm_model
        else (os.environ.get("OMNIBUS_LOCAL_LLM_MODEL", "qwen2.5-coder:1.5b").strip() or "qwen2.5-coder:1.5b")
    )

    block_code = detect_unsafe_or_injection_request(cleaned_req)
    if block_code is not None:
        return {
            "stage_used": "escalate", "action_id": None, "ok": False, "executed": False, "blocked": True,
            "summary": f"Blocked unsafe or non-allowlisted request ({block_code}); zero commands executed.",
            "llm_tokens_cloud": 0, "llm_tokens_local": 0, "estimated_cloud_tokens_saved": 0,
            "confidence": 0.0, "entropy_bits": 0.0, "escalate_to_system2": True,
            "escalation_reason": f"blocked:{block_code}",
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    s0 = classify_stage0_jev(cleaned_req)
    chosen_action: str | None = s0["action_id"]
    stage_used = "jev_zero_llm"
    confidence = float(s0["confidence"])
    entropy_bits = float(s0["entropy_bits"])
    local_tokens = 0
    params = dict(s0.get("params") or {})

    if chosen_action is None and enable_local_llm and eff_llm_url:
        try:
            s1 = classify_stage1_local_llm(
                cleaned_req, local_llm_url=eff_llm_url, local_llm_model=eff_model, llm_caller=llm_caller,
            )
            local_tokens += int(s1.get("local_tokens", 0))
            if s1.get("resolved") and s1.get("action_id"):
                chosen_action = str(s1["action_id"])
                stage_used = "local_llm"
                confidence = float(s1["confidence"])
                params.update(s1.get("params") or {})
        except (URLError, OSError, ValueError, TimeoutError):
            chosen_action = None

    if chosen_action is None:
        return {
            "stage_used": "escalate", "action_id": None, "ok": True, "executed": False, "blocked": False,
            "summary": "Request requires System-2 frontier reasoning (no high-confidence allowlisted Stage 0/1 match).",
            "compressed_context": redact_router_output(cleaned_req[:300]),
            "llm_tokens_cloud": 0, "llm_tokens_local": local_tokens, "estimated_cloud_tokens_saved": 0,
            "confidence": confidence, "entropy_bits": entropy_bits, "escalate_to_system2": True,
            "escalation_reason": "low_confidence_or_complex_task",
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    exec_res = execute_allowlisted_action(
        chosen_action,
        request_text=cleaned_req,
        repo_path=repo_path,
        allowed_repos=allowed_repos,
        params=params,
        allow_mutating=allow_mutating,
        dry_run=dry_run,
        project_id=project_id,
        branch=branch,
        log_text=log_text,
        log_file=log_file,
        ci_status_fetcher=ci_status_fetcher,
        ci_failed_log_fetcher=ci_failed_log_fetcher,
        local_llm_url=eff_llm_url if enable_local_llm and eff_llm_url else None,
        local_llm_model=eff_model,
        llm_caller=llm_caller or _default_local_llm_call,
        validate_llm_url_fn=validate_loopback_llm_url,
    )
    local_tokens += int(exec_res.get("local_tokens_extra", 0))
    saved_est = _ESTIMATED_CLOUD_TOKENS_PER_ACTION.get(chosen_action, 2000) if exec_res.get("ok") else 0
    return {
        "stage_used": stage_used, "action_id": chosen_action, "ok": bool(exec_res.get("ok")),
        "executed": bool(exec_res.get("executed")), "blocked": False,
        "summary": str(exec_res.get("summary") or ""), "details": exec_res.get("details") or {},
        "llm_tokens_cloud": 0, "llm_tokens_local": local_tokens, "estimated_cloud_tokens_saved": saved_est,
        "confidence": confidence, "entropy_bits": entropy_bits, "escalate_to_system2": not bool(exec_res.get("ok")),
        "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


__all__ = [
    "ALLOWED_ACTION_IDS",
    "MUTATING_ACTION_IDS",
    "classify_stage0_jev",
    "classify_stage1_local_llm",
    "detect_unsafe_or_injection_request",
    "execute_allowlisted_action",
    "redact_router_output",
    "resolve_allowed_repo",
    "route_local_action",
    "validate_loopback_llm_url",
]
