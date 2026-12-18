# SPDX-License-Identifier: Apache-2.0
"""Deterministic, zero-LLM library for weekly token usage & task complexity correlation (stdlib only)."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from omnibus_engine.store.factory import append_private_line, atomic_write_text

SCHEMA_VERSION = "omnibus-usage-report/v1"
ANNOTATIONS_SCHEMA: Dict[str, Any] = {
    "format": "JSONL (one JSON object per line, last-write-wins per task_id)",
    "default_path": "~/.omnibus/data/usage_annotations.jsonl",
    "fields": {
        "task_id": "string (required, e.g. 'TASK-191')",
        "complexity_rating": "string (optional: Low | Medium | High | Frontier; overrides heuristic band)",
        "category": "string (optional, e.g. 'bugfix', 'feature', 'review', 'docs', 'ci', 'refactor')",
        "notes": "string (optional short note)",
        "updated_at": "string (optional UTC ISO-8601 timestamp, auto-filled by annotate command)",
    },
    "example": {"task_id": "TASK-191", "complexity_rating": "High", "category": "bugfix", "notes": "Cross-plugin contract fix and Helm secret hardening"},
}
VERTEX_LONG_CONTEXT_THRESHOLD = 200_000
VERTEX_LONG_CONTEXT_MULTIPLIER = 2.0
DAILY_WARN_USD = 15.0
DAILY_ALERT_USD = 25.0
VALID_COMPLEXITY_BANDS: Tuple[str, ...] = ("Low", "Medium", "High", "Frontier")
COMPLEXITY_BAND_ORDER: Dict[str, int] = {b: i for i, b in enumerate(VALID_COMPLEXITY_BANDS)}
INTERACTIVE_BUCKET_LABEL = "Orchestrator / Interactive (hq / review)"
CSV_COLUMNS: Tuple[str, ...] = (
    "row_type", "id", "project", "title_or_topic", "status", "priority", "dispatch_tier", "complexity_band",
    "heuristic_complexity_band", "complexity_source", "complexity_score", "annotation_category", "annotation_notes",
    "locked_scope_count", "escalated", "run_count", "reconcile_runs", "failed_runs", "completed_runs", "has_telemetry",
    "turns", "input_tokens", "cached_tokens", "output_tokens", "total_tokens", "long_context_turns", "over_200k_tokens",
    "free_t0_tokens", "input_cost_usd", "cached_cost_usd", "output_cost_usd", "cost_usd", "models_used", "conversation_ids",
)
_VERTEX_URL = "https://cloud.google.com/vertex-ai/generative-ai/pricing"
_OPENAI_URL = "https://openai.com/api/pricing/"
_ANTHROPIC_URL = "https://www.anthropic.com/pricing"
_ACC_INT_KEYS = ("turns", "input_tokens", "cached_tokens", "output_tokens", "total_tokens", "long_context_turns", "over_200k_tokens", "free_t0_tokens", "free_t0_input_tokens", "free_t0_cached_tokens", "free_t0_output_tokens")
_ACC_FLOAT_KEYS = ("_raw_in_usd", "_raw_cached_usd", "_raw_out_usd")
_ACC_SET_KEYS = ("models_used", "tiers_used", "tools_used", "conversation_ids")
_RECON_INT_KEYS = ("turns", "input_tokens", "cached_tokens", "output_tokens", "total_tokens", "over_200k_turns", "over_200k_tokens")

def omnibus_data_dir() -> Path:
    """Resolve user-local data directory (outside tooling repositories)."""
    for env_key, suffix in (("OMNIBUS_DATA_DIR", None), ("OMNIBUS_HOME", "data"), ("XDG_DATA_HOME", "omnibus")):
        if val := os.environ.get(env_key, "").strip():
            base = Path(val).expanduser()
            return (base / suffix) if suffix else base
    return Path.home() / ".omnibus" / "data"

def default_reports_dir() -> Path:
    return omnibus_data_dir() / "reports"

def default_annotations_path() -> Path:
    return omnibus_data_dir() / "usage_annotations.jsonl"

def default_telemetry_dirs(*, agy_dir: Optional[Path] = None, omp_dir: Optional[Path] = None, gemini_dir: Optional[Path] = None) -> Dict[str, Path]:
    home = Path.home()
    return {
        "omp": Path(omp_dir).expanduser() if omp_dir else (home / ".omp" / "agent" / "sessions"),
        "agy": Path(agy_dir).expanduser() if agy_dir else (home / ".gemini" / "antigravity-cli" / "brain"),
        "gemini": Path(gemini_dir).expanduser() if gemini_dir else (home / ".gemini" / "tmp"),
    }

def _make_tier_pricing(
    billing_mode: str, input_usd_per_1m: float = 0.0, cached_input_usd_per_1m: float = 0.0, output_usd_per_1m: float = 0.0,
    *, cost_per_request_units: float = 0.0, pricing_estimated: bool = False, pricing_source: str = "", pricing_note: str = "",
) -> Dict[str, Any]:
    return {
        "billing_mode": billing_mode, "input_usd_per_1m": float(input_usd_per_1m), "cached_input_usd_per_1m": float(cached_input_usd_per_1m),
        "output_usd_per_1m": float(output_usd_per_1m), "cost_per_request_units": float(cost_per_request_units),
        "pricing_estimated": bool(pricing_estimated), "pricing_source": str(pricing_source or ""), "pricing_note": str(pricing_note or ""),
    }

_FALLBACK_TIER_BILLING: Dict[str, Dict[str, Any]] = {
    **{
        tid: _make_tier_pricing("direct_token", i, c, o, pricing_estimated=est, pricing_source=src, pricing_note=note)
        for tid, i, c, o, est, src, note in (
            ("carbon_high", 2.0, 0.2, 12.0, True, _VERTEX_URL, "Frontier tier mapped to published Vertex AI Gemini 3.1 Pro (<=200K) rates."),
            ("carbon_medium", 1.25, 0.125, 10.0, True, _VERTEX_URL, "Standard Pro tier mapped to published Vertex AI Gemini 2.5 Pro (<=200K) rates."),
            ("flash", 0.5, 0.05, 3.0, True, _VERTEX_URL, "Flash tier mapped to published Vertex AI Gemini 3 Flash rates."),
            ("flash_lite", 0.1, 0.01, 0.4, False, _VERTEX_URL, "Vertex AI Gemini 2.5 Flash-Lite standard rates."),
            ("cloud_flash_lite", 0.1, 0.01, 0.4, False, _VERTEX_URL, "Vertex AI Gemini 2.5 Flash-Lite standard rates."),
            ("cloud_openai_mini", 0.15, 0.075, 0.6, False, _OPENAI_URL, "OpenAI GPT-4o-mini standard API rates."),
        )
    },
    **{k: _make_tier_pricing("on_prem_free", pricing_source="on_prem_local", pricing_note="On-premises/local inference ($0.00 direct API cost).") for k in ("on_prem_nemotron", "on_prem_local", "local_ollama", "moderate_local", "local_npu", "pico_local")},
    "system1_zero_llm": _make_tier_pricing("zero_llm", pricing_source="zero_llm_deterministic", pricing_note="Deterministic System 1 zero-LLM execution ($0.00)."),
    "zero_token_cutoff": _make_tier_pricing("zero_llm", pricing_source="zero_llm_deterministic", pricing_note="Deterministic zero-token anchor cutoff ($0.00)."),
}
_FALLBACK_MODEL_PRICING: Dict[str, Dict[str, Any]] = {
    mid: _make_tier_pricing("direct_token", inp, cached, out, pricing_source=src)
    for mid, inp, cached, out, src in (
        ("gemini-3.1-pro", 2.0, 0.2, 12.0, _VERTEX_URL), ("gemini-3.1-pro-preview", 2.0, 0.2, 12.0, _VERTEX_URL),
        ("gemini-3-pro", 2.0, 0.2, 12.0, _VERTEX_URL), ("gemini-3-pro-preview", 2.0, 0.2, 12.0, _VERTEX_URL),
        ("gemini-2.5-pro", 1.25, 0.125, 10.0, _VERTEX_URL), ("gemini-3-flash", 0.5, 0.05, 3.0, _VERTEX_URL),
        ("gemini-3-flash-preview", 0.5, 0.05, 3.0, _VERTEX_URL), ("gemini-2.5-flash", 0.3, 0.03, 2.5, _VERTEX_URL),
        ("gemini-2.5-flash-lite", 0.1, 0.01, 0.4, _VERTEX_URL), ("gpt-4o-mini", 0.15, 0.075, 0.6, _OPENAI_URL),
        ("claude-sonnet-4-6", 3.0, 0.3, 15.0, _ANTHROPIC_URL), ("claude-sonnet-4-5", 3.0, 0.3, 15.0, _ANTHROPIC_URL),
        ("claude-sonnet-4", 3.0, 0.3, 15.0, _ANTHROPIC_URL),
    )
}

def _pct(part: float, whole: float) -> float:
    return round((part / float(whole)) * 100.0, 2) if whole > 0 else 0.0

def _read_json_safe(path: Optional[Path], default: Any = None) -> Any:
    if path is None or not Path(path).is_file():
        return default
    try:
        return json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, ValueError):
        return default

def _resolve_now(now: Optional[datetime] = None) -> Tuple[datetime, datetime]:
    now_local = datetime.now().astimezone() if now is None else (now.replace(tzinfo=datetime.now().astimezone().tzinfo or timezone.utc) if now.tzinfo is None else now)
    return now_local.astimezone(timezone.utc), now_local

def _parse_iso_to_local_date(raw_ts: str, fallback_tz: Any = None) -> str:
    text = str(raw_ts or "").strip()
    if not text or (len(text) == 10 and text[4:5] == "-" and text[7:8] == "-"):
        return text
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
        if parsed.tzinfo is None:
            return parsed.strftime("%Y-%m-%d")
        return parsed.astimezone(fallback_tz or datetime.now().astimezone().tzinfo or timezone.utc).strftime("%Y-%m-%d")
    except ValueError:
        return text[:10] if len(text) >= 10 else ""

def resolve_window(*, days: int = 7, start_date: Optional[str] = None, end_date: Optional[str] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Resolve inclusive `[start_date..end_date]` window."""
    today = _resolve_now(now)[1].date()
    if start_date and end_date:
        s_d, e_d = date.fromisoformat(start_date.strip()), date.fromisoformat(end_date.strip())
    elif start_date:
        s_d = date.fromisoformat(start_date.strip())
        e_d = max(today, s_d)
    else:
        if days < 0:
            raise ValueError("--days must be >= 0")
        e_d = date.fromisoformat(end_date.strip()) if end_date else today
        s_d = e_d - timedelta(days=days)
    span_days = max(1, (e_d - s_d).days + 1)
    return {"start_date": s_d.isoformat(), "end_date": e_d.isoformat(), "days_flag": days, "calendar_days": span_days, "today": today.isoformat(), "label": f"{s_d.isoformat()} -> {e_d.isoformat()} ({span_days} calendar days)"}

def _normalize_model_id(raw_model: str) -> str:
    cleaned = str(raw_model or "").strip()
    return cleaned.rsplit("/", 1)[-1].strip() if "/" in cleaned else cleaned

def load_pricing_tables(pricing_config: Optional[Path] = None) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Load tier and exact model pricing tables with stdlib fallback."""
    tier_table = {k: dict(v) for k, v in _FALLBACK_TIER_BILLING.items()}
    model_table = {k: dict(v) for k, v in _FALLBACK_MODEL_PRICING.items()}
    doc = _read_json_safe(pricing_config, default=None)
    if not isinstance(doc, dict):
        return tier_table, model_table
    _f = lambda d, k, default=0.0: float(d.get(k, default) or 0.0)
    for tid, spec in (doc.get("tiers") or {}).items() if isinstance(doc.get("tiers"), dict) else ():
        if not isinstance(spec, dict):
            continue
        clean_tid, b_mode = str(tid).strip(), str(spec.get("billing_mode") or "").strip()
        if not b_mode:
            prov = str(spec.get("provider") or "").strip()
            has_cost = _f(spec, "cost_per_1k_usd") > 0.0 or _f(spec, "input_usd_per_1m") > 0.0
            b_mode = "zero_llm" if prov == "deterministic_cutoff" else ("direct_token" if (has_cost or prov == "gemini") else "on_prem_free")
        if b_mode in {"zero_llm", "on_prem_free"}:
            tier_table[clean_tid] = _make_tier_pricing(b_mode, pricing_estimated=bool(spec.get("pricing_estimated", False)), pricing_source=str(spec.get("pricing_source") or ""), pricing_note=str(spec.get("pricing_note") or ""))
        elif b_mode == "per_request":
            tier_table[clean_tid] = _make_tier_pricing("per_request", _f(spec, "input_usd_per_1m"), _f(spec, "cached_input_usd_per_1m"), _f(spec, "output_usd_per_1m"), cost_per_request_units=_f(spec, "cost_per_request_units", 1.0), pricing_estimated=bool(spec.get("pricing_estimated", False)), pricing_source=str(spec.get("pricing_source") or "web_interface_per_request"), pricing_note=str(spec.get("pricing_note") or ""))
        else:
            fb = tier_table.get(clean_tid, _FALLBACK_TIER_BILLING["carbon_medium"])
            tier_table[clean_tid] = _make_tier_pricing(
                "direct_token", float(spec["input_usd_per_1m"] if spec.get("input_usd_per_1m") is not None else fb["input_usd_per_1m"]),
                float(spec["cached_input_usd_per_1m"] if spec.get("cached_input_usd_per_1m") is not None else fb["cached_input_usd_per_1m"]),
                float(spec["output_usd_per_1m"] if spec.get("output_usd_per_1m") is not None else fb["output_usd_per_1m"]),
                pricing_estimated=bool(spec.get("pricing_estimated", fb.get("pricing_estimated", False))),
                pricing_source=str(spec.get("pricing_source") or fb.get("pricing_source") or _VERTEX_URL),
                pricing_note=str(spec.get("pricing_note") or fb.get("pricing_note") or ""),
            )
    for raw_mid, spec in (doc.get("model_pricing") or {}).items() if isinstance(doc.get("model_pricing"), dict) else ():
        if isinstance(spec, dict) and str(raw_mid).strip():
            model_table[str(raw_mid).strip().lower()] = _make_tier_pricing("direct_token", _f(spec, "input_usd_per_1m"), _f(spec, "cached_input_usd_per_1m"), _f(spec, "output_usd_per_1m"), pricing_estimated=bool(spec.get("pricing_estimated", False)), pricing_source=str(spec.get("pricing_source") or _VERTEX_URL), pricing_note=str(spec.get("pricing_note") or ""))
    return tier_table, model_table

def classify_request_tier(
    tool_name: str, model_id: str, explicit_tier: str, tier_table: Mapping[str, Dict[str, Any]],
    model_pricing: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> Tuple[str, str, Dict[str, Any]]:
    """Resolve `(tier_id, billing_mode, pricing_spec)`."""
    m_low = _normalize_model_id(model_id).lower()
    t_low, clean_tier = str(tool_name or "").strip().lower(), str(explicit_tier or "").strip()

    def _fin(tid: str, allow_override: bool = True) -> Tuple[str, str, Dict[str, Any]]:
        spec = dict(tier_table.get(tid, _FALLBACK_TIER_BILLING.get(tid, _FALLBACK_TIER_BILLING["carbon_medium"])))
        mode = str(spec.get("billing_mode") or "direct_token")
        if allow_override and mode == "direct_token" and model_pricing and m_low in model_pricing:
            spec = dict(model_pricing[m_low])
            mode = str(spec.get("billing_mode") or "direct_token")
        return tid, mode, spec

    rules = (
        ("hydrogen" in m_low and "local" not in m_low and "ollama" not in t_low and ("gemini" in m_low or "antigravity" in t_low or "gemini" in t_low), "flash", False),
        (bool(clean_tier and clean_tier in tier_table), clean_tier, False),
        (m_low in tier_table, m_low, False),
        (any(k in m_low for k in ("system1", "zero_token", "deterministic", "predumped-anchor")), "system1_zero_llm", False),
        ("on_prem" in t_low or "on-prem" in t_low or ("nemotron" in m_low and "mini" not in m_low), "on_prem_nemotron", False),
        ("npu" in m_low, "local_npu", False),
        ("ollama" in t_low or "local" in m_low or any(k in m_low for k in ("nemotron-mini", "llama3", "qwen", "smollm", "tinyllama")), "local_ollama", False),
        (any(k in m_low for k in ("carbon-high", "carbon_high", "neon-xhigh", "neon_xhigh", "neon-high", "neon_high", "3.1-pro", "3-pro")), "carbon_high", True),
        (any(k in m_low for k in ("carbon-medium", "carbon_medium", "neon-medium", "neon_medium", "2.5-pro")) or m_low.endswith("-pro"), "carbon_medium", True),
        ("flash-lite" in m_low or "flash_lite" in m_low, "flash_lite", True),
        ("flash" in m_low, "flash", True),
        ("gpt-4o-mini" in m_low or m_low.endswith("-mini"), "cloud_openai_mini", True),
    )
    for matched, tid, allow_ov in rules:
        if matched:
            return _fin(tid, allow_ov)
    return _fin("carbon_medium")

def compute_token_cost_components(inp: int, cached: int, out: int, billing_mode: str, pricing_spec: Mapping[str, Any], *, long_context_multiplier: float = 1.0) -> Tuple[float, float, float, float]:
    if billing_mode in {"zero_llm", "on_prem_free", "per_request"}:
        return 0.0, 0.0, 0.0, 0.0
    mult = max(1.0, float(long_context_multiplier or 1.0)) / 1_000_000.0
    in_usd = max(0, inp) * float(pricing_spec.get("input_usd_per_1m", 0.0) or 0.0) * mult
    c_usd = max(0, cached) * float(pricing_spec.get("cached_input_usd_per_1m", 0.0) or 0.0) * mult
    o_usd = max(0, out) * float(pricing_spec.get("output_usd_per_1m", 0.0) or 0.0) * mult
    return in_usd, c_usd, o_usd, (in_usd + c_usd + o_usd)

def _extract_token_dict(raw_usage: Any) -> Dict[str, int]:
    if not isinstance(raw_usage, dict):
        return {"input_tokens": 0, "cached_tokens": 0, "output_tokens": 0, "total_tokens": 0}
    inp = max(0, int(raw_usage.get("input_tokens", raw_usage.get("input", 0)) or 0))
    cached = max(0, int(raw_usage.get("cached_tokens", raw_usage.get("cache_read_tokens", raw_usage.get("cacheRead", 0))) or 0) + int(raw_usage.get("cacheWrite", raw_usage.get("cache_creation_tokens", 0)) or 0))
    out = max(0, int(raw_usage.get("output_tokens", raw_usage.get("output", 0)) or 0) + int(raw_usage.get("thinking_tokens", 0) or 0))
    tot = max(0, int(raw_usage.get("total_tokens", raw_usage.get("totalTokens", raw_usage.get("total", 0))) or 0)) or (inp + cached + out)
    return {"input_tokens": inp, "cached_tokens": cached, "output_tokens": out, "total_tokens": tot}

def _extract_request_count(rec: Mapping[str, Any], *, has_tokens: bool) -> Tuple[Optional[int], bool]:
    for key in ("requests", "request_count", "turns", "strokes"):
        if rec.get(key) is not None:
            return max(0, int(rec[key])), True
    if has_tokens:
        return 1, False
    tier_val = str(rec.get("model_tier") or rec.get("tier") or "").strip().lower()
    return ((0 if tier_val in {"system1_zero_llm", "zero_token_cutoff"} else 1), True) if tier_val else (None, False)

def _normalize_complexity_band(raw: str) -> str:
    return {"low": "Low", "medium": "Medium", "high": "High", "frontier": "Frontier"}.get(str(raw or "").strip().lower(), "")

def load_annotations(annotations_path: Optional[Path]) -> Dict[str, Dict[str, Any]]:
    """Load per-task complexity annotations from JSONL (last-write-wins per task_id)."""
    annotations: Dict[str, Dict[str, Any]] = {}
    if annotations_path is None or not (p := Path(annotations_path).expanduser()).is_file():
        return annotations
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for raw_ln in fh:
                if not (ln := raw_ln.strip()) or ln.startswith("#"):
                    continue
                try:
                    rec = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict) and (tid := str(rec.get("task_id") or "").strip().upper()):
                    annotations[tid] = {
                        "task_id": tid, "complexity_rating": _normalize_complexity_band(str(rec.get("complexity_rating") or "")),
                        "category": str(rec.get("category") or "").strip(), "notes": str(rec.get("notes") or "").strip(),
                        "updated_at": str(rec.get("updated_at") or "").strip(),
                    }
    except OSError:
        return annotations
    return annotations

def append_annotation(annotations_path: Path, task_id: str, *, complexity_rating: str = "", category: str = "", notes: str = "") -> Dict[str, Any]:
    """Append a single per-task complexity annotation line to JSONL."""
    if not (clean_tid := str(task_id or "").strip().upper()):
        raise ValueError("task_id must not be empty.")
    norm_rating = _normalize_complexity_band(complexity_rating) if complexity_rating else ""
    if complexity_rating and not norm_rating:
        raise ValueError(f"Invalid complexity_rating '{complexity_rating}'. Expected one of: {', '.join(VALID_COMPLEXITY_BANDS)}")
    target = Path(annotations_path).expanduser()
    record = {"task_id": clean_tid, "complexity_rating": norm_rating, "category": str(category or "").strip(), "notes": str(notes or "").strip(), "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    append_private_line(target, json.dumps(record, ensure_ascii=False))
    return record

def parse_scope_paths(locked_scope: str) -> List[str]:
    return [c for raw in str(locked_scope).split(",") if (c := re.sub(r"^(\./)+", "", raw.strip()))] if (locked_scope and str(locked_scope).strip()) else []

def normalize_dispatch_tier(raw_tier: Any, raw_model: Any = "") -> str:
    t_low, m_low = str(raw_tier or "").strip().lower(), str(raw_model or "").strip().lower()
    aliases = (
        ("T0", {"t0", "omp/nemotron", "nemotron", "on_prem_nemotron"}),
        ("T1", {"t1", "agy/gemini-4-hydrogen-high", "gemini-4-hydrogen-high"}),
        ("T2", {"t2", "agy/gemini-4-carbon-medium", "gemini-4-carbon-medium"}),
        ("T3", {"t3", "agy/gemini-4-neon-high", "gemini-4-neon-high"}),
    )
    for val in (t_low, m_low):
        for label, group in aliases:
            if val in group:
                return label
    return t_low.upper() if t_low in {"t0", "t1", "t2", "t3"} else "unassigned"

def compute_complexity(*, priority: str, dispatch_tier: str, locked_scope_count: int, failed_runs: int, escalated: bool) -> Tuple[int, str, Dict[str, int]]:
    """Deterministic complexity score and heuristic band."""
    p_pts = {"P0": 3, "P1": 2, "P2": 1}.get(str(priority or "").strip().upper(), 0)
    t_pts = {"T3": 4, "T2": 3, "T1": 2, "T0": 0, "unassigned": 1}.get(dispatch_tier, 1)
    s_pts = 0 if locked_scope_count <= 1 else (1 if locked_scope_count <= 3 else (2 if locked_scope_count <= 6 else 3))
    c_pts, e_pts = min(3, max(0, int(failed_runs))), (3 if escalated else 0)
    score = p_pts + t_pts + s_pts + c_pts + e_pts
    band = "Frontier" if (dispatch_tier == "T3" or escalated or score >= 9) else ("High" if (score >= 6 or dispatch_tier == "T2") else ("Medium" if score >= 4 else "Low"))
    return score, band, {"priority_pts": p_pts, "tier_pts": t_pts, "scope_pts": s_pts, "churn_pts": c_pts, "escalation_pts": e_pts}

def _is_dispatch_run(run: Mapping[str, Any]) -> bool:
    return str(run.get("run_kind") or "").strip().lower() == "dispatch" or str(run.get("status") or "").strip().lower() == "dispatched"

def _is_failed_run(run: Mapping[str, Any]) -> bool:
    if _is_dispatch_run(run):
        return False
    if str(run.get("status") or "").strip().lower() in {"failed", "error", "timeout"}:
        return True
    try:
        phase_num = int(run["phase"]) if run.get("phase") is not None else 0
    except (TypeError, ValueError):
        phase_num = 0
    return phase_num >= 1 and run.get("verification_passed") is False

def _is_completed_run(run: Mapping[str, Any]) -> bool:
    return not _is_dispatch_run(run) and str(run.get("status") or "").strip().lower() == "completed" and run.get("verification_passed") is not False

def build_task_lookup(tasks_list: Sequence[Mapping[str, Any]], runs_list: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Index tasks and runs into worktree, basename, branch, and per-task metadata maps."""
    tasks_by_id: Dict[str, Dict[str, Any]] = {}
    runs_by_task: Dict[str, List[Dict[str, Any]]] = {}
    worktree_to_task, branch_to_task, basename_candidates = {}, {}, {}

    def _reg_wt(raw_wt: Any, tid: str) -> None:
        if not (wt := str(raw_wt or "").strip().rstrip("/")):
            return
        worktree_to_task[wt] = tid
        if (base := os.path.basename(wt)) and base not in {"repo", "main", "master", "brain"}:
            basename_candidates.setdefault(base, set()).add(tid)

    for raw_t in tasks_list:
        if isinstance(raw_t, Mapping) and (tid := str(raw_t.get("id") or "").strip().upper()):
            tasks_by_id[tid] = dict(raw_t)
            _reg_wt(raw_t.get("dispatch_worktree"), tid)
            if br := str(raw_t.get("dispatch_branch") or "").strip():
                branch_to_task[br] = tid
    for raw_r in runs_list:
        if isinstance(raw_r, Mapping) and (tid := str(raw_r.get("task_id") or "").strip().upper()):
            runs_by_task.setdefault(tid, []).append(dict(raw_r))
            if tid in tasks_by_id:
                _reg_wt(raw_r.get("worktree"), tid)
    return {
        "tasks_by_id": tasks_by_id, "valid_task_ids": set(tasks_by_id.keys()), "runs_by_task": runs_by_task,
        "worktree_to_task": worktree_to_task, "branch_to_task": branch_to_task,
        "basename_to_task": {b: next(iter(t)) for b, t in basename_candidates.items() if len(t) == 1},
    }

def _new_acc() -> Dict[str, Any]:
    return {**{k: 0 for k in _ACC_INT_KEYS}, **{k: 0.0 for k in _ACC_FLOAT_KEYS}, **{k: set() for k in _ACC_SET_KEYS}}

def _merge_acc(dst: Dict[str, Any], src: Mapping[str, Any]) -> None:
    for k in _ACC_INT_KEYS:
        dst[k] += int(src[k])
    for k in _ACC_FLOAT_KEYS:
        dst[k] += float(src[k])
    for k in _ACC_SET_KEYS:
        dst[k].update(src[k])

def _apply_sample(acc: Dict[str, Any], *, tool_name: str, model_id: str, tier_id: str, billing_mode: str, inp: int, cached: int, out: int, eff_tot: int, is_over_200k: bool, in_usd: float, cached_usd: float, out_usd: float, conv_id: str = "") -> None:
    ci, cc, co, ct = max(0, inp), max(0, cached), max(0, out), max(0, eff_tot)
    for k, v in (("turns", 1), ("input_tokens", ci), ("cached_tokens", cc), ("output_tokens", co), ("total_tokens", ct), ("_raw_in_usd", in_usd), ("_raw_cached_usd", cached_usd), ("_raw_out_usd", out_usd)):
        acc[k] += v
    if is_over_200k:
        acc["long_context_turns"] += 1
        acc["over_200k_tokens"] += ct
    if billing_mode in {"on_prem_free", "zero_llm"}:
        for k, v in (("free_t0_tokens", ct), ("free_t0_input_tokens", ci), ("free_t0_cached_tokens", cc), ("free_t0_output_tokens", co)):
            acc[k] += v
    acc["models_used"].add(model_id)
    acc["tiers_used"].add(tier_id)
    acc["tools_used"].add(tool_name)
    if conv_id:
        acc["conversation_ids"].add(conv_id)

def _finalize_acc_costs(acc: Mapping[str, Any]) -> Dict[str, Any]:
    r_in, r_c, r_out = float(acc["_raw_in_usd"]), float(acc["_raw_cached_usd"]), float(acc["_raw_out_usd"])
    tot_tok, o200_tok = int(acc["total_tokens"]), int(acc["over_200k_tokens"])
    return {
        "turns": int(acc["turns"]), "input_tokens": int(acc["input_tokens"]), "cached_tokens": int(acc["cached_tokens"]),
        "output_tokens": int(acc["output_tokens"]), "total_tokens": tot_tok, "long_context_turns": int(acc["long_context_turns"]),
        "over_200k_tokens": o200_tok, "over_200k_token_pct": _pct(o200_tok, tot_tok), "free_t0_tokens": int(acc["free_t0_tokens"]),
        "input_cost_usd": round(r_in, 6), "cached_cost_usd": round(r_c, 6), "output_cost_usd": round(r_out, 6),
        "cost_usd": round(r_in + r_c + r_out, 6), **{k: sorted(acc[k]) for k in _ACC_SET_KEYS},
    }

def _fin_to_reconcile_dict(fin: Mapping[str, Any], *, source: Optional[str] = None) -> Dict[str, Any]:
    out = {
        "turns": fin["turns"], "input_tokens": fin["input_tokens"], "cached_tokens": fin["cached_tokens"],
        "output_tokens": fin["output_tokens"], "total_tokens": fin["total_tokens"], "over_200k_turns": fin["long_context_turns"],
        "over_200k_tokens": fin["over_200k_tokens"], "input_cost_usd": fin["input_cost_usd"], "cached_cost_usd": fin["cached_cost_usd"],
        "output_cost_usd": fin["output_cost_usd"], "total_cost_usd": fin["cost_usd"],
    }
    if source is not None:
        out["source"], out["over_200k_token_pct"] = source, fin["over_200k_token_pct"]
    return out

def _scan_all_telemetry(
    *, start_date: str, end_date: str, today_str: str, local_tz: Any, telemetry_dirs: Mapping[str, Path],
    tier_table: Mapping[str, Dict[str, Any]], model_pricing: Mapping[str, Dict[str, Any]],
    lookup: Mapping[str, Any], daily_log_doc: Optional[Mapping[str, Any]], runs_list: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Single-pass scan of all 4 telemetry sources producing grand and attributed totals."""
    from omnibus_engine.cli import cmd_usage as _cu

    mtime_floor = datetime.fromisoformat(f"{start_date}T00:00:00").timestamp() - 86400.0
    grand, today_acc, today_gemini_raw_usd = _new_acc(), _new_acc(), 0.0
    task_accs, interactive_convs, by_day, by_model, by_billing_tier = {}, {}, {}, {}, {}
    diagnostics: List[Dict[str, Any]] = []

    def _record(
        d_str: str, tool_name: str, raw_model: str, inp: int, cached: int, out: int, tot: int, *,
        explicit_tier: str = "", explicit_requests: Optional[int] = None, cache_read_tokens: Optional[int] = None,
        attributed_task_id: Optional[str] = None, conv_id: str = "", conv_source: str = "", conv_topic: str = "", match_reason: str = "",
    ) -> None:
        nonlocal today_gemini_raw_usd
        if not d_str or not (start_date <= d_str <= end_date) or not (tot > 0 or inp > 0 or cached > 0 or out > 0):
            return
        eff_tot = tot if tot > 0 else (inp + cached + out)
        req_count = max(0, int(explicit_requests)) if explicit_requests is not None else 1
        tier_id, b_mode, p_spec = classify_request_tier(tool_name, raw_model, explicit_tier, tier_table, model_pricing=model_pricing)
        turn_ctx = max(0, inp) + max(0, int(cached if cache_read_tokens is None else cache_read_tokens))
        per_turn_ctx = (turn_ctx / float(req_count)) if req_count > 1 else float(turn_ctx)
        is_o200 = bool(b_mode == "direct_token" and per_turn_ctx > VERTEX_LONG_CONTEXT_THRESHOLD)
        in_usd, c_usd, o_usd, tot_usd = compute_token_cost_components(inp, cached, out, b_mode, p_spec, long_context_multiplier=(VERTEX_LONG_CONTEXT_MULTIPLIER if is_o200 else 1.0))
        model_id = _normalize_model_id(raw_model) or "unknown"
        kw = dict(tool_name=tool_name, model_id=model_id, tier_id=tier_id, billing_mode=b_mode, inp=inp, cached=cached, out=out, eff_tot=eff_tot, is_over_200k=is_o200, in_usd=in_usd, cached_usd=c_usd, out_usd=o_usd, conv_id=conv_id)
        for target in (grand, by_day.setdefault(d_str, _new_acc()), by_model.setdefault((tool_name, model_id), _new_acc())):
            _apply_sample(target, **kw)
        bt_acc = by_billing_tier.setdefault(tier_id, _new_acc())
        bt_acc["billing_mode"] = b_mode
        _apply_sample(bt_acc, **kw)
        if d_str == today_str:
            _apply_sample(today_acc, **kw)
            if b_mode == "direct_token" and ("gemini" in model_id.lower() or tool_name.lower() in {"antigravity-cli", "gemini-cli", "omp (antigravity)"}):
                today_gemini_raw_usd += tot_usd
        if attributed_task_id:
            _apply_sample(task_accs.setdefault(attributed_task_id, _new_acc()), **kw)
        else:
            ic_key = conv_id or f"{conv_source}:{tool_name}"
            if (ic := interactive_convs.get(ic_key)) is None:
                ic = {**_new_acc(), "conversation_id": ic_key, "source": conv_source, "topic_label": conv_topic or "Interactive session", "match_reason": match_reason or "interactive"}
                interactive_convs[ic_key] = ic
            _apply_sample(ic, **kw)

    def _emit_session(src: str, conv_id: str, attr_tid: Optional[str], reason: str, topic: str, rows: Sequence[Tuple[str, str, str, int, int, int, int, Optional[int]]]) -> None:
        sess_toks = 0
        for d_str, tool_lbl, raw_m, inp, cached, out, tot, c_read in rows:
            sess_toks += tot
            _record(d_str, tool_lbl, raw_m, inp, cached, out, tot, cache_read_tokens=c_read, attributed_task_id=attr_tid, conv_id=conv_id, conv_source=src, conv_topic=topic, match_reason=reason)
        diagnostics.append({"source": src, "conversation_id": conv_id, "attributed_task_id": attr_tid or "INTERACTIVE", "match_reason": reason, "turns": len(rows), "total_tokens": sess_toks, "topic_label": topic})

    def _record_brain(d_str: str, rec: Mapping[str, Any], tok: Mapping[str, int], src: str, fallback_m: str, fallback_id: str, summary: str, reason: str, exp_tier: str) -> None:
        req_val, has_exp = _extract_request_count(rec, has_tokens=True)
        tid = str(rec.get("task_id") or "").strip().upper()
        attr_tid = tid if tid in lookup["valid_task_ids"] else None
        _record(d_str, "brain", str(rec.get("model") or exp_tier or fallback_m), tok["input_tokens"], tok["cached_tokens"], tok["output_tokens"], tok["total_tokens"], explicit_tier=exp_tier, explicit_requests=req_val if has_exp else None, attributed_task_id=attr_tid, conv_id=str(rec.get("id") or fallback_id), conv_source=src, conv_topic=_cu._clean_topic_label(summary), match_reason=reason if attr_tid else "interactive")

    logged_run_ids: Set[str] = set()
    if isinstance(daily_log_doc, Mapping):
        for entry in daily_log_doc.get("entries", []):
            if not isinstance(entry, Mapping):
                continue
            if entry.get("run_id"):
                logged_run_ids.add(str(entry["run_id"]))
            if (tok := _extract_token_dict(entry.get("token_usage")))["total_tokens"] > 0:
                _record_brain(str(entry.get("local_date") or ""), entry, tok, "brain_daily_log", "brain-logged", "brain-daily-log", str(entry.get("summary") or "Brain logged entry"), "brain_log_task_id", str(entry.get("model_tier") or ""))
    for run in runs_list:
        if isinstance(run, Mapping) and str(run.get("id") or "") not in logged_run_ids and (tok := _extract_token_dict(run.get("token_usage") or run.get("usage") or run.get("tokens")))["total_tokens"] > 0:
            _record_brain(_parse_iso_to_local_date(str(run.get("started_at") or ""), local_tz), run, tok, "brain_runs", "brain-run", "brain-run", str(run.get("output_summary") or "Brain run"), "brain_run_task_id", str(run.get("model_tier") or run.get("tier") or ""))

    _cu._scan_cli_telemetry(mtime_floor=mtime_floor, start_date=start_date, end_date=end_date, local_tz=local_tz, telemetry_dirs=telemetry_dirs, lookup=lookup, emit_session=_emit_session)
    return {"grand": grand, "today": today_acc, "today_gemini_usd": round(today_gemini_raw_usd, 6), "task_accs": task_accs, "interactive_convs": interactive_convs, "by_day": by_day, "by_model": by_model, "by_billing_tier": by_billing_tier, "diagnostics": diagnostics}

def build_usage_report(
    *, days: int = 7, start_date: Optional[str] = None, end_date: Optional[str] = None,
    tasks_json: Optional[Path] = None, runs_json: Optional[Path] = None, daily_log_json: Optional[Path] = None,
    baseline_json: Optional[Path] = None, pricing_config: Optional[Path] = None, annotations_jsonl: Optional[Path] = None,
    brain_root: Optional[Path] = None, telemetry_dirs: Optional[Mapping[str, Path]] = None,
    now: Optional[datetime] = None, max_reconcile_retries: int = 3,
) -> Dict[str, Any]:
    """Build the full reconciled weekly usage & task complexity correlation report."""
    from omnibus_engine.cli import cmd_usage as _cu

    now_utc, now_local = _resolve_now(now)
    local_tz = now_local.tzinfo
    window = resolve_window(days=days, start_date=start_date, end_date=end_date, now=now)
    w_start, w_end, today_str = window["start_date"], window["end_date"], window["today"]
    b_root = Path(brain_root).expanduser().resolve() if brain_root else None
    _eff = lambda p, *rel: Path(p).expanduser() if p else (b_root.joinpath(*rel) if b_root else None)
    eff_tasks, eff_runs, eff_daily = _eff(tasks_json, "data", "tasks.json"), _eff(runs_json, "data", "runs.json"), _eff(daily_log_json, "data", "daily_log.json")
    eff_base, eff_price = _eff(baseline_json, "data", "cost_baseline.json"), _eff(pricing_config, "config", "cast-models.json")

    dirs = dict(telemetry_dirs) if telemetry_dirs is not None else default_telemetry_dirs()
    tier_table, model_pricing = load_pricing_tables(eff_price)
    tasks_doc, runs_doc = _read_json_safe(eff_tasks, default={"tasks": []}), _read_json_safe(eff_runs, default={"runs": []})
    daily_log_doc, baseline_doc = _read_json_safe(eff_daily, default=None), _read_json_safe(eff_base, default=None)
    tasks_list = tasks_doc.get("tasks", []) if isinstance(tasks_doc, dict) else []
    runs_list = runs_doc.get("runs", []) if isinstance(runs_doc, dict) else []
    lookup, annotations = build_task_lookup(tasks_list, runs_list), load_annotations(annotations_jsonl)

    scan, official_usage, reconciliation = {}, None, {}
    for attempt in range(max(1, int(max_reconcile_retries))):
        scan = _scan_all_telemetry(start_date=w_start, end_date=w_end, today_str=today_str, local_tz=local_tz, telemetry_dirs=dirs, tier_table=tier_table, model_pricing=model_pricing, lookup=lookup, daily_log_doc=daily_log_doc, runs_list=runs_list)
        grand_fin, attr_acc = _finalize_acc_costs(scan["grand"]), _new_acc()
        for acc in list(scan["task_accs"].values()) + list(scan["interactive_convs"].values()):
            _merge_acc(attr_acc, acc)
        att_sum = _fin_to_reconcile_dict(_finalize_acc_costs(attr_acc))
        official_usage = _cu._harvest_official_brain_tokens(b_root, start_date=w_start, end_date=w_end, telemetry_dirs=dirs)
        if official_usage is not None:
            ot = official_usage.get("totals", {})
            ref = {"source": "brain_harvest_token_usage", **{k: int(ot.get(k, 0) or 0) for k in _RECON_INT_KEYS}, "over_200k_token_pct": float(ot.get("over_200k_token_pct", 0.0) or 0.0), **{k: float(ot.get(k, 0.0) or 0.0) for k in ("input_cost_usd", "cached_cost_usd", "output_cost_usd", "total_cost_usd")}}
        else:
            ref = _fin_to_reconcile_dict(grand_fin, source="standalone_self_reconcile")
        reconciliation = {"reference_source": ref["source"], "attempt": attempt + 1, "official": ref, "attributed_sum": att_sum, **{f"delta_{k}": att_sum[k] - ref[k] for k in _RECON_INT_KEYS}, "delta_cost_usd": round(att_sum["total_cost_usd"] - ref["total_cost_usd"], 6)}
        reconciliation["exact_match"] = all(reconciliation[f"delta_{k}"] == 0 for k in _RECON_INT_KEYS) and abs(reconciliation["delta_cost_usd"]) < 1e-9
        if reconciliation["exact_match"]:
            break

    included_tids: Set[str] = set(scan["task_accs"].keys())
    for tid, task in lookup["tasks_by_id"].items():
        if str(task.get("status") or "").strip().lower() in {"done", "review", "in_progress", "failed"}:
            dates = [_parse_iso_to_local_date(str(task.get("updated_at") or ""), local_tz), _parse_iso_to_local_date(str(task.get("last_dispatched_at") or ""), local_tz), *(_parse_iso_to_local_date(str(r.get("started_at") or ""), local_tz) for r in lookup["runs_by_task"].get(tid, []))]
            if any(d and w_start <= d <= w_end for d in dates):
                included_tids.add(tid)

    task_rows: List[Dict[str, Any]] = []
    for tid in sorted(included_tids):
        task, t_runs = lookup["tasks_by_id"].get(tid, {"id": tid}), lookup["runs_by_task"].get(tid, [])
        dispatch_runs, failed_runs, completed_runs = sum(1 for r in t_runs if _is_dispatch_run(r)), sum(1 for r in t_runs if _is_failed_run(r)), sum(1 for r in t_runs if _is_completed_run(r))
        escalated = bool(task.get("dispatch_escalated") or task.get("escalated") or str(task.get("dispatch_escalation_reason") or "").strip() or any(r.get("escalated") or str(r.get("escalation_reason") or "").strip() or str(r.get("escalated_from") or "").strip() for r in t_runs))
        priority = str(task.get("priority") or "P2").strip().upper() or "P2"
        d_tier = normalize_dispatch_tier(task.get("dispatch_tier") or task.get("tier") or "", task.get("dispatch_model") or task.get("assigned_agent") or "")
        locked_scope = str(task.get("locked_scope") or "").strip()
        scope_cnt = len(parse_scope_paths(locked_scope))
        score, heur_band, score_bk = compute_complexity(priority=priority, dispatch_tier=d_tier, locked_scope_count=scope_cnt, failed_runs=failed_runs, escalated=escalated)
        ann = annotations.get(tid, {})
        ann_rating, acc = str(ann.get("complexity_rating") or ""), scan["task_accs"].get(tid)
        task_rows.append({
            "task_id": tid, "project": str(task.get("project") or "").strip(), "title": str(task.get("title") or "").strip(),
            "status": str(task.get("status") or "").strip().lower(), "priority": priority, "dispatch_tier": d_tier,
            "locked_scope": locked_scope, "locked_scope_count": scope_cnt, "escalated": escalated, "run_count": len(t_runs),
            "dispatch_runs": dispatch_runs, "reconcile_runs": failed_runs + completed_runs, "failed_runs": failed_runs,
            "completed_runs": completed_runs, "complexity_score": score, "score_breakdown": score_bk,
            "heuristic_complexity_band": heur_band, "complexity_band": ann_rating if ann_rating in COMPLEXITY_BAND_ORDER else heur_band,
            "complexity_source": "annotation" if ann_rating in COMPLEXITY_BAND_ORDER else "heuristic",
            "annotation_category": str(ann.get("category") or ""), "annotation_notes": str(ann.get("notes") or ""),
            "has_telemetry": acc is not None, **_finalize_acc_costs(acc if acc is not None else _new_acc()),
        })
    task_rows.sort(key=lambda r: (-float(r["cost_usd"]), -int(r["total_tokens"]), r["task_id"]))

    inter_total_acc, task_total_acc = _new_acc(), _new_acc()
    grand_cost, grand_toks = float(reconciliation["official"]["total_cost_usd"]), int(reconciliation["official"]["total_tokens"])
    interactive_rows: List[Dict[str, Any]] = []
    for ic_key, acc in scan["interactive_convs"].items():
        fin = _finalize_acc_costs(acc)
        _merge_acc(inter_total_acc, acc)
        inter_total_acc["conversation_ids"].add(ic_key)
        interactive_rows.append({"conversation_id": ic_key, "source": str(acc.get("source") or ""), "topic_label": str(acc.get("topic_label") or "Interactive session"), "match_reason": str(acc.get("match_reason") or "interactive"), "pct_of_total_cost": _pct(fin["cost_usd"], grand_cost), "pct_of_total_tokens": _pct(fin["total_tokens"], grand_toks), **fin})
    interactive_rows.sort(key=lambda r: (-float(r["cost_usd"]), -int(r["total_tokens"]), r["conversation_id"]))
    for acc in scan["task_accs"].values():
        _merge_acc(task_total_acc, acc)

    grand_fin, task_tot_fin, inter_tot_fin = _finalize_acc_costs(scan["grand"]), _finalize_acc_costs(task_total_acc), _finalize_acc_costs(inter_total_acc)
    tot_usd, tot_tok = float(grand_fin["cost_usd"]), int(grand_fin["total_tokens"])
    attribution_summary = {
        "tasks": {"label": "Dispatched Task Workers", "window_task_count": len(task_rows), "telemetry_matched_task_count": sum(1 for r in task_rows if r["has_telemetry"]), "inline_zero_telemetry_task_count": sum(1 for r in task_rows if not r["has_telemetry"]), "conversation_count": len(task_total_acc["conversation_ids"]), "pct_of_total_cost": _pct(task_tot_fin["cost_usd"], tot_usd), "pct_of_total_tokens": _pct(task_tot_fin["total_tokens"], tot_tok), **task_tot_fin},
        "interactive": {"label": INTERACTIVE_BUCKET_LABEL, "conversation_count": len(interactive_rows), "pct_of_total_cost": _pct(inter_tot_fin["cost_usd"], tot_usd), "pct_of_total_tokens": _pct(inter_tot_fin["total_tokens"], tot_tok), **inter_tot_fin},
    }
    t0_in, t0_c, t0_out, t0_tot = (int(scan["grand"][k]) for k in ("free_t0_input_tokens", "free_t0_cached_tokens", "free_t0_output_tokens", "free_t0_tokens"))
    counterfactual_t0_savings = {
        "free_t0_tokens": t0_tot, "free_t0_input_tokens": t0_in, "free_t0_cached_tokens": t0_c, "free_t0_output_tokens": t0_out,
        "share_of_total_tokens_pct": _pct(t0_tot, tot_tok),
        "avoided_at_t1_flash_usd": round(compute_token_cost_components(t0_in, t0_c, t0_out, "direct_token", tier_table["flash"])[3], 4),
        "avoided_at_t2_pro_usd": round(compute_token_cost_components(t0_in, t0_c, t0_out, "direct_token", tier_table["carbon_medium"])[3], 4),
        "avoided_at_t3_frontier_usd": round(compute_token_cost_components(t0_in, t0_c, t0_out, "direct_token", tier_table["carbon_high"])[3], 4),
    }
    tier_mix = _cu._compute_tier_mix(scan["by_billing_tier"], grand_fin["total_tokens"])
    baseline_cmp = dict(official_usage["baseline_comparison"]) if (official_usage and isinstance(official_usage.get("baseline_comparison"), dict)) else _cu._compute_baseline_comparison(baseline_doc, grand_fin=grand_fin, tier_mix=tier_mix, window=window, window_task_count=len(task_rows))
    daily_budget = dict(official_usage["daily_budget"]) if (official_usage and isinstance(official_usage.get("daily_budget"), dict)) else _cu._evaluate_daily_budget(today_str, _finalize_acc_costs(scan["today"]), scan["today_gemini_usd"])
    _file_str = lambda p: str(p) if p and p.is_file() else None
    return {
        "schema_version": SCHEMA_VERSION, "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"), "window": window,
        "sources": {"telemetry_dirs": {k: str(v) for k, v in dirs.items()}, "tasks_json": _file_str(eff_tasks), "runs_json": _file_str(eff_runs), "daily_log_json": _file_str(eff_daily), "baseline_json": _file_str(eff_base), "pricing_config": _file_str(eff_price), "annotations_jsonl": str(annotations_jsonl) if annotations_jsonl and Path(annotations_jsonl).expanduser().is_file() else None, "annotations_loaded_count": len(annotations)},
        "annotations_schema": ANNOTATIONS_SCHEMA, "reconciliation": reconciliation, "totals": grand_fin,
        "tier_mix": tier_mix, "counterfactual_t0_savings": counterfactual_t0_savings, "baseline_comparison": baseline_cmp,
        "daily_budget": daily_budget, "attribution_summary": attribution_summary,
        "summary_by_complexity_band": _cu._aggregate_group_rows(task_rows, "complexity_band", VALID_COMPLEXITY_BANDS),
        "summary_by_dispatch_tier": _cu._aggregate_group_rows(task_rows, "dispatch_tier", ("T0", "T1", "T2", "T3", "unassigned")),
        "interactive_summary": attribution_summary["interactive"],
        "by_day": [{"date": d, **_finalize_acc_costs(scan["by_day"][d])} for d in sorted(scan["by_day"])],
        "by_model": sorted([{"tool": t, "model": m, **_finalize_acc_costs(a)} for (t, m), a in scan["by_model"].items()], key=lambda r: (-float(r["cost_usd"]), -int(r["total_tokens"]), r["tool"], r["model"])),
        "tasks": task_rows, "interactive_conversations": interactive_rows, "diagnostics": scan["diagnostics"],
    }

def write_csv_report(report: Mapping[str, Any], out_path: Path) -> Path:
    from omnibus_engine.cli.cmd_usage import write_csv_report as _impl
    return _impl(report, out_path)

def render_markdown_report(report: Mapping[str, Any]) -> str:
    from omnibus_engine.cli.cmd_usage import render_markdown_report as _impl
    return _impl(report)
