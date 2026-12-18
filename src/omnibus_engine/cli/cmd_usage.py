# SPDX-License-Identifier: Apache-2.0
"""Deterministic token usage & task complexity correlation CLI (`omnibus usage report|annotate`)."""

from __future__ import annotations

import argparse
import csv
from decimal import Decimal, ROUND_HALF_UP
import io
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from omnibus_engine.usage_report import (
    ANNOTATIONS_SCHEMA, CSV_COLUMNS, DAILY_ALERT_USD, DAILY_WARN_USD, INTERACTIVE_BUCKET_LABEL,
    _parse_iso_to_local_date, append_annotation, atomic_write_text, build_usage_report,
    default_annotations_path, default_reports_dir, default_telemetry_dirs,
)

_TASK_ID_RE = re.compile(r"\bTASK-(\d+)\b", re.IGNORECASE)
_WORKTREE_TASK_RE = re.compile(r"(?:^|[/\\_-])task-(\d+)(?:[/\\_-]|$)", re.IGNORECASE)
_ENVELOPE_TASK_RE = re.compile(r"(?:#\s*Subagent\s+Execution\s+Envelope\s*[—–-]+\s*(TASK-\d+)|##\s*Target\s+Task[\s\S]{0,200}?\*\*ID:\*\*\s*`?(TASK-\d+)`?)", re.IGNORECASE)
_SENDER_RE = re.compile(r"\[Message\][^\n]*\bsender=([^\s\]]+)")
_ON_PREM_TIER_IDS = frozenset({"on_prem_nemotron", "on_prem_local", "local_ollama", "moderate_local", "local_npu", "pico_local", "system1_zero_llm", "zero_token_cutoff"})
_CSV_SHARED = ("turns", "input_tokens", "cached_tokens", "output_tokens", "total_tokens", "long_context_turns", "over_200k_tokens", "free_t0_tokens", "input_cost_usd", "cached_cost_usd", "output_cost_usd", "cost_usd")

def _clean_topic_label(raw_text: str, *, max_len: int = 80) -> str:
    text = re.sub(r"<[^>]+>", " ", str(raw_text or ""))
    text = re.sub(r"\[Message\][^\n]*?content=", "", text)
    text = " ".join(re.sub(r"[#*_`>|]+", " ", re.sub(r"```[\s\S]*?```", " ", text)).split()).strip()
    return "Interactive session" if not text else (text if len(text) <= max_len else text[: max_len - 3].rstrip() + "...")

def _match_path_to_task(text: str, lookup: Mapping[str, Any]) -> Optional[str]:
    if not text:
        return None
    for key in ("worktree_to_task", "basename_to_task"):
        for needle in sorted(lookup[key].keys(), key=len, reverse=True):
            if needle in text:
                return lookup[key][needle]
    valid_ids: Set[str] = lookup["valid_task_ids"]
    for m in _WORKTREE_TASK_RE.finditer(text):
        for cand in (f"TASK-{int(m.group(1)):03d}", f"TASK-{m.group(1)}"):
            if cand in valid_ids:
                return cand
    return None

def _is_multi_task_orchestrator_prompt(text: str) -> bool:
    low = text.lower()
    if "# subagent execution envelope" in low or "## target task" in low:
        return False
    return len({f"TASK-{m.group(1)}" for m in _TASK_ID_RE.finditer(text)}) >= 3 or any(c in low for c in ("brain reinit", "brain status", "brain swarm waves", "good morning", "morning standup", "daily standup", "weekly token", "wave 1a", "wave 1b", "wave 1c"))

def _extract_text_from_content(obj: Any) -> str:
    if isinstance(obj, str):
        return obj
    if isinstance(obj, list):
        return "\n".join(item if isinstance(item, str) else str(item.get("text") or item.get("content") or "") for item in obj if isinstance(item, (str, dict)))
    if isinstance(obj, dict):
        for k in ("text", "content", "message", "prompt"):
            if isinstance(obj.get(k), str):
                return str(obj[k])
    return ""

def _match_envelope(head: str, valid_ids: Set[str]) -> Optional[str]:
    if env_m := _ENVELOPE_TASK_RE.search(head):
        cand = (env_m.group(1) or env_m.group(2) or "").upper()
        if cand in valid_ids:
            return cand
    return None

def _match_prompt_head(head: str, lookup: Mapping[str, Any], prefix: str, *, label_prefix: str = "", reject_worktree_terms: Sequence[str] = ()) -> Optional[Tuple[str, str, str]]:
    lbl = _clean_topic_label(f"{label_prefix}{head}")
    if cand := _match_envelope(head, lookup["valid_task_ids"]):
        return cand, f"{prefix}_envelope", lbl
    if not _is_multi_task_orchestrator_prompt(head):
        if (wt_tid := _match_path_to_task(head, lookup)) and not (reject_worktree_terms and any(k in head.lower() for k in reject_worktree_terms)):
            return wt_tid, f"{prefix}_worktree", lbl
    return None

def _attribute_omp_session(session_path: Path, opening_records: Sequence[Mapping[str, Any]], lookup: Mapping[str, Any]) -> Tuple[Optional[str], str, str]:
    cwd, first_user = "", ""
    for rec in opening_records:
        if not cwd and isinstance(rec.get("cwd"), str) and rec["cwd"].strip():
            cwd = rec["cwd"].strip()
        msg = rec.get("message") if isinstance(rec.get("message"), dict) else {}
        if not first_user and str(msg.get("role") or rec.get("role") or "").strip().lower() == "user":
            if txt := _extract_text_from_content(msg.get("content") or rec.get("content")).strip():
                first_user = txt
    if norm_cwd := cwd.rstrip("/"):
        for wt_path in sorted(lookup["worktree_to_task"].keys(), key=len, reverse=True):
            if norm_cwd == wt_path or norm_cwd.startswith(wt_path + "/"):
                return lookup["worktree_to_task"][wt_path], "omp_cwd_worktree", _clean_topic_label(first_user or norm_cwd)
    if tid := _match_path_to_task(cwd, lookup):
        return tid, "omp_cwd_task_pattern", _clean_topic_label(first_user or cwd)
    if tid := _match_path_to_task(session_path.parent.name.strip("-"), lookup):
        return tid, "omp_dir_task_pattern", _clean_topic_label(first_user or session_path.parent.name)
    if first_user:
        head = first_user[:2000]
        if res := _match_prompt_head(head, lookup, "omp_prompt"):
            return res
        if not _is_multi_task_orchestrator_prompt(head):
            hits = [t for t in {f"TASK-{m.group(1)}" for m in _TASK_ID_RE.finditer(head)} if t in lookup["valid_task_ids"]]
            if len(hits) == 1 and any(k in head.lower() for k in ("locked scope", "verification", "target task", "subagent")):
                return hits[0], "omp_prompt_single_task", _clean_topic_label(head)
    return None, "interactive", _clean_topic_label(first_user or cwd or session_path.stem)

def _attribute_agy_conversation(conv_id: str, opening_records: Sequence[Mapping[str, Any]], lookup: Mapping[str, Any]) -> Tuple[Optional[str], str, str]:
    first_user, sub_sender, sub_text, tool_blobs = "", "", "", []
    for rec in opening_records:
        rtype = str(rec.get("type") or "").strip().upper()
        if rtype in {"USER_INPUT", "USER_MESSAGE", "USER_REQUEST", "USER"} and not first_user:
            for k in ("content", "text", "message", "user_input"):
                if txt := _extract_text_from_content(rec.get(k)).strip():
                    first_user = txt
                    break
        elif rtype == "SYSTEM_MESSAGE" and not sub_sender:
            txt = _extract_text_from_content(rec.get("content")) or _extract_text_from_content(rec.get("text")) or _extract_text_from_content(rec.get("message"))
            if sm := _SENDER_RE.search(txt):
                sub_sender = sm.group(1)
                idx = txt.find("content=")
                sub_text = txt[idx + len("content="):].strip() if idx >= 0 else txt.strip()
        elif rtype in {"TOOL_CALL", "FUNCTION_CALL", "TOOL_USE", "PLANNER_RESPONSE", "TOOL_RESULT"} and len(tool_blobs) < 25:
            tool_blobs.append(json.dumps(rec, ensure_ascii=False)[:4000])
    if sub_sender and not first_user:
        if res := _match_prompt_head(sub_text[:2500], lookup, "agy_subagent", label_prefix="Subagent: ", reject_worktree_terms=("weekly token", "correlation report", "research ", "survey ")):
            return res
        return None, "interactive_subagent", _clean_topic_label(f"Subagent: {sub_text or conv_id}")
    if first_user:
        head = first_user[:2500]
        if res := _match_prompt_head(head, lookup, "agy_prompt"):
            return res
        if not _is_multi_task_orchestrator_prompt(head):
            for br, b_tid in lookup["branch_to_task"].items():
                if br and br in head:
                    return b_tid, "agy_prompt_branch", _clean_topic_label(head)
    if not _is_multi_task_orchestrator_prompt(first_user[:2500]):
        hits = {tid for blob in tool_blobs if (tid := _match_path_to_task(blob, lookup))}
        if len(hits) == 1:
            return next(iter(hits)), "agy_opening_tool_worktree", _clean_topic_label(first_user or conv_id)
    return None, "interactive", _clean_topic_label(first_user or sub_text or conv_id)

def _attribute_gemini_session(session_path: Path, doc: Mapping[str, Any], lookup: Mapping[str, Any]) -> Tuple[Optional[str], str, str]:
    first_user = ""
    for msg in doc.get("messages", []):
        if isinstance(msg, dict) and str(msg.get("type") or msg.get("role") or "").lower() in {"user", "human"}:
            if txt := _extract_text_from_content(msg.get("content") or msg.get("text")).strip():
                first_user = txt
                break
    if first_user and (res := _match_prompt_head(first_user[:2500], lookup, "gemini_prompt")):
        return res
    return None, "interactive", _clean_topic_label(first_user or session_path.stem)

def _classify_omp_tool(raw_provider: str) -> str:
    prov = str(raw_provider or "").strip().lower()
    return "omp" if not prov else {"on_prem": "omp (on-prem)", "on-prem": "omp (on-prem)", "google-antigravity": "omp (antigravity)", "antigravity": "omp (antigravity)", "google-vertex": "omp (vertex)", "vertex": "omp (vertex)"}.get(prov, f"omp ({prov})")

def _read_jsonl_filtered(path: Path, open_limit: int, marker_fn: Callable[[str], bool]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    opening, matched = [], []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for idx, raw_ln in enumerate(fh):
            need_open, is_hit = idx < open_limit, marker_fn(raw_ln)
            if not need_open and not is_hit:
                continue
            try:
                rec = json.loads(raw_ln)
            except json.JSONDecodeError:
                if is_hit:
                    raise
                continue
            if isinstance(rec, dict):
                if need_open:
                    opening.append(rec)
                if is_hit:
                    matched.append(rec)
    return opening, matched

def _scan_cli_telemetry(*, mtime_floor: float, start_date: str, end_date: str, local_tz: Any, telemetry_dirs: Mapping[str, Path], lookup: Mapping[str, Any], emit_session: Callable[..., None]) -> None:
    if (omp_root := telemetry_dirs.get("omp")) and omp_root.is_dir():
        for jf in sorted(omp_root.rglob("*.jsonl")):
            try:
                if jf.stat().st_mtime < mtime_floor:
                    continue
                opening, hits = _read_jsonl_filtered(jf, 25, lambda s: ('"usage"' in s) or ('"model_change"' in s))
                rows, active_model, active_prov = [], "", ""
                for rec in hits:
                    if rec.get("type") == "model_change" and rec.get("model"):
                        mc = str(rec["model"]).strip()
                        active_prov, active_model = mc.split("/", 1) if "/" in mc else (active_prov, mc)
                        continue
                    msg = rec.get("message") if isinstance(rec.get("message"), dict) else {}
                    usage = msg.get("usage") or rec.get("usage")
                    if not isinstance(usage, dict) or not (start_date <= (d_str := _parse_iso_to_local_date(str(rec.get("timestamp") or msg.get("timestamp") or ""), local_tz)) <= end_date):
                        continue
                    raw_m = str(msg.get("model") or rec.get("model") or active_model or "omp-unknown").strip()
                    prov = str(msg.get("provider") or rec.get("provider") or "").strip() or (raw_m.split("/", 1)[0] if "/" in raw_m else active_prov)
                    inp, c_read = int(usage.get("input", 0) or 0), int(usage.get("cacheRead", 0) or 0)
                    cached, out = c_read + int(usage.get("cacheWrite", 0) or 0), int(usage.get("output", 0) or 0)
                    rows.append((d_str, _classify_omp_tool(prov), raw_m, inp, cached, out, int(usage.get("totalTokens", 0) or 0) or (inp + cached + out), c_read))
                if rows:
                    emit_session("omp", f"omp:{jf.stem}", *_attribute_omp_session(jf, opening, lookup), rows)
            except (OSError, json.JSONDecodeError, ValueError):
                continue

    if (agy_root := telemetry_dirs.get("agy")) and agy_root.is_dir():
        cands = sorted(agy_root.glob("*/.system_generated/logs/transcript.jsonl")) or sorted(p for p in agy_root.rglob("transcript.jsonl") if p.name == "transcript.jsonl")
        for tf in cands:
            try:
                if tf.stat().st_mtime < mtime_floor:
                    continue
                conv_id = tf.parents[2].name if len(tf.parents) >= 3 else tf.parent.name
                opening, hits = _read_jsonl_filtered(tf, 45, lambda s: '"PLANNER_RESPONSE"' in s)
                rows = []
                for rec in hits:
                    if rec.get("type") != "PLANNER_RESPONSE" or not (start_date <= (d_str := _parse_iso_to_local_date(str(rec.get("created_at") or ""), local_tz)) <= end_date):
                        continue
                    inp, c_read = int(rec.get("input_tokens", 0) or 0), int(rec.get("cache_read_tokens", 0) or 0)
                    cached = c_read + int(rec.get("cache_creation_tokens", 0) or 0)
                    out = int(rec.get("output_tokens", 0) or 0) + int(rec.get("thinking_tokens", 0) or 0)
                    rows.append((d_str, "antigravity-cli", str(rec.get("model") or "gemini-agy"), inp, cached, out, int(rec.get("total_tokens", 0) or 0) or (inp + cached + out), c_read))
                if rows:
                    emit_session("antigravity-cli", conv_id, *_attribute_agy_conversation(conv_id, opening, lookup), rows)
            except (OSError, json.JSONDecodeError, ValueError):
                continue

    if (gem_root := telemetry_dirs.get("gemini")) and gem_root.is_dir():
        for sf in sorted(gem_root.rglob("session-*.json")):
            try:
                if sf.stat().st_mtime < mtime_floor or not isinstance(doc := json.loads(sf.read_text(encoding="utf-8", errors="replace")), dict):
                    continue
                rows = []
                for msg in doc.get("messages", []):
                    if not isinstance(msg, dict) or not isinstance(toks := msg.get("tokens"), dict) or not (start_date <= (d_str := _parse_iso_to_local_date(str(msg.get("timestamp") or ""), local_tz)) <= end_date):
                        continue
                    raw_inp, cached = int(toks.get("input", 0) or 0), int(toks.get("cached", 0) or 0)
                    out, tot = int(toks.get("output", 0) or 0) + int(toks.get("thoughts", 0) or 0), int(toks.get("total", 0) or 0)
                    uncached_inp = (raw_inp - cached) if (tot > 0 and raw_inp >= cached and raw_inp + out == tot) else raw_inp
                    rows.append((d_str, "gemini-cli", str(msg.get("model") or "gemini-cli"), uncached_inp, cached, out, tot or (uncached_inp + cached + out), None))
                if rows:
                    emit_session("gemini-cli", f"gemini:{sf.stem}", *_attribute_gemini_session(sf, doc, lookup), rows)
            except (OSError, json.JSONDecodeError, ValueError):
                continue

def _pct_delta(base_val: float, cur_val: float) -> float:
    return (0.0 if abs(cur_val) < 1e-12 else 100.0) if abs(base_val) < 1e-12 else round(((cur_val - base_val) / abs(base_val)) * 100.0, 2)

def _compute_tier_mix(by_billing_tier: Mapping[str, Mapping[str, Any]], total_tokens: int) -> Dict[str, Any]:
    frontier_toks, frontier_usd, flash_toks, flash_usd, on_prem_toks = 0, 0.0, 0, 0.0, 0
    for tid, acc in by_billing_tier.items():
        toks, usd = int(acc["total_tokens"]), float(acc["_raw_in_usd"]) + float(acc["_raw_cached_usd"]) + float(acc["_raw_out_usd"])
        if str(acc.get("billing_mode") or "") in {"on_prem_free", "zero_llm"} or tid in _ON_PREM_TIER_IDS:
            on_prem_toks += toks
        elif tid in {"flash", "flash_lite", "cloud_flash_lite", "cloud_openai_mini"}:
            flash_toks, flash_usd = flash_toks + toks, flash_usd + usd
        else:
            frontier_toks, frontier_usd = frontier_toks + toks, frontier_usd + usd
    share = lambda v: round((v / float(total_tokens)) * 100.0, 2) if total_tokens > 0 else 0.0
    return {"frontier_tokens": frontier_toks, "frontier_share_pct": share(frontier_toks), "frontier_cost_usd": round(frontier_usd, 6), "hydrogen_tokens": flash_toks, "hydrogen_share_pct": share(flash_toks), "hydrogen_cost_usd": round(flash_usd, 6), "on_prem_tokens": on_prem_toks, "on_prem_share_pct": share(on_prem_toks), "on_prem_cost_usd": 0.0}

def _compute_baseline_comparison(baseline_doc: Optional[Mapping[str, Any]], *, grand_fin: Mapping[str, Any], tier_mix: Mapping[str, Any], window: Mapping[str, Any], window_task_count: int) -> Optional[Dict[str, Any]]:
    if not isinstance(baseline_doc, Mapping) or not baseline_doc.get("tokens"):
        return None
    b_tok, b_cost, b_mix, b_win, b_tasks = (baseline_doc.get(k, {}) for k in ("tokens", "cost_usd", "tier_mix", "window", "tasks"))
    base_tok, cur_tok = int(b_tok.get("total_tokens", 0) or 0), int(grand_fin["total_tokens"])
    base_usd, cur_usd = float(b_cost.get("total_cost_usd", 0.0) or 0.0), float(grand_fin["cost_usd"])
    cur_days = max(1, int(window["calendar_days"]))
    base_daily, cur_daily = float(b_cost.get("mean_daily_usd", 0.0) or 0.0), round(cur_usd / float(cur_days), 6)
    base_200, cur_200 = float(b_tok.get("over_200k_token_pct", 0.0) or 0.0), float(grand_fin["over_200k_token_pct"])
    base_fr, cur_fr = float(b_mix.get("frontier_share_pct", 0.0) or 0.0), float(tier_mix.get("frontier_share_pct", 0.0) or 0.0)
    base_op, cur_op = float(b_mix.get("on_prem_share_pct", 0.0) or 0.0), float(tier_mix.get("on_prem_share_pct", 0.0) or 0.0)
    return {
        "baseline_window": f"{b_win.get('start_date', '')} -> {b_win.get('end_date', '')}".strip(" ->"), "baseline_days": int(b_win.get("days", 7) or 7),
        "current_days": cur_days, "baseline_captured_at": str(baseline_doc.get("captured_at") or ""),
        "baseline_tokens": base_tok, "current_tokens": cur_tok, "total_tokens_delta": cur_tok - base_tok, "total_tokens_delta_pct": _pct_delta(float(base_tok), float(cur_tok)),
        "baseline_cost_usd": round(base_usd, 6), "current_cost_usd": round(cur_usd, 6), "total_cost_delta_usd": round(cur_usd - base_usd, 6), "total_cost_delta_pct": _pct_delta(base_usd, cur_usd),
        "baseline_mean_daily_usd": round(base_daily, 6), "current_mean_daily_usd": cur_daily, "mean_daily_usd_delta": round(cur_daily - base_daily, 6), "mean_daily_usd_delta_pct": _pct_delta(base_daily, cur_daily),
        "baseline_over_200k_pct": base_200, "current_over_200k_pct": cur_200, "over_200k_pct_delta_pp": round(cur_200 - base_200, 2),
        "baseline_frontier_share_pct": base_fr, "current_frontier_share_pct": cur_fr, "frontier_share_delta_pp": round(cur_fr - base_fr, 2),
        "baseline_on_prem_share_pct": base_op, "current_on_prem_share_pct": cur_op, "on_prem_share_delta_pp": round(cur_op - base_op, 2),
        "baseline_mean_tokens_per_task": float(b_tasks.get("mean_tokens_per_task", 0.0) or 0.0),
        "current_mean_tokens_per_task": round(cur_tok / float(window_task_count), 2) if window_task_count > 0 else 0.0,
    }

def _evaluate_daily_budget(today_str: str, today_fin: Mapping[str, Any], today_gemini_usd: float) -> Dict[str, Any]:
    daily_usd = float(today_fin["cost_usd"])
    status = "ALERT" if daily_usd > DAILY_ALERT_USD else ("WARN" if daily_usd >= DAILY_WARN_USD else "OK")
    return {"date": today_str, "daily_usd": daily_usd, "gemini_usd": round(today_gemini_usd, 6), "total_tokens": int(today_fin["total_tokens"]), "over_200k_turns": int(today_fin["long_context_turns"]), "over_200k_token_pct": float(today_fin["over_200k_token_pct"]), "warn_usd": DAILY_WARN_USD, "alert_usd": DAILY_ALERT_USD, "status": status, "within_budget": status != "ALERT"}

def _harvest_official_brain_tokens(brain_root: Optional[Path], *, start_date: str, end_date: str, telemetry_dirs: Mapping[str, Path]) -> Optional[Dict[str, Any]]:
    if brain_root is None or not ((root := Path(brain_root).expanduser().resolve()) / "engine" / "standup.py").is_file():
        return None
    added = str(root) not in sys.path
    if added:
        sys.path.insert(0, str(root))
    try:
        from engine.standup import harvest_token_usage  # type: ignore[import-not-found]
        from engine.store import BrainStore  # type: ignore[import-not-found]
        return harvest_token_usage(BrainStore(root_dir=root, use_ramcache=False), start_date=start_date, end_date=end_date, telemetry_dirs=dict(telemetry_dirs), include_baseline_comparison=True)
    except (ImportError, FileNotFoundError):
        return None
    except Exception as exc:
        print(f"warning: Brain harvest_token_usage failed ({exc}); using standalone reconciliation", file=sys.stderr)
        return None
    finally:
        if added and str(root) in sys.path:
            sys.path.remove(str(root))

def _aggregate_group_rows(task_rows: Sequence[Mapping[str, Any]], group_key: str, ordered_keys: Sequence[str]) -> List[Dict[str, Any]]:
    buckets: Dict[str, List[Mapping[str, Any]]] = {k: [] for k in ordered_keys}
    for row in task_rows:
        buckets.setdefault(str(row.get(group_key) or "unassigned"), []).append(row)
    result: List[Dict[str, Any]] = []
    for gk in list(ordered_keys) + [k for k in buckets if k not in ordered_keys]:
        items = buckets.get(gk, [])
        n_all, n_m = len(items), sum(1 for r in items if r.get("has_telemetry"))
        tot_turns, tot_tokens = sum(int(r["turns"]) for r in items), sum(int(r["total_tokens"]) for r in items)
        tot_free, tot_cost = sum(int(r["free_t0_tokens"]) for r in items), round(sum(float(r["cost_usd"]) for r in items), 6)
        tot_fail, tot_rec = sum(int(r["failed_runs"]) for r in items), sum(int(r["reconcile_runs"]) for r in items)
        churn_cnt = sum(1 for r in items if int(r["failed_runs"]) > 0)
        result.append({
            group_key: gk, "task_count": n_all, "telemetry_matched_tasks": n_m, "inline_zero_telemetry_tasks": n_all - n_m,
            "turns": tot_turns, "total_tokens": tot_tokens, "long_context_turns": sum(int(r["long_context_turns"]) for r in items),
            "over_200k_tokens": sum(int(r["over_200k_tokens"]) for r in items), "free_t0_tokens": tot_free,
            "free_t0_share_pct": round((tot_free / tot_tokens) * 100.0, 2) if tot_tokens > 0 else 0.0, "cost_usd": tot_cost,
            "avg_tokens_per_matched_task": round(tot_tokens / float(n_m), 1) if n_m > 0 else 0.0,
            "avg_cost_usd_per_matched_task": round(tot_cost / float(n_m), 6) if n_m > 0 else 0.0,
            "avg_turns_per_matched_task": round(tot_turns / float(n_m), 2) if n_m > 0 else 0.0,
            "avg_tokens_per_all_tasks": round(tot_tokens / float(n_all), 1) if n_all > 0 else 0.0,
            "avg_cost_usd_per_all_tasks": round(tot_cost / float(n_all), 6) if n_all > 0 else 0.0,
            "failed_runs": tot_fail, "reconcile_runs": tot_rec, "tasks_with_churn": churn_cnt,
            "churn_task_rate_pct": round((churn_cnt / float(n_all)) * 100.0, 2) if n_all > 0 else 0.0,
            "reconcile_fail_rate_pct": round((tot_fail / float(tot_rec)) * 100.0, 2) if tot_rec > 0 else 0.0,
        })
    return result

def format_usd(amount: float) -> str:
    val = float(amount or 0.0)
    if abs(val) < 1e-9:
        return "$0.00"
    dec = Decimal(f"{val:.6f}")
    return f"${dec.quantize(Decimal('0.0001' if abs(val) < 100.0 else '0.01'), rounding=ROUND_HALF_UP):,.{4 if abs(val) < 100.0 else 2}f}"

def format_usd_short(amount: float) -> str:
    val = float(amount or 0.0)
    return "$0.00" if abs(val) < 1e-9 else f"${Decimal(f'{val:.6f}').quantize(Decimal('0.01'), rounding=ROUND_HALF_UP):,.2f}"

def format_tokens(count: int) -> str:
    n = int(count or 0)
    return f"{n / 1_000_000:.2f}M" if n >= 1_000_000 else (f"{n / 1_000:.1f}K" if n >= 1_000 else str(n))

def _escape_md_cell(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ").strip()

def _iter_csv_rows(report: Mapping[str, Any]) -> List[Dict[str, Any]]:
    t_keys = ("status", "priority", "dispatch_tier", "complexity_band", "heuristic_complexity_band", "complexity_source", "complexity_score", "annotation_category", "annotation_notes", "locked_scope_count", "escalated", "run_count", "reconcile_runs", "failed_runs", "completed_runs", "has_telemetry")
    rows = [{"row_type": "task", "id": t["task_id"], "project": t["project"], "title_or_topic": t["title"], **{k: t[k] for k in t_keys}, **{k: t[k] for k in _CSV_SHARED}, "models_used": ";".join(t.get("models_used", [])), "conversation_ids": ";".join(t.get("conversation_ids", []))} for t in report.get("tasks", [])]
    rows.extend({"row_type": "interactive", "id": ic["conversation_id"], "project": INTERACTIVE_BUCKET_LABEL, "title_or_topic": ic["topic_label"], "status": ic.get("source", ""), "priority": "", "dispatch_tier": "interactive", "complexity_band": "Interactive", "heuristic_complexity_band": "Interactive", "complexity_source": "interactive", "complexity_score": "", "annotation_category": ic.get("match_reason", "interactive"), "annotation_notes": "", "locked_scope_count": 0, "escalated": False, "run_count": 0, "reconcile_runs": 0, "failed_runs": 0, "completed_runs": 0, "has_telemetry": True, **{k: ic[k] for k in _CSV_SHARED}, "models_used": ";".join(ic.get("models_used", [])), "conversation_ids": ic["conversation_id"]} for ic in report.get("interactive_conversations", []))
    return rows

def render_csv_report(report: Mapping[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(_iter_csv_rows(report))
    return buf.getvalue()

def write_csv_report(report: Mapping[str, Any], out_path: Path) -> Path:
    """Write flat CSV containing all task rows + all interactive rows (100% reconciled sum)."""
    target = Path(out_path).expanduser()
    atomic_write_text(target, render_csv_report(report))
    return target

def _md_group_table(rows: Sequence[Mapping[str, Any]], key: str, heading: str, *, skip_empty: bool = False) -> List[str]:
    out = [f"| {heading} | Tasks (Matched / Total) | Turns | Total Tokens | Avg Tokens / Matched | Total USD | Avg USD / Matched | Avg Turns / Matched | Failed Runs (Churn %) | Free `T0` Share |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        if not (skip_empty and r["task_count"] == 0 and r["turns"] == 0):
            out.append(f"| **{r[key]}** | {r['telemetry_matched_tasks']} / {r['task_count']} | {r['turns']:,} | {r['total_tokens']:,} | {format_tokens(int(r['avg_tokens_per_matched_task']))} | {format_usd(r['cost_usd'])} | {format_usd(r['avg_cost_usd_per_matched_task'])} | {r['avg_turns_per_matched_task']:.1f} | {r['failed_runs']} ({r['churn_task_rate_pct']:.1f}%) | {r['free_t0_share_pct']:.1f}% |")
    return out

def render_markdown_report(report: Mapping[str, Any]) -> str:
    """Render the complete weekly token usage & complexity correlation report deterministically."""
    win, tot, rec = report["window"], report["totals"], report["reconciliation"]
    off, att = rec["official"], rec["attributed_sum"]
    t_sum, i_sum = report["attribution_summary"]["tasks"], report["attribution_summary"]["interactive"]
    t0_sav, base, budget = report["counterfactual_t0_savings"], report.get("baseline_comparison"), report["daily_budget"]
    tier_mix, tasks, inter_convs = report["tier_mix"], report.get("tasks", []), report.get("interactive_conversations", [])
    ann_cnt, mean_daily = int(report.get("sources", {}).get("annotations_loaded_count", 0) or 0), round(tot["cost_usd"] / float(max(1, win["calendar_days"])), 6)

    lines: List[str] = [
        f"# Weekly Token Usage & Task Complexity Correlation Report ({win['start_date']} -> {win['end_date']})", "",
        f"> **Deterministic 0-Token Report** (`{report['schema_version']}`) | Generated: `{report['generated_at']}` | Window: `{win['label']}` | Reconciliation: `{'EXACT MATCH' if rec['exact_match'] else 'MISMATCH'}` (`delta_tokens={rec['delta_total_tokens']}`, `delta_cost_usd={format_usd(rec['delta_cost_usd'])}`)", "",
        "## 1. Executive Summary & Baseline Comparison", "", "| Metric | Current Window | Notes |", "|---|---:|---|",
        f"| **Total Direct API Cost** | **{format_usd(tot['cost_usd'])}** | Mean `{format_usd(mean_daily)}/day` across {win['calendar_days']} calendar days |",
        f"| **Total Tokens / Turns** | **{tot['total_tokens']:,}** ({tot['turns']:,} turns) | Input `{format_tokens(tot['input_tokens'])}` / Cached `{format_tokens(tot['cached_tokens'])}` / Output `{format_tokens(tot['output_tokens'])}` |",
        f"| **>200K Long-Context Cliff (2x)** | **{tot['long_context_turns']:,} turns** (`{tot['over_200k_token_pct']:.2f}%` of tokens) | `{tot['over_200k_tokens']:,}` tokens billed at 2x Vertex long-context multiplier |",
        f"| **Zero-Cost On-Prem (`T0`) Offload** | **{t0_sav['free_t0_tokens']:,} tokens** (`{t0_sav['share_of_total_tokens_pct']:.2f}%`) | $0.00 direct spend; avoids `{format_usd(t0_sav['avoided_at_t1_flash_usd'])}` (T1) / `{format_usd(t0_sav['avoided_at_t2_pro_usd'])}` (T2) / `{format_usd(t0_sav['avoided_at_t3_frontier_usd'])}` (T3) |",
        f"| **Dispatched Tasks vs Interactive (`hq`)** | **{format_usd(t_sum['cost_usd'])} ({t_sum['pct_of_total_cost']:.1f}%)** vs **{format_usd(i_sum['cost_usd'])} ({i_sum['pct_of_total_cost']:.1f}%)** | {t_sum['telemetry_matched_task_count']} matched tasks ({t_sum['window_task_count']} total in window) vs {i_sum['conversation_count']} interactive sessions |",
        f"| **Today's Spend Guard (`{budget['date']}`)** | **{budget['status']}** (`{format_usd(budget['daily_usd'])}`) | Gemini `{format_usd(budget['gemini_usd'])}` | Warn >= `{format_usd_short(budget['warn_usd'])}`, Alert > `{format_usd_short(budget['alert_usd'])}` |", "",
    ]
    if isinstance(base, dict):
        lines.extend([
            f"### Baseline Delta vs `{base.get('baseline_window', 'baseline')}`", "", "| Metric | Baseline | Current | Delta |", "|---|---:|---:|---:|",
            f"| Total Cost (USD) | {format_usd(base.get('baseline_cost_usd', 0.0))} | {format_usd(base.get('current_cost_usd', 0.0))} | {base.get('total_cost_delta_pct', 0.0):+.2f}% ({format_usd(base.get('total_cost_delta_usd', 0.0))}) |",
            f"| Mean Daily Spend (USD/day) | {format_usd(base.get('baseline_mean_daily_usd', 0.0))} | {format_usd(base.get('current_mean_daily_usd', 0.0))} | {base.get('mean_daily_usd_delta_pct', 0.0):+.2f}% |",
            f"| Total Tokens | {int(base.get('baseline_tokens', 0)):,} | {int(base.get('current_tokens', 0)):,} | {base.get('total_tokens_delta_pct', 0.0):+.2f}% |",
            f"| >200K Cliff Token Share | {float(base.get('baseline_over_200k_pct', 0.0)):.2f}% | {float(base.get('current_over_200k_pct', 0.0)):.2f}% | {float(base.get('over_200k_pct_delta_pp', 0.0)):+.2f} pp |",
            f"| Frontier Tier Share | {float(base.get('baseline_frontier_share_pct', 0.0)):.2f}% | {float(base.get('current_frontier_share_pct', tier_mix['frontier_share_pct'])):.2f}% | {float(base.get('frontier_share_delta_pp', 0.0)):+.2f} pp |",
            f"| On-Prem (`T0`) Free Share | {float(base.get('baseline_on_prem_share_pct', 0.0)):.2f}% | {float(base.get('current_on_prem_share_pct', tier_mix['on_prem_share_pct'])):.2f}% | {float(base.get('on_prem_share_delta_pp', 0.0)):+.2f} pp |", "",
        ])

    lines.extend([
        "## 2. Exact Telemetry Reconciliation Check", "", f"Reference source: `{rec['reference_source']}` (verified on attempt `{rec['attempt']}`). Every turn and dollar is accounted for across task rows and interactive rows with zero drift.", "",
        "| Field | Official Reference | Attributed Sum (Tasks + Interactive) | Delta |", "|---|---:|---:|---:|",
        *[f"| {'**' + lbl + '**' if bold else lbl} | {'**' if bold else ''}{off[k]:,}{'**' if bold else ''} | {'**' if bold else ''}{att[k]:,}{'**' if bold else ''} | {'**' if bold else ''}{rec[f'delta_{k}']:,}{'**' if bold else ''} |" for lbl, k, bold in (("Turns", "turns", False), ("Input Tokens", "input_tokens", False), ("Cached Tokens", "cached_tokens", False), ("Output Tokens", "output_tokens", False), ("Total Tokens", "total_tokens", True), (">200K Cliff Turns", "over_200k_turns", False), (">200K Cliff Tokens", "over_200k_tokens", False))],
        f"| **Total Cost (USD)** | **{format_usd(off['total_cost_usd'])}** | **{format_usd(att['total_cost_usd'])}** | **{format_usd(rec['delta_cost_usd'])}** |", "",
        "### Attribution Split", "", "| Bucket | Items | Conversations | Turns | Total Tokens | Token Share | >200K Turns | Free `T0` Tokens | Cost (USD) | Cost Share |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| Dispatched Task Workers | {t_sum['telemetry_matched_task_count']} matched / {t_sum['window_task_count']} total | {t_sum['conversation_count']} | {t_sum['turns']:,} | {t_sum['total_tokens']:,} | {t_sum['pct_of_total_tokens']:.2f}% | {t_sum['long_context_turns']:,} | {t_sum['free_t0_tokens']:,} | {format_usd(t_sum['cost_usd'])} | {t_sum['pct_of_total_cost']:.2f}% |",
        f"| {INTERACTIVE_BUCKET_LABEL} | {i_sum['conversation_count']} sessions | {i_sum['conversation_count']} | {i_sum['turns']:,} | {i_sum['total_tokens']:,} | {i_sum['pct_of_total_tokens']:.2f}% | {i_sum['long_context_turns']:,} | {i_sum['free_t0_tokens']:,} | {format_usd(i_sum['cost_usd'])} | {i_sum['pct_of_total_cost']:.2f}% |",
        f"| **Total** | **{t_sum['window_task_count']} tasks + {i_sum['conversation_count']} sessions** | **{t_sum['conversation_count'] + i_sum['conversation_count']}** | **{tot['turns']:,}** | **{tot['total_tokens']:,}** | **100.00%** | **{tot['long_context_turns']:,}** | **{tot['free_t0_tokens']:,}** | **{format_usd(tot['cost_usd'])}** | **100.00%** |", "",
        "## 3. Complexity Band Formula & Methodology", "", "Every task is scored deterministically from metadata (zero LLM calls):", "",
        "- `priority_pts`: `P0=3`, `P1=2`, `P2=1`, other=`0`", "- `tier_pts`: `T3=4`, `T2=3`, `T1=2`, `T0=0`, `unassigned=1`",
        "- `scope_pts`: `0` (`<=1` path), `1` (`2..3` paths), `2` (`4..6` paths), `3` (`>=7` paths)",
        "- `churn_pts`: `min(3, failed_runs)` (dispatch records with `status == \"dispatched\"` are excluded from `failed_runs`)",
        "- `escalation_pts`: `3` if escalated, else `0`", "- `complexity_score = priority_pts + tier_pts + scope_pts + churn_pts + escalation_pts`",
        "- **Heuristic `complexity_band`**: `Frontier` (`T3` or escalated or `score >= 9`), `High` (`score >= 6` or `T2`), `Medium` (`score >= 4`), `Low` (`score <= 3`).", "",
        f"**Optional Per-Task Annotations JSONL** (loaded: `{ann_cnt}`; default path: `~/.omnibus/data/usage_annotations.jsonl`): append one JSON object per line with `task_id`, optional `complexity_rating` (`Low|Medium|High|Frontier` to override the heuristic band), `category`, and `notes`:", "",
        "```json", json.dumps(ANNOTATIONS_SCHEMA["example"]), "```", "",
        "## 4. Breakdown by Complexity Band", "", "*Averages are calculated over telemetry-matched tasks so inline/zero-telemetry tasks do not dilute per-worker metrics.*", "",
        *_md_group_table(report["summary_by_complexity_band"], "complexity_band", "Complexity Band"), "",
        "## 5. Breakdown by Dispatch Tier", "", *_md_group_table(report["summary_by_dispatch_tier"], "dispatch_tier", "Dispatch Tier", skip_empty=True), "",
        "## 6. Top 20 Tasks by Direct API Cost", "",
    ])
    matched_tasks = [t for t in tasks if t["has_telemetry"]]
    if matched_tasks:
        lines.extend(["| Rank | Task | Project | Tier | Band (Score) | Prio | Scope | Failed Runs | Turns | Total Tokens | >200K Turns | Cost (USD) | Models |", "|---:|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---|", *[f"| {idx} | **{t['task_id']}** ({_escape_md_cell(t['title'][:48] + ('...' if len(t['title']) > 48 else ''))}) | `{_escape_md_cell(t['project'])}` | `{t['dispatch_tier']}` | {t['complexity_band']} ({t['complexity_score']}) | {t['priority']} | {t['locked_scope_count']} | {t['failed_runs']} | {t['turns']:,} | {t['total_tokens']:,} | {t['long_context_turns']:,} | **{format_usd(t['cost_usd'])}** | `{_escape_md_cell(', '.join(t['models_used']) or '-')}` |" for idx, t in enumerate(matched_tasks[:20], start=1)]])
    else:
        lines.append("*No telemetry-matched tasks found in this window.*")

    lines.extend(["", "## 7. Zero-Cost `T0` On-Prem Offload Showcase", "", f"Total zero-cost on-prem tokens across window (tasks + interactive): **{t0_sav['free_t0_tokens']:,}** (`{t0_sav['share_of_total_tokens_pct']:.2f}%` of all tokens) at **$0.00** direct API cost. Counterfactual cloud spend avoided: **{format_usd(t0_sav['avoided_at_t1_flash_usd'])}** at `T1` Flash, **{format_usd(t0_sav['avoided_at_t2_pro_usd'])}** at `T2` Pro, or **{format_usd(t0_sav['avoided_at_t3_frontier_usd'])}** at `T3` Frontier.", ""])
    t0_tasks = sorted([t for t in tasks if t["free_t0_tokens"] > 0 or (t["dispatch_tier"] == "T0" and t["has_telemetry"])], key=lambda r: (-int(r["free_t0_tokens"]), -int(r["total_tokens"]), r["task_id"]))
    if t0_tasks:
        lines.extend(["| Task | Project | Title | Band | Turns | Free `T0` Tokens | Total Tokens | Cost (USD) | Models |", "|---|---|---|---|---:|---:|---:|---:|---|", *[f"| **{t['task_id']}** | `{_escape_md_cell(t['project'])}` | {_escape_md_cell(t['title'][:56] + ('...' if len(t['title']) > 56 else ''))} | {t['complexity_band']} | {t['turns']:,} | {t['free_t0_tokens']:,} | {t['total_tokens']:,} | {format_usd(t['cost_usd'])} | `{_escape_md_cell(', '.join(t['models_used']) or '-')}` |" for t in t0_tasks]])
    else:
        lines.append("*No task-attributed `T0` on-prem telemetry recorded in this window.*")

    if zero_tel := [t for t in tasks if not t["has_telemetry"]]:
        lines.extend(["", f"### Window Tasks Without Separate Worker Telemetry ({len(zero_tel)} tasks)", "", "*Executed inline inside interactive `hq` sessions or outside local worker transcripts; their token cost is captured in Section 8 so total spend remains 100% reconciled.*", "", "| Task | Project | Status | Tier | Band (Score) | Failed Runs | Title |", "|---|---|---|---|---|---:|---|", *[f"| {t['task_id']} | `{_escape_md_cell(t['project'])}` | {t['status']} | `{t['dispatch_tier']}` | {t['complexity_band']} ({t['complexity_score']}) | {t['failed_runs']} | {_escape_md_cell(t['title'][:64] + ('...' if len(t['title']) > 64 else ''))} |" for t in zero_tel[:25]]])
        if len(zero_tel) > 25:
            lines.append(f"| ... | — | — | — | — | — | *{len(zero_tel) - 25} additional zero-telemetry window tasks in JSON/CSV* |")

    lines.extend(["", "## 8. Interactive / Orchestrator (`hq`) Overhead Breakdown", "", f"**{i_sum['conversation_count']}** interactive/orchestrator sessions accounted for **{format_usd(i_sum['cost_usd'])}** (`{i_sum['pct_of_total_cost']:.2f}%` of total spend) and **{i_sum['total_tokens']:,}** tokens (`{i_sum['pct_of_total_tokens']:.2f}%` of total tokens), with **{i_sum['long_context_turns']:,}** turns above the 200K cliff.", ""])
    if inter_convs:
        lines.extend(["| Rank | Conversation ID | Source | Topic Label | Turns | Total Tokens | >200K Turns | Cost (USD) | % Total Spend | Models |", "|---:|---|---|---|---:|---:|---:|---:|---:|---|", *[f"| {idx} | `{_escape_md_cell(ic['conversation_id'][:16] + ('...' if len(ic['conversation_id']) > 16 else ''))}` | `{_escape_md_cell(ic['source'])}` | {_escape_md_cell(ic['topic_label'])} | {ic['turns']:,} | {ic['total_tokens']:,} | {ic['long_context_turns']:,} | **{format_usd(ic['cost_usd'])}** | {ic['pct_of_total_cost']:.2f}% | `{_escape_md_cell(', '.join(ic['models_used']) or '-')}` |" for idx, ic in enumerate(inter_convs[:25], start=1)]])
        if len(inter_convs) > 25:
            rem = inter_convs[25:]
            lines.append(f"| — | *{len(rem)} remaining sessions* | — | *Full list in JSON/CSV* | {sum(int(c['turns']) for c in rem):,} | {sum(int(c['total_tokens']) for c in rem):,} | — | {format_usd(round(sum(float(c['cost_usd']) for c in rem), 6))} | — | — |")
    else:
        lines.append("*No interactive sessions recorded in this window.*")

    lines.extend([
        "", "## 9. Daily & Per-Model Rollup", "", "| Date | Turns | Total Tokens | >200K Turns | Free `T0` Tokens | Cost (USD) |", "|---|---:|---:|---:|---:|---:|",
        *[f"| {d['date']} | {d['turns']:,} | {d['total_tokens']:,} | {d['long_context_turns']:,} | {d['free_t0_tokens']:,} | {format_usd(d['cost_usd'])} |" for d in report.get("by_day", [])], "",
        "| Tool | Model | Turns | Total Tokens | >200K Turns | Cost (USD) |", "|---|---|---:|---:|---:|---:|",
        *[f"| `{_escape_md_cell(m['tool'])}` | `{_escape_md_cell(m['model'])}` | {m['turns']:,} | {m['total_tokens']:,} | {m['long_context_turns']:,} | {format_usd(m['cost_usd'])} |" for m in report.get("by_model", [])], "",
        "## 10. Deterministic Cost-Efficiency Insights & Levers", "",
        f"1. **On-Prem `T0` Offload Savings:** Offloading **{t0_sav['free_t0_tokens']:,}** tokens (`{t0_sav['share_of_total_tokens_pct']:.2f}%` of weekly volume) to `$0.00` on-prem inference avoided **{format_usd(t0_sav['avoided_at_t1_flash_usd'])}** at `T1` Flash rates, **{format_usd(t0_sav['avoided_at_t2_pro_usd'])}** at `T2` Pro rates, or **{format_usd(t0_sav['avoided_at_t3_frontier_usd'])}** at `T3` Frontier rates.",
        f"2. **>200K Long-Context Cliff:** Current 2x-billed volume is **{tot['over_200k_token_pct']:.2f}%** ({tot['long_context_turns']:,} turns, {tot['over_200k_tokens']:,} tokens) vs baseline **{float(base.get('baseline_over_200k_pct', 0.0)):.2f}%** (`{float(base.get('over_200k_pct_delta_pp', 0.0)):+.2f} pp` change). Interactive sessions generated **{i_sum['long_context_turns']:,}** of those >200K turns vs **{t_sum['long_context_turns']:,}** in dispatched task workers." if isinstance(base, dict) else f"2. **>200K Long-Context Cliff:** **{tot['long_context_turns']:,}** turns (`{tot['over_200k_token_pct']:.2f}%` of tokens) crossed the 200K 2x multiplier ({i_sum['long_context_turns']:,} interactive, {t_sum['long_context_turns']:,} dispatched tasks).",
    ])
    churn_tasks = sorted([t for t in tasks if t["failed_runs"] > 0], key=lambda r: (-int(r["failed_runs"]), -float(r["cost_usd"]), -int(r["total_tokens"])))
    if churn_tasks:
        c_sum = "; ".join(f"`{t['task_id']}` ({t['failed_runs']} failed runs, {format_usd(t['cost_usd'])}, {format_tokens(t['total_tokens'])})" for t in churn_tasks[:5])
        lines.append(f"3. **Reconcile Churn Drivers:** **{len(churn_tasks)}** window tasks had `failed_runs > 0`, representing **{format_usd(round(sum(float(t['cost_usd']) for t in churn_tasks), 6))}** in attributed spend. Top churn tasks: {c_sum}.")
    else:
        lines.append("3. **Reconcile Churn Drivers:** Zero window tasks recorded `failed_runs > 0`.")
    lines.append(f"4. **Interactive (`hq`) Overhead Concentration:** Interactive sessions represent **{i_sum['pct_of_total_cost']:.2f}%** of total spend (`{format_usd(i_sum['cost_usd'])}`). The single largest interactive session (`{inter_convs[0]['conversation_id'][:16]}`, \"{_escape_md_cell(inter_convs[0]['topic_label'][:50])}\") cost **{format_usd(inter_convs[0]['cost_usd'])}** (`{inter_convs[0]['pct_of_total_cost']:.2f}%` of total weekly spend, {inter_convs[0]['long_context_turns']} >200K turns). Compacting or restarting `hq` before 120K-150K tokens directly targets the largest remaining spend lever." if inter_convs else "4. **Interactive (`hq`) Overhead:** No interactive sessions recorded in window.")
    if matched_tasks and t_sum["cost_usd"] > 0:
        top3 = matched_tasks[:3]
        top3_usd = sum(float(t["cost_usd"]) for t in top3)
        top3_lbl = ", ".join(f"`{t['task_id']}` ({format_usd(t['cost_usd'])})" for t in top3)
        lines.append(f"5. **Task Spend Concentration:** Top 3 matched tasks ({top3_lbl}) accounted for **{format_usd(top3_usd)}** (`{(top3_usd / float(t_sum['cost_usd'])) * 100.0:.1f}%` of dispatched task spend).")
    lines.append("")
    return "\n".join(lines)

def register_usage_commands(subparsers: Any) -> None:
    p_usage = subparsers.add_parser("usage", help="Deterministic 0-token weekly AI token usage & task complexity correlation reports.")
    usage_sub = p_usage.add_subparsers(dest="usage_action", required=True)
    p_rep = usage_sub.add_parser("report", help="Scan local AI CLI telemetry and emit reconciled Markdown, JSON, and CSV reports.")
    p_rep.add_argument("--days", type=int, default=7, help="Lookback days (inclusive of today; default: 7).")
    p_rep.add_argument("--start-date", type=str, default=None, help="Optional inclusive start date (YYYY-MM-DD).")
    p_rep.add_argument("--end-date", type=str, default=None, help="Optional inclusive end date (YYYY-MM-DD).")
    p_rep.add_argument("--format", choices=("markdown", "json", "csv", "all"), default="all", help="Output format(s) to generate (default: all).")
    p_rep.add_argument("--report-filename", type=str, default="weekly_token_complexity_report_draft.md", help="Markdown report filename inside --out-dir.")
    for flag, hlp in (("--out-dir", "Output directory (default: <omnibus_data_dir>/reports)."), ("--tasks-json", "Optional path to tasks.json."), ("--runs-json", "Optional path to runs.json."), ("--daily-log-json", "Optional path to daily_log.json."), ("--baseline-json", "Optional path to cost_baseline.json."), ("--pricing-config", "Optional path to pricing config JSON."), ("--annotations-jsonl", "Optional per-task complexity annotations JSONL (default: <omnibus_data_dir>/usage_annotations.jsonl)."), ("--brain-root", "Optional orchestrator root directory (auto-discovers data/*.json, config/cast-models.json)."), ("--agy-dir", "Override Antigravity CLI telemetry directory."), ("--omp-dir", "Override Oh My Pi sessions directory."), ("--gemini-dir", "Override Gemini CLI telemetry directory.")):
        p_rep.add_argument(flag, type=Path, default=None, help=hlp)
    p_rep.add_argument("--diagnostics", action="store_true", help="Print per-conversation attribution diagnostics to stdout.")
    p_rep.add_argument("--stdout", action="store_true", help="Print report to stdout instead of writing files.")
    p_rep.set_defaults(handler=_cmd_usage_report)
    p_ann = usage_sub.add_parser("annotate", help="Append a per-task complexity annotation to usage_annotations.jsonl.")
    p_ann.add_argument("--task-id", required=True, help="Task ID (e.g. TASK-191).")
    p_ann.add_argument("--complexity-rating", default="", choices=("", "Low", "Medium", "High", "Frontier"), help="Complexity band override.")
    p_ann.add_argument("--category", default="", help="Optional task category (e.g. bugfix, feature, review, docs, ci).")
    p_ann.add_argument("--notes", default="", help="Optional short human note.")
    p_ann.add_argument("--annotations-jsonl", type=Path, default=None, help="Target JSONL path (default: <omnibus_data_dir>/usage_annotations.jsonl).")
    p_ann.set_defaults(handler=_cmd_usage_annotate)

def _cmd_usage_annotate(args: argparse.Namespace) -> int:
    ann_path = Path(args.annotations_jsonl).expanduser() if args.annotations_jsonl else default_annotations_path()
    try:
        rec = append_annotation(ann_path, args.task_id, complexity_rating=args.complexity_rating, category=args.category, notes=args.notes)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"status": "appended", "path": str(ann_path), "record": rec}, indent=2, ensure_ascii=False))
    return 0

def _cmd_usage_report(args: argparse.Namespace) -> int:
    ann_path = Path(args.annotations_jsonl).expanduser() if args.annotations_jsonl else default_annotations_path()
    t_dirs = default_telemetry_dirs(agy_dir=args.agy_dir, omp_dir=args.omp_dir, gemini_dir=args.gemini_dir)
    report = build_usage_report(days=args.days, start_date=args.start_date, end_date=args.end_date, tasks_json=args.tasks_json, runs_json=args.runs_json, daily_log_json=args.daily_log_json, baseline_json=args.baseline_json, pricing_config=args.pricing_config, annotations_jsonl=ann_path, brain_root=args.brain_root, telemetry_dirs=t_dirs)
    if args.diagnostics:
        print("=== CONVERSATION ATTRIBUTION DIAGNOSTICS ===")
        print(f"{'SRC':<16} {'ATTRIBUTION':<14} {'REASON':<26} {'TURNS':>6} {'TOKENS':>12}  TOPIC")
        for d in sorted(report["diagnostics"], key=lambda x: (-int(x["total_tokens"]), x["conversation_id"])):
            print(f"{d['source']:<16} {d['attributed_task_id']:<14} {d['match_reason']:<26} {d['turns']:>6} {d['total_tokens']:>12,}  {d['topic_label'][:70]}")
        print("")
    if args.stdout:
        print(json.dumps(report, indent=2, ensure_ascii=False) if args.format == "json" else (render_csv_report(report) if args.format == "csv" else render_markdown_report(report)), end="" if args.format == "csv" else "\n")
        return 0
    out_dir = Path(args.out_dir).expanduser() if args.out_dir else default_reports_dir()
    written: List[str] = []
    if args.format in {"json", "all"}:
        jp = out_dir / "weekly_token_complexity.json"
        atomic_write_text(jp, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        written.append(str(jp))
    if args.format in {"csv", "all"}:
        written.append(str(write_csv_report(report, out_dir / "weekly_token_complexity.csv")))
    if args.format in {"markdown", "all"}:
        mp = out_dir / args.report_filename
        atomic_write_text(mp, render_markdown_report(report) + "\n")
        written.append(str(mp))
    rec = report["reconciliation"]
    t_sum, i_sum = report["attribution_summary"]["tasks"], report["attribution_summary"]["interactive"]
    print("=== RECONCILIATION SUMMARY ===")
    for lbl, val in (
        ("Window:", report["window"]["label"]), ("Reference:", f"{rec['reference_source']} (exact_match={rec['exact_match']})"),
        ("Turns:", f"{rec['official']['turns']:,} (delta={rec['delta_turns']})"),
        ("Total Tokens:", f"{rec['official']['total_tokens']:,} (delta={rec['delta_total_tokens']})"),
        ("Total Cost USD:", f"{format_usd(rec['official']['total_cost_usd'])} (delta={format_usd(rec['delta_cost_usd'])})"),
        (">200K Cliff:", f"{rec['official']['over_200k_turns']:,} turns ({rec['official']['over_200k_token_pct']:.2f}% of tokens)"),
        ("Free T0 Tokens:", f"{report['counterfactual_t0_savings']['free_t0_tokens']:,} ({report['counterfactual_t0_savings']['share_of_total_tokens_pct']:.2f}%)"),
        ("Tasks Split:", f"{t_sum['telemetry_matched_task_count']}/{t_sum['window_task_count']} matched tasks | {t_sum['total_tokens']:,} tokens ({t_sum['pct_of_total_tokens']:.2f}%) | {format_usd(t_sum['cost_usd'])} ({t_sum['pct_of_total_cost']:.2f}%)"),
        ("Interactive:", f"{i_sum['conversation_count']} sessions | {i_sum['total_tokens']:,} tokens ({i_sum['pct_of_total_tokens']:.2f}%) | {format_usd(i_sum['cost_usd'])} ({i_sum['pct_of_total_cost']:.2f}%)"),
    ):
        print(f"{lbl:<16} {val}")
    print("Written files:")
    for w in written:
        print(f"  - {w}")
    return 0 if rec["exact_match"] else 1
