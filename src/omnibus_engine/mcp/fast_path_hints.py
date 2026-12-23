# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib advisory PreInvocation fast-path hints for Omnibus token savings."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any

_METRICS_FILENAME = "omnibus_metrics.jsonl"
_FALSY_ENV = frozenset({"0", "false", "no", "off"})
_ANTIGRAVITY_KEYS = frozenset({
    "toolCall",
    "workspacePaths",
    "hookEventName",
    "invocationNum",
    "terminationReason",
    "continuationActive",
    "artifactDirectoryPath",
    "transcriptPath",
    "lastUserInput",
    "conversationId",
})

_CODE_EDIT_RE = re.compile(
    r"(?i)(?:\b(?:refactor|implement|rewrite|migrate|typo|side[\s-]+task)\b"
    r"|\bfix\s+(?:the\s+)?(?:bug|typo|error|lint)\b"
    r"|\bedit\s+"
    r"|\bcreate\s+a\s+(?:new\s+)?(?:module|endpoint|test|file)\b"
    r"|\bbuild\s+a\b)"
)
_KG_INGEST_RE = re.compile(
    r"(?i)(?:(?:save|store|add|record|log|ingest|capture)\b.{0,45}"
    r"\b(?:knowledge\s+graph|omnibus|obsidian(?:\s+vault)?|runbook|adr|observation)\b"
    r"|\bremember\s+this\s+(?:fix|pattern|decision|runbook)\b)"
)
_SIDE_TASK_RE = re.compile(r"(?i)\bside[\s-]+tasks?\b")
_TIER0_OPS_RE = re.compile(
    r"(?i)\b(?:git\s+status|git\s+log|recent\s+commits|latest\s+commits|commit\s+history"
    r"|pipeline\s+status|pipeline\s+finish(?:ed)?|did\s+(?:the\s+)?pipeline|did\s+ci\s+pass"
    r"|ci\s+status|why\s+did\s+(?:the\s+)?(?:pipeline|ci)\s+fail|failed\s+job\s+log"
    r"|check\s+ci|working\s+tree)\b"
)
_KG_LOOKUP_RE = re.compile(
    r"(?i)\b(?:obsidian\s+vault|obsidian\s+note|knowledge\s+graph|ask\s+omnibus"
    r"|omnibus\s+status|omnibus\s+metrics|token\s+savings|what\s+breaks\s+if"
    r"|blast\s+radius|who\s+owns|where\s+is\s+the\s+runbook"
    r"|find\s+(?:the\s+)?(?:runbook|docs?|notes?)|which\s+skill\s+overrides"
    r"|dependencies\s+of|what\s+depends\s+on)\b"
)

_HINT_MESSAGES: dict[str, str] = {
    "kg_ingest": (
        "[Omnibus Fast-Path] Knowledge capture detected — call omnibus_ingest directly "
        "(~94 tokens, auto-routes across all 5 tiers/adapters, zero subagent spin-up)."
    ),
    "tier0_ops": (
        "[Omnibus Fast-Path] Routine git/CI ops detected — call omnibus_decide or "
        "omnibus_route_local (Tier-0, <1ms) before shell commands."
    ),
    "kg_lookup": (
        "[Omnibus Fast-Path] Knowledge/vault lookup detected — call omnibus_ask or "
        "omnibus_query (~1K tokens) before broad read_file/grep sweeps."
    ),
}

if __package__:
    from .delegation_guard import is_subagent_session
else:
    # Direct `python -S .../mcp/hooks.py` skips site-packages and omnibus_engine.__init__.
    _mcp_dir = str(Path(__file__).resolve().parent)
    if _mcp_dir not in sys.path:
        sys.path.insert(0, _mcp_dir)
    from delegation_guard import is_subagent_session  # type: ignore[import-not-found,no-redef]


def _safe_path(raw: Any) -> Path | None:
    if not isinstance(raw, (str, Path)):
        return None
    text = str(raw).strip()
    # Reject empty strings, NUL bytes, and unexpanded ${...} template placeholders.
    if not text or "\x00" in text or (text.startswith("${") and text.endswith("}")):
        return None
    try:
        return Path(text)
    except ValueError:
        return None


def _detect_format(payload: dict[str, Any], requested: str = "auto") -> str:
    req = str(requested or "auto").strip().lower()
    if req in {"antigravity", "claude-code", "cursor", "generic"}:
        return req
    if any(k in payload for k in ("tool_name", "tool_input", "hook_event_name", "stop_hook_active")):
        return "claude-code"
    if any(k in payload for k in _ANTIGRAVITY_KEYS):
        return "antigravity"
    return "generic"


def _is_enabled() -> bool:
    return os.environ.get("OMNIBUS_FAST_PATH_HINTS", "").strip().lower() not in _FALSY_ENV


def _is_first_invocation(payload: dict[str, Any]) -> bool:
    """Return True only when invocationNum is absent/0 (never bool or >0)."""
    raw = payload.get("invocationNum")
    if raw is None:
        return True
    if isinstance(raw, bool):
        return False
    try:
        return int(raw) == 0
    except (TypeError, ValueError):
        return False


def _append_hint_metric(data_dir: Path | str | None, *, category: str, host_format: str, latency_ms: float) -> None:
    base = _safe_path(data_dir)
    if base is not None:
        target = base / _METRICS_FILENAME
    else:
        env_data = _safe_path(os.environ.get("OMNIBUS_DATA_DIR", ""))
        env_home = _safe_path(os.environ.get("OMNIBUS_HOME", ""))
        if env_data is not None:
            target = env_data / _METRICS_FILENAME
        elif env_home is not None:
            target = env_home / "data" / _METRICS_FILENAME
        else:
            target = Path.home() / ".omnibus" / "data" / _METRICS_FILENAME
    entry: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": "hook_fast_path_hint",
        "category": category,
        "host_format": host_format,
        "latency_ms": latency_ms,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def classify_fast_path_hint(user_input: str) -> tuple[str, str] | None:
    """Classify a user turn into an advisory Omnibus fast-path hint category and message."""
    if not isinstance(user_input, str) or "\x00" in user_input:
        return None
    text = re.sub(r"\s+", " ", user_input.strip())
    if not text:
        return None
    # Check explicit knowledge capture first, excluding delegated side-task phrasing.
    if _KG_INGEST_RE.search(text) and not _SIDE_TASK_RE.search(text):
        return "kg_ingest", _HINT_MESSAGES["kg_ingest"]
    # Suppress ops/lookup nudges whenever code-edit or side-task intent is present.
    if _CODE_EDIT_RE.search(text):
        return None
    if _TIER0_OPS_RE.search(text):
        return "tier0_ops", _HINT_MESSAGES["tier0_ops"]
    if _KG_LOOKUP_RE.search(text):
        return "kg_lookup", _HINT_MESSAGES["kg_lookup"]
    return None


def evaluate_fast_path_pre_invocation(
    payload: dict[str, Any],
    *,
    data_dir: Path | str | None = None,
    host_format: str = "auto",
) -> dict[str, Any]:
    """Emit a single advisory PreInvocation hint on invocation 0 for high-savings Omnibus turns."""
    started = time.perf_counter()
    # Skip when opted out, inside subagents, or past the initial turn invocation.
    if not _is_enabled() or is_subagent_session(payload) or not _is_first_invocation(payload):
        return {}
    raw_input = payload.get("lastUserInput")
    if raw_input is None:
        raw_input = payload.get("prompt")
    if not isinstance(raw_input, str) or "\x00" in raw_input or not raw_input.strip():
        return {}
    hit = classify_fast_path_hint(raw_input)
    if hit is None:
        return {}
    category, message = hit
    fmt = _detect_format(payload, host_format)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    try:
        _append_hint_metric(data_dir, category=category, host_format=fmt, latency_ms=elapsed_ms)
    except (OSError, ValueError):
        pass
    if fmt == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": message}}]}
    if fmt == "claude-code":
        return {"hookSpecificOutput": {"hookEventName": "PreInvocation", "additionalContext": message}}
    return {"injectSteps": [{"systemMessage": {"systemMessage": message}}], "context": message}


__all__ = [
    "classify_fast_path_hint",
    "evaluate_fast_path_pre_invocation",
]
