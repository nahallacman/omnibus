# SPDX-License-Identifier: Apache-2.0
"""Bounded stdio JSON-RPC framing and input validation helpers for the Omnibus MCP server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlparse

from omnibus_engine.platform.keystore import omnibus_home
from omnibus_engine.platform.tier_storage import _has_symlink_component, assert_external_kg_write_target
from omnibus_engine.security.mls_lattice import SecurityLabel, is_forbidden_ssrf_ip
from omnibus_engine.security.path_and_dlp_guards import (
    UNSAFE_URL_CHARS_RE,
    reject_unc_or_device_path,
)

MAX_MCP_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_MCP_HEADER_LINE_BYTES = 8192
MAX_MCP_HEADERS = 64
# Shared unsafe-URL regex (blocks whitespace, control chars, Markdown/HTML delimiters, and backslashes).
_UNSAFE_URL_CHARS_RE = UNSAFE_URL_CHARS_RE
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
})
_PROTECTED_OMNIBUS_FILENAMES: frozenset[str] = frozenset({
    "config.json",
    "sources.json",
    "write-queue.json",
    "kg_write_queue.json",
    "curated-graph.json",
    "knowledge-graph.json",
    "staged-preview.json",
    "oidc-session.aead.json",
})


class MCPProtocolError(ValueError):
    """Structured JSON-RPC framing or parse error caught by the stdio loop."""

    def __init__(self, message: str, *, code: int = -32600, framing: str = "jsonl", fatal: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.framing = framing
        self.fatal = fatal


def _validate_opscryer_url(raw: Any) -> str | None:
    """Validate optional OpsCryer base URL against unsafe schemes, credentials, SSRF, and Markdown injection."""
    if raw is None or not str(raw).strip():
        return None
    cleaned = str(raw).strip()
    if _UNSAFE_URL_CHARS_RE.search(cleaned):
        raise ValueError("Invalid opscryer_url: contains forbidden whitespace, control, or markup characters.")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid opscryer_url: only http:// and https:// URLs with a host are permitted.")
    # Reject embedded userinfo (including empty userinfo/@), query strings, or fragments (including trailing ?/#).
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "?" in cleaned
        or "#" in cleaned
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Invalid opscryer_url: base URL must not contain credentials, query, or fragment.")
    # Force port validation so malformed/out-of-range ports fail closed.
    _ = parsed.port
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    # Block empty hosts, cloud metadata hostnames, and forbidden SSRF IPs.
    if not host or host in _BLOCKED_METADATA_HOSTS or is_forbidden_ssrf_ip(host):
        raise ValueError(f"Invalid opscryer_url: host '{host}' is blocked by SSRF policy.")
    return cleaned


def _reject_nul_in_value(value: Any, *, field: str) -> None:
    """Recursively reject embedded NUL bytes across strings, lists, and dicts."""
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError(f"Parameter '{field}' must not contain NUL bytes.")
    elif isinstance(value, dict):
        for k, v in value.items():
            _reject_nul_in_value(k, field=field)
            _reject_nul_in_value(v, field=field)
    elif isinstance(value, list):
        for item in value:
            _reject_nul_in_value(item, field=field)


def _validate_bounded_str(
    raw: Any,
    *,
    name: str,
    max_len: int,
    required: bool = True,
    default: str = "",
) -> str:
    """Validate a string parameter against missing/empty values, NUL bytes, and length bounds."""
    if raw is None:
        if required:
            raise ValueError(f"Parameter '{name}' is required.")
        return default
    if not isinstance(raw, str):
        raise ValueError(f"Parameter '{name}' must be a string.")
    if "\x00" in raw:
        raise ValueError(f"Parameter '{name}' must not contain NUL bytes.")
    if len(raw) > max_len:
        raise ValueError(f"Parameter '{name}' exceeds maximum length ({len(raw)} > {max_len}).")
    cleaned = raw.strip()
    if required and not cleaned:
        raise ValueError(f"Parameter '{name}' must be a non-empty string.")
    return cleaned or default


def _validate_int_arg(raw: Any, default: int, *, min_val: int, max_val: int, name: str) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise ValueError(f"Parameter '{name}' must be an integer, not boolean.")
    return max(min_val, min(max_val, int(raw)))


def _validate_bool_arg(raw: Any, default: bool, *, name: str) -> bool:
    """Validate an optional boolean MCP parameter strictly (reject strings/ints like 'false' or 1)."""
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValueError(f"Parameter '{name}' must be a boolean, got {type(raw).__name__}.")
    return raw


def _validate_optional_bool_arg(raw: Any, *, name: str) -> bool | None:
    """Validate a tri-state optional boolean MCP parameter (None or strict bool)."""
    if raw is None:
        return None
    if not isinstance(raw, bool):
        raise ValueError(f"Parameter '{name}' must be a boolean, got {type(raw).__name__}.")
    return raw


def _filter_harvest_warnings(
    warnings: list[Any],
    note_nodes: list[dict[str, Any]],
    visible_notes: list[dict[str, Any]],
    clearance: SecurityLabel,
) -> list[str]:
    """Strip warnings referencing hidden or non-visible note paths when MLS clearance is enforced."""
    visible_ids = {str(n.get("id") or "") for n in visible_notes}
    visible_rels: set[str] = set()
    hidden_rels: set[str] = set()
    for n in note_nodes:
        rel = str((n.get("metadata") or {}).get("relative_path") or "").strip().lower()
        if not rel:
            continue
        if str(n.get("id") or "") in visible_ids:
            visible_rels.add(rel)
        else:
            hidden_rels.add(rel)

    filtered: list[str] = []
    restrict_unknown = clearance.rank < 100
    for raw_w in warnings or []:
        w = str(raw_w)
        w_low = w.lower()
        # Omit any warning that mentions a classified note's relative path above caller clearance.
        if any(hr in w_low for hr in hidden_rels):
            continue
        if restrict_unknown:
            prefix, sep, _rest = w.partition(": ")
            norm_prefix = prefix.strip().lower()
            # Drop note-prefixed or refused-path warnings referencing paths not proven visible at caller clearance.
            if sep and norm_prefix.endswith(".md") and norm_prefix not in visible_rels:
                continue
            if w_low.startswith("refused ") and sep:
                continue
        filtered.append(w)
    return filtered


def _validate_harvest_output_path(raw: Any) -> Path:
    """Validate optional JSON export path strictly inside <OMNIBUS_HOME>/exports/ without symlink/junction/UNC escapes."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Harvest output path must be a non-empty path string.")
    text = raw.strip()
    reject_unc_or_device_path(text)
    out_path = Path(text)
    if out_path.suffix.lower() != ".json":
        raise ValueError("Harvest output path must end with '.json'.")
    if out_path.name.lower() in _PROTECTED_OMNIBUS_FILENAMES:
        raise ValueError(f"Refused overwriting protected Omnibus state file: '{out_path.name}'.")

    exports_root = omnibus_home() / "exports"
    reject_unc_or_device_path(exports_root)
    if _has_symlink_component(exports_root):
        raise ValueError(f"Refused symlink or junction in exports directory: '{exports_root}'.")
    candidate = out_path if out_path.is_absolute() else (exports_root / out_path)
    if _has_symlink_component(candidate):
        raise ValueError(f"Refused symlink or junction in harvest output path: '{candidate}'.")

    resolved_exports = exports_root.resolve(strict=False)
    resolved_candidate = candidate.resolve(strict=False)
    # Confine MCP harvest exports strictly inside <OMNIBUS_HOME>/exports/ so config/tier/arbitrary files cannot be overwritten.
    if resolved_candidate == resolved_exports or not resolved_candidate.is_relative_to(resolved_exports):
        raise ValueError(
            f"Harvest output path must reside inside '{resolved_exports}' (refused '{resolved_candidate}')."
        )
    assert_external_kg_write_target(resolved_candidate)
    return resolved_candidate


def _parse_json_object(raw_bytes: bytes, framing: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise MCPProtocolError(f"Parse error: {exc}", code=-32700, framing=framing, fatal=False) from exc
    if not isinstance(parsed, dict):
        raise MCPProtocolError(
            "Invalid Request: JSON-RPC message must be a JSON object.",
            code=-32600,
            framing=framing,
            fatal=False,
        )
    return parsed


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        part = stream.read(remaining)
        if not part:
            break
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _read_message(stream: BinaryIO, *, max_bytes: int = MAX_MCP_MESSAGE_BYTES) -> tuple[dict[str, Any] | None, str]:
    """Read either a newline-delimited or Content-Length framed JSON-RPC message with strict size caps."""
    while True:
        first = stream.readline(max_bytes + 1)
        if not first:
            return None, "jsonl"
        if len(first) > max_bytes:
            raise MCPProtocolError(
                f"Invalid Request: line exceeds maximum size ({max_bytes} bytes).",
                code=-32600,
                framing="jsonl",
                fatal=True,
            )
        stripped = first.strip()
        if not stripped:
            continue
        if stripped.startswith((b"{", b"[")):
            return _parse_json_object(stripped, "jsonl"), "jsonl"
        # Content-Length header framing.
        if len(first) > MAX_MCP_HEADER_LINE_BYTES:
            raise MCPProtocolError(
                "Invalid Request: MCP header line exceeds maximum length.",
                code=-32600,
                framing="lsp",
                fatal=True,
            )
        headers: dict[str, str] = {}
        line = first
        header_count = 0
        while line and line.strip():
            header_count += 1
            if header_count > MAX_MCP_HEADERS:
                raise MCPProtocolError("Invalid Request: too many MCP headers.", code=-32600, framing="lsp", fatal=True)
            decoded = line.decode("ascii", errors="replace")
            if ":" not in decoded:
                raise MCPProtocolError(
                    "Parse error: malformed MCP message framing.",
                    code=-32700,
                    framing="lsp",
                    fatal=True,
                )
            k, v = decoded.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            # Reject duplicate conflicting Content-Length headers to prevent framing desync/smuggling.
            if key == "content-length" and "content-length" in headers and headers["content-length"] != val:
                raise MCPProtocolError(
                    "Invalid Request: conflicting duplicate Content-Length headers.",
                    code=-32600,
                    framing="lsp",
                    fatal=True,
                )
            headers[key] = val
            line = stream.readline(MAX_MCP_HEADER_LINE_BYTES + 1)
            if len(line) > MAX_MCP_HEADER_LINE_BYTES:
                raise MCPProtocolError(
                    "Invalid Request: MCP header line exceeds maximum length.",
                    code=-32600,
                    framing="lsp",
                    fatal=True,
                )
        raw_len = headers.get("content-length")
        if raw_len is None or not raw_len.isdigit():
            raise MCPProtocolError(
                "Invalid Request: missing or non-numeric Content-Length header.",
                code=-32600,
                framing="lsp",
                fatal=True,
            )
        length = int(raw_len)
        if length <= 0 or length > max_bytes:
            raise MCPProtocolError(
                f"Invalid Request: Content-Length {length} out of bounds (1..{max_bytes}).",
                code=-32600,
                framing="lsp",
                fatal=True,
            )
        body = _read_exact(stream, length)
        if not body:
            return None, "lsp"
        if len(body) < length:
            raise MCPProtocolError(
                "Parse error: truncated Content-Length message body.",
                code=-32700,
                framing="lsp",
                fatal=True,
            )
        return _parse_json_object(body, "lsp"), "lsp"


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()
