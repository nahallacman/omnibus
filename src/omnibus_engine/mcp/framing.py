# SPDX-License-Identifier: Apache-2.0
"""Bounded stdio JSON-RPC framing and input validation helpers for the Omnibus MCP server."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, BinaryIO
from urllib.parse import urlparse

from omnibus_engine.harvesters.obsidian import is_reserved_device_name
from omnibus_engine.platform.tier_storage import assert_external_kg_write_target
from omnibus_engine.security.mls_lattice import is_forbidden_ssrf_ip

MAX_MCP_MESSAGE_BYTES = 4 * 1024 * 1024
MAX_MCP_HEADER_LINE_BYTES = 8192
MAX_MCP_HEADERS = 64
_UNSAFE_URL_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f()\[\]<>\"'`]")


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
    text = str(raw).strip()
    if _UNSAFE_URL_CHARS_RE.search(text):
        raise ValueError("Invalid opscryer_url: contains forbidden whitespace, control, or markup characters.")
    parsed = urlparse(text)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid opscryer_url: only http:// and https:// URLs with a host are permitted.")
    # Reject embedded userinfo, query strings, or fragments on a cockpit base URL.
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Invalid opscryer_url: base URL must not contain credentials, query, or fragment.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or is_forbidden_ssrf_ip(host):
        raise ValueError(f"Invalid opscryer_url: host '{host}' is blocked by SSRF policy.")
    return text


def _validate_int_arg(raw: Any, default: int, *, min_val: int, max_val: int, name: str) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise ValueError(f"Parameter '{name}' must be an integer, not boolean.")
    return max(min_val, min(max_val, int(raw)))


def _validate_harvest_output_path(raw: Any) -> Path:
    """Validate optional JSON export path for obsidian harvest against path/symlink/repo escapes."""
    text = str(raw or "").strip()
    if not text or "\x00" in text:
        raise ValueError("Harvest output path must be a non-empty path without NUL bytes.")
    out_path = Path(text)
    if is_reserved_device_name(out_path.name):
        raise ValueError(f"Refused reserved device output path: '{out_path.name}'.")
    if out_path.suffix.lower() != ".json":
        raise ValueError("Harvest output path must end with '.json'.")
    assert_external_kg_write_target(out_path)
    return out_path


def _parse_json_object(raw_bytes: bytes, framing: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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
                    framing="jsonl",
                    fatal=False,
                )
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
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
