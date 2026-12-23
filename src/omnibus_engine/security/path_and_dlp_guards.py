# SPDX-License-Identifier: Apache-2.0
"""Shared filesystem path, NTFS junction, untrusted text, and unified DLP redaction guards."""

from __future__ import annotations

import os
from pathlib import Path
import re
import secrets
from typing import Any
import unicodedata

WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset({
    "CON",
    "CONIN$",
    "CONOUT$",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    "COM\u00b9",
    "COM\u00b2",
    "COM\u00b3",
    *(f"LPT{i}" for i in range(1, 10)),
    "LPT\u00b9",
    "LPT\u00b2",
    "LPT\u00b3",
})

_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_PATH_SPLIT_RE = re.compile(r"[/\\]+")
_WIN_DRIVE_PART_RE = re.compile(r"^[A-Za-z]:$")
_INVISIBLE_SMUGGLE_CHARS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"})
_WHITESPACE_RE = re.compile(r"[\t\r\n]+|\s{2,}")
_FRAMING_NONCE_RE = re.compile(r"^[0-9a-fA-F]{8,32}\Z", re.ASCII)

# Reject whitespace, control bytes, Markdown/HTML link delimiters, and backslashes in URLs.
UNSAFE_URL_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f()\[\]<>\"'`\\]")

# Terminated and unterminated PEM/PGP private key blocks (consuming indented or unindented base64 lines even without END).
_PEM_TERMINATED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_UNTERMINATED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:[ \t]+[A-Za-z0-9+/=]{12,})*"
    r"(?:[ \t]*\r?\n(?:"
    r"[ \t]*(?:Version|Comment|Proc-Type|DEK-Info|Hash|Charset|MessageID):[ \t]*[^\r\n]+|"
    r"[ \t]*[A-Za-z0-9+/=]{16,}[ \t]*(?=\r?\n|$)|"
    r"[ \t]*(?=[A-Za-z0-9+/=]*[+/=])[A-Za-z0-9+/=]{4,}[ \t]*(?=\r?\n|$)|"
    r"[ \t]*(?=\r?\n|$)"
    r"))*",
    re.MULTILINE,
)

# All-scheme URI credentials including empty usernames and passwords containing '/' or '@' up to final authority '@'.
URI_CREDENTIAL_RE = re.compile(
    r"([a-z][a-z0-9+.\-]*://)[^\s@/?#\"'<>()]*:[^\s?#\"'<>]+@(?=[A-Za-z0-9.\-\[:])",
    re.IGNORECASE,
)

_UNIFIED_DLP_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("pem_private_key", _PEM_TERMINATED_RE, "[REDACTED_PRIVATE_KEY]"),
    ("pem_unterminated_private_key", _PEM_UNTERMINATED_RE, "[REDACTED_PRIVATE_KEY]"),
    ("uri_credentials", URI_CREDENTIAL_RE, r"\1"),
    ("auth_header_bearer", re.compile(r"(?i)(authorization\s*:\s*bearer\s+)(?!\[REDACTED|<REDACTED>)[^\s\"']+"), r"\1[REDACTED_TOKEN]"),
    ("auth_header_token", re.compile(r"(?i)(authorization\s*:\s*token\s+)(?!\[REDACTED|<REDACTED>)[^\s\"']+"), r"\1[REDACTED_TOKEN]"),
    ("auth_header_basic", re.compile(r"(?i)(authorization\s*:\s*basic\s+)(?!\[REDACTED|<REDACTED>)[^\s\"']+"), r"\1[REDACTED_TOKEN]"),
    ("priv_token_hdr", re.compile(r"(?i)(PRIVATE-TOKEN\s*:\s*)(?!\[REDACTED|<REDACTED>)[^\s\"']+"), r"\1[REDACTED_TOKEN]"),
    ("x_api_key_header", re.compile(r"(?i)(X-API-Key\s*:\s*)(?!\[REDACTED|<REDACTED>)[^\s\"']+"), r"\1[REDACTED_KEY]"),
    (
        "url_query_secret",
        re.compile(r"(?i)([?&](?:private_token|access_token|api_key|token|secret)=)(?!\[REDACTED|<REDACTED>)([^&\s#\"'<>)\]]+)"),
        r"\1[REDACTED_TOKEN]",
    ),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_JWT]"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED_KEY]"),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        "aws_secret_access_key",
        re.compile(r"(?i)(\baws_secret_access_key['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED|<REDACTED>)[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
        r"\1[REDACTED_AWS_KEY]",
    ),
    (
        "gitlab_token",
        re.compile(r"\b(?:gl(?:pat|rt|dt|cbt|ptt|ft|oas|soat)-[A-Za-z0-9_.\-]{8,}|GR1348941[A-Za-z0-9_\-]{8,})\b"),
        "[REDACTED_TOKEN]",
    ),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{16,})\b"), "[REDACTED_TOKEN]"),
    ("sk_api_key", re.compile(r"\bsk(?:_live_|_test_|-(?:proj-|ant-)?)[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_KEY]"),
    ("stripe_restricted_key", re.compile(r"\brk_(?:live|test)_[A-Za-z0-9_\-]{3,}\b"), "[REDACTED_KEY]"),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{16,}\b"), "[REDACTED_TOKEN]"),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_TOKEN]"),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{16,}\b"), "[REDACTED_TOKEN]"),
    ("vault_token", re.compile(r"\bhvs\.[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_TOKEN]"),
    ("slack_token", re.compile(r"\bxox(?:[baprs]-[0-9A-Za-z\-]{10,}|e(?:\.xox[a-z])?-[0-9A-Za-z\-]{4,})\b"), "[REDACTED_TOKEN]"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{12,}"), "Bearer [REDACTED_TOKEN]"),
    (
        "kv_secret",
        re.compile(
            r"(?i)((?:^|[\s,;{\"'])(?:db_)?(?:password|passwd|client_secret|api[_-]?key|access[_-]?key|secret[_-]?key|accountkey)['\"]?\s*[:=]\s*['\"]?)"
            r"(?!\[REDACTED|<REDACTED>|vault://|secret-ref://|k8s-secret://|env://)([^\s'\",;}{]{4,})"
        ),
        r"\1[REDACTED_TOKEN]",
    ),
)


def is_reserved_device_name(name: str) -> bool:
    """Return True if ``name`` matches a Windows reserved device name (including CONIN$/CONOUT$/superscript/drive-relative)."""
    base = str(name or "").strip()
    if not base:
        return False
    # Strip optional drive-relative prefix (e.g. 'C:NUL' -> 'NUL') before splitting NTFS ADS ':stream'.
    if len(base) >= 3 and base[0].isalpha() and base[1] == ":":
        base = base[2:].strip()
        if not base:
            return False
    stem = base.split(":", 1)[0].split(".", 1)[0].rstrip(" .").upper()
    return stem in WINDOWS_RESERVED_DEVICE_NAMES


def reject_unc_or_device_path(raw: str | Path) -> None:
    """Reject UNC shares, Windows device namespaces, NUL bytes, and reserved device components before OS calls."""
    text = str(raw if raw is not None else "")
    if "\x00" in text:
        raise ValueError("Path cannot contain NUL bytes.")
    stripped = text.lstrip()
    # Reject UNC paths (\\server\share, //server/share) and Windows device namespaces (\\?\, \\.\).
    if text.startswith(("\\\\", "//", "/\\", "\\/")) or stripped.startswith(("\\\\", "//", "/\\", "\\/")):
        raise ValueError("Refused UNC or Windows device namespace path.")
    for part in _PATH_SPLIT_RE.split(text):
        # Skip empty splits and single-letter Windows drive prefixes like 'C:'.
        if not part or _WIN_DRIVE_PART_RE.fullmatch(part):
            continue
        if is_reserved_device_name(part):
            raise ValueError(f"Refused reserved Windows device path component: '{part}'.")


def is_junction_path_compat(path: Path) -> bool:
    """Return True if ``path`` is an OS directory junction (Python 3.11+ safe without OS branching)."""
    fn = getattr(path, "is_junction", None)
    if callable(fn):
        try:
            if fn():
                return True
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return bool(getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT)


def _is_forbidden_invisible_char(ch: str, *, preserve_newlines: bool = False) -> bool:
    code = ord(ch)
    if preserve_newlines and ch in ("\n", "\t"):
        return False
    # Strip C1 controls (U+0080..U+009F), Unicode Tags (U+E0000..U+E007F), zero-width, and Cf/Cc/Co categories.
    if (
        0x80 <= code <= 0x9F
        or 0xE0000 <= code <= 0xE007F
        or ch in _INVISIBLE_SMUGGLE_CHARS
        or unicodedata.category(ch) in {"Cf", "Cc", "Co"}
    ):
        return True
    return False


def sanitize_untrusted_text(text: Any, *, max_len: int = 160, preserve_newlines: bool = False) -> str:
    """Strip invisible/bidi/tag/control/private-use chars, collapse whitespace (unless preserve_newlines), and cap length."""
    raw = str(text if text is not None else "")
    if preserve_newlines:
        lf_text = raw.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = "".join(ch for ch in lf_text if not _is_forbidden_invisible_char(ch, preserve_newlines=True))
        if max_len > 0 and len(cleaned) > max_len:
            return cleaned[:max_len]
        return cleaned
    collapsed = _WHITESPACE_RE.sub(" ", raw)
    cleaned = "".join(ch for ch in collapsed if not _is_forbidden_invisible_char(ch, preserve_newlines=False))
    normalized = " ".join(cleaned.split()).strip()
    if max_len > 0 and len(normalized) > max_len:
        return normalized[:max_len].rstrip()
    return normalized


def redact_sensitive_text(text: Any) -> tuple[str, int]:
    """Scrub private keys, URI credentials, JWTs, API keys, KV secrets, and auth headers; return ``(cleaned, count)``."""
    cleaned = str(text if text is not None else "")
    total_hits = 0
    for _rule_name, pattern, replacement in _UNIFIED_DLP_RULES:
        cleaned, count = pattern.subn(replacement, cleaned)
        total_hits += count
    return cleaned, total_hits


def scan_sensitive_text_rules(text: Any) -> list[str]:
    """Return matching unified DLP rule names detected in ``text`` without modifying it."""
    sample = str(text if text is not None else "")
    return [rule_name for rule_name, pattern, _rep in _UNIFIED_DLP_RULES if pattern.search(sample)]


def frame_untrusted_excerpt(text: Any, *, nonce: str | None = None) -> str:
    """Strip invisible smuggling chars, escape all angle brackets, and frame untrusted content with a per-call nonce."""
    if nonce is None:
        tok = secrets.token_hex(6)
    else:
        if not isinstance(nonce, str) or not _FRAMING_NONCE_RE.fullmatch(nonce):
            raise ValueError("Untrusted content framing nonce must be 8..32 hexadecimal characters.")
        tok = nonce
    cleaned = sanitize_untrusted_text(text, max_len=0, preserve_newlines=True)
    escaped = (
        cleaned.replace("\uff1c", "<")
        .replace("\uff1e", ">")
        .replace("\ufe64", "<")
        .replace("\ufe65", ">")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return f'<untrusted-content nonce="{tok}">\n{escaped}\n</untrusted-content nonce="{tok}">'


def exceeds_yaml_nesting_depth(raw_yaml: str, *, max_depth: int = 32) -> bool:
    """Return True if YAML flow brackets/braces or block indentation exceed ``max_depth``."""
    flow_depth = 0
    for ch in raw_yaml:
        if ch in "[{":
            flow_depth += 1
            if flow_depth > max_depth:
                return True
        elif ch in "]}":
            flow_depth = max(0, flow_depth - 1)
    # Also guard monotonic block-style nesting via an indentation level stack.
    indent_stack: list[int] = [0]
    for line in raw_yaml.splitlines():
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(stripped)
        while len(indent_stack) > 1 and indent < indent_stack[-1]:
            indent_stack.pop()
        if indent > indent_stack[-1]:
            indent_stack.append(indent)
            if len(indent_stack) - 1 > max_depth:
                return True
    return False


__all__ = [
    "UNSAFE_URL_CHARS_RE",
    "URI_CREDENTIAL_RE",
    "WINDOWS_RESERVED_DEVICE_NAMES",
    "exceeds_yaml_nesting_depth",
    "frame_untrusted_excerpt",
    "is_junction_path_compat",
    "is_reserved_device_name",
    "redact_sensitive_text",
    "reject_unc_or_device_path",
    "sanitize_untrusted_text",
    "scan_sensitive_text_rules",
]
