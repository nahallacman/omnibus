# SPDX-License-Identifier: Apache-2.0
"""Per-user local key store and encrypted secret files under ``OMNIBUS_HOME``."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Dict, Optional, Union

from omnibus_engine.platform.adapter import get_platform_adapter
from omnibus_engine.platform.crypto import AESGCM, InvalidTag

OMNIBUS_HOME_ENV = "OMNIBUS_HOME"
LOCAL_KEY_ENV = "OMNIBUS_LOCAL_CACHE_KEY"
KEY_FILE = "local.key"


class OmnibusHomeSecurityError(ValueError):
    """Raised when ``OMNIBUS_HOME`` or a keystore path violates filesystem trust invariants."""


def _has_git_marker(directory: Path) -> bool:
    try:
        os.lstat(directory / ".git")
        return True
    except OSError:
        return False


def validate_omnibus_home_path(path: Union[Path, str], *, check_git_repo: bool = True) -> Path:
    """Validate ``OMNIBUS_HOME`` against traversal, symlink, git-repo, ownership, and mode attacks."""
    try:
        raw_str = os.fspath(path)
    except TypeError as exc:
        raise OmnibusHomeSecurityError(f"Invalid OMNIBUS_HOME path type: {type(path).__name__}") from exc

    if not isinstance(raw_str, str) or not raw_str.strip() or "\x00" in raw_str:
        raise OmnibusHomeSecurityError("OMNIBUS_HOME path must be a non-empty string without null bytes")

    raw_segments = [seg for seg in raw_str.replace("\\", "/").split("/") if seg]
    if ".." in raw_segments or "." in raw_segments:
        raise OmnibusHomeSecurityError(f"OMNIBUS_HOME path must not contain relative traversal segments: {raw_str!r}")

    candidate = Path(raw_str)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise OmnibusHomeSecurityError(f"OMNIBUS_HOME path must be absolute without '..': {raw_str!r}")

    cur = candidate
    while True:
        is_root = cur.parent == cur
        if not is_root:
            try:
                comp_st = os.lstat(cur)
            except FileNotFoundError:
                comp_st = None
            except OSError as exc:
                raise OmnibusHomeSecurityError(f"Cannot inspect OMNIBUS_HOME component '{cur}': {exc}") from exc
            if comp_st is not None:
                is_trusted_root = stat.S_ISLNK(comp_st.st_mode) and get_platform_adapter().is_trusted_os_root_symlink(cur)
                if stat.S_ISLNK(comp_st.st_mode) and not is_trusted_root:
                    raise OmnibusHomeSecurityError(f"OMNIBUS_HOME path component '{cur}' must not be a symlink")
                if cur != candidate and not stat.S_ISDIR(comp_st.st_mode) and not is_trusted_root:
                    raise OmnibusHomeSecurityError(f"OMNIBUS_HOME ancestor '{cur}' is not a directory")
        if check_git_repo and _has_git_marker(cur):
            raise OmnibusHomeSecurityError(f"OMNIBUS_HOME path '{candidate}' must not reside inside a git repository ('{cur}')")
        if is_root:
            break
        cur = cur.parent

    try:
        target_st = os.lstat(candidate)
    except FileNotFoundError:
        target_st = None
    except OSError as exc:
        raise OmnibusHomeSecurityError(f"Cannot inspect OMNIBUS_HOME '{candidate}': {exc}") from exc

    if target_st is not None:
        if stat.S_ISLNK(target_st.st_mode) or not stat.S_ISDIR(target_st.st_mode):
            raise OmnibusHomeSecurityError(f"OMNIBUS_HOME '{candidate}' must be a regular directory")
        get_platform_adapter().validate_owned_stat(
            candidate,
            target_st,
            forbidden_mode_mask=0o022,
            error_cls=OmnibusHomeSecurityError,
            label="OMNIBUS_HOME",
        )
    return candidate


def omnibus_home() -> Path:
    raw_env = os.environ.get(OMNIBUS_HOME_ENV)
    if raw_env is not None and "\x00" in raw_env:
        raise OmnibusHomeSecurityError("OMNIBUS_HOME must not contain null bytes")
    raw = (raw_env or "").strip()
    if raw:
        return validate_omnibus_home_path(raw, check_git_repo=True)
    return validate_omnibus_home_path(Path.home() / ".omnibus", check_git_repo=False)


def ensure_private_dir(path: Path) -> Path:
    adapter = get_platform_adapter()
    validated = validate_omnibus_home_path(path, check_git_repo=False)
    missing: list[Path] = []
    cur = validated
    while cur.parent != cur and not cur.exists():
        if cur.is_symlink() and not adapter.is_trusted_os_root_symlink(cur):
            raise OmnibusHomeSecurityError(f"Refusing to traverse symlink directory '{cur}'")
        missing.append(cur)
        cur = cur.parent
    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        st = os.lstat(directory)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise OmnibusHomeSecurityError(f"Directory component '{directory}' is not a safe directory")
        adapter.validate_owned_stat(directory, st, forbidden_mode_mask=0, error_cls=OmnibusHomeSecurityError, label="Directory")
        adapter.chmod_if_supported(directory, 0o700)

    final_st = os.lstat(validated)
    if stat.S_ISLNK(final_st.st_mode) or not stat.S_ISDIR(final_st.st_mode):
        raise OmnibusHomeSecurityError(f"Path '{validated}' is not a safe directory")
    adapter.validate_owned_stat(validated, final_st, forbidden_mode_mask=0, error_cls=OmnibusHomeSecurityError, label="Directory")
    adapter.chmod_if_supported(validated, 0o700)
    return validated


def write_private_bytes(path: Path, data: bytes) -> None:
    """Atomically write a 0600 private file without following symlinks."""
    ensure_private_dir(path.parent)
    try:
        existing_st = os.lstat(path)
    except FileNotFoundError:
        existing_st = None
    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode):
            raise OmnibusHomeSecurityError(f"Refusing to overwrite symlink or non-regular file '{path}'")

    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    adapter = get_platform_adapter()
    try:
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        adapter.chmod_if_supported(tmp, 0o600)
        adapter.replace_file_atomic(tmp, path)
        post_st = os.lstat(path)
        if stat.S_ISLNK(post_st.st_mode) or not stat.S_ISREG(post_st.st_mode):
            raise OmnibusHomeSecurityError(f"Private file '{path}' mutated unexpectedly after replace")
        adapter.chmod_if_supported(path, 0o600)
    except Exception:
        try:
            os.lstat(tmp)
            tmp.unlink()
        except OSError:
            pass
        raise


_write_private = write_private_bytes


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _Blob()
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.POINTER(_Blob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise OSError("DPAPI operation failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _wrap_key(raw: bytes) -> Dict[str, Any]:
    return get_platform_adapter().wrap_local_key(raw, _dpapi)


def _unwrap_key(doc: Dict[str, Any]) -> bytes:
    scheme = doc.get("scheme")
    if scheme == "dpapi-v1":
        return _dpapi(base64.b64decode(str(doc["data"])), False)
    if scheme == "file-0600-v1":
        return bytes.fromhex(str(doc["data"]))
    raise ValueError(f"Unsupported local key scheme '{scheme}'")


def _read_private_text(path: Path) -> Optional[str]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise OmnibusHomeSecurityError(f"Cannot inspect private file '{path}': {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise OmnibusHomeSecurityError(f"Refusing to read symlink or non-regular private file '{path}'")
    get_platform_adapter().validate_owned_stat(
        path, st, forbidden_mode_mask=0o077, error_cls=OmnibusHomeSecurityError, label="Private file"
    )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise OmnibusHomeSecurityError(f"Refusing to open private file '{path}': {exc}") from exc
    with os.fdopen(fd, "rb") as handle:
        return handle.read().decode("utf-8")


def _resolve_validated_home(home: Optional[Path]) -> Path:
    return validate_omnibus_home_path(home, check_git_repo=False) if home is not None else omnibus_home()


def load_local_key(home: Optional[Path] = None, create: bool = False) -> Optional[bytes]:
    """Return the local master key (env override first), optionally creating it."""
    env_hex = os.environ.get(LOCAL_KEY_ENV, "").strip()
    if env_hex:
        key = bytes.fromhex(env_hex)
        if len(key) < 32:
            raise ValueError(f"{LOCAL_KEY_ENV} must be at least 32 bytes (64 hex chars)")
        return key
    target_home = _resolve_validated_home(home)
    path = target_home / KEY_FILE
    raw_text = _read_private_text(path)
    if raw_text is not None:
        doc = json.loads(raw_text)
        if not isinstance(doc, dict):
            raise ValueError(f"Corrupt local key object at '{path}'")
        return _unwrap_key(doc)
    if not create:
        return None
    key = secrets.token_bytes(32)
    write_private_bytes(path, (json.dumps(_wrap_key(key)) + "\n").encode("utf-8"))
    return key


def key_source(home: Optional[Path] = None) -> str:
    if os.environ.get(LOCAL_KEY_ENV, "").strip():
        return "env"
    raw_text = _read_private_text(_resolve_validated_home(home) / KEY_FILE)
    if raw_text is None:
        return "missing"
    try:
        parsed = json.loads(raw_text)
        return str(parsed.get("scheme") or "corrupt") if isinstance(parsed, dict) else "corrupt"
    except (ValueError, UnicodeDecodeError):
        return "corrupt"


def save_secret_json(path: Path, payload: Dict[str, Any], key: bytes, purpose: str) -> None:
    nonce = secrets.token_bytes(12)
    aad = f"omnibus-secret/v1|{purpose}".encode("utf-8")
    ct = AESGCM(key[:32]).encrypt(nonce, json.dumps(payload).encode("utf-8"), aad)
    doc = {"schema": "omnibus-secret/v1", "purpose": purpose, "nonce": nonce.hex(), "ct": ct.hex()}
    write_private_bytes(path, (json.dumps(doc) + "\n").encode("utf-8"))


def load_secret_json(path: Path, key: bytes, purpose: str) -> Optional[Dict[str, Any]]:
    validate_omnibus_home_path(path.parent, check_git_repo=False)
    raw_text = _read_private_text(path)
    if raw_text is None:
        return None
    try:
        doc = json.loads(raw_text)
        if not isinstance(doc, dict):
            return None
        aad = f"omnibus-secret/v1|{purpose}".encode("utf-8")
        pt = AESGCM(key[:32]).decrypt(bytes.fromhex(str(doc["nonce"])), bytes.fromhex(str(doc["ct"])), aad)
        data = json.loads(pt.decode("utf-8"))
    except (InvalidTag, KeyError, ValueError, TypeError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None
