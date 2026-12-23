# SPDX-License-Identifier: Apache-2.0
"""Centralized OOP platform adapter isolating POSIX vs. Windows OS differences.

This module is the ONLY production module under ``src/omnibus_engine/`` permitted
to inspect ``os.name`` or ``sys.platform``. Every OS-specific behavior is
encapsulated polymorphically behind :class:`PlatformAdapter`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt
except ImportError:  # pragma: no cover - POSIX hosts
    _msvcrt = None  # type: ignore[assignment]


PLATFORM_OVERRIDE_ENV = "OMNIBUS_PLATFORM"
_THREAD_ADAPTER_STATE = threading.local()
_UNSET = object()


def _normalize_family_name(raw: str) -> str:
    cleaned = str(raw or "").strip().lower()
    if cleaned in {"posix", "linux", "darwin", "unix"}:
        return "posix"
    if cleaned in {"windows", "nt", "win32"}:
        return "windows"
    raise ValueError(f"Unsupported platform family: {raw!r}")


class PlatformAdapter(ABC):
    """Abstract OS adapter defining polymorphic platform-specific capabilities."""

    @property
    @abstractmethod
    def family(self) -> str:
        """Canonical platform family identifier (``'posix'`` or ``'windows'``)."""

    @property
    def platform_name(self) -> str:
        """Alias for ``family``."""
        return self.family

    def file_identity(self, path: Path) -> Tuple[int, int]:
        """Return OS device/inode pair uniquely identifying a file or directory."""
        st = os.stat(path)
        return (int(st.st_dev), int(st.st_ino))

    def pid_exists(self, pid: int) -> bool:
        """Return True iff ``pid`` refers to a live OS process."""
        if int(pid) <= 0:
            return False
        try:
            os.kill(int(pid), 0)
            return True
        except PermissionError:
            return True
        except OSError:
            return False

    def is_trusted_os_root_symlink(self, path: Path) -> bool:
        """Return True only for immutable root-owned OS compatibility symlinks."""
        return False

    @abstractmethod
    def chmod_if_supported(self, path: Union[Path, str], mode: int) -> None: ...

    @abstractmethod
    def write_exclusive_text(self, path: Path, text: str, *, mode: Optional[int] = None) -> None: ...

    @abstractmethod
    def append_private_line(self, path: Path, line: str, *, dir_mode: int = 0o700, file_mode: int = 0o600) -> None: ...

    @abstractmethod
    def validate_owned_stat(
        self, path: Path, st: os.stat_result, *, forbidden_mode_mask: int = 0o077,
        error_cls: type[Exception] = PermissionError, label: str = "path", require_uid: bool = True,
    ) -> None: ...

    @abstractmethod
    def is_stat_owned_and_safe(self, st: os.stat_result, *, forbidden_mode_mask: int = 0o022) -> bool: ...

    @abstractmethod
    def open_lock_fd(self, lock_file: Path, *, fcntl_mod: Any = _UNSET, msvcrt_mod: Any = _UNSET) -> Tuple[Optional[int], str]: ...

    @abstractmethod
    def unlock_and_close_lock_fd(self, fd: Optional[int], locked_mode: str, *, fcntl_mod: Any = _UNSET, msvcrt_mod: Any = _UNSET) -> None: ...

    @contextmanager
    def acquire_file_lock(self, lock_file: Path, *, fcntl_mod: Any = _UNSET, msvcrt_mod: Any = _UNSET) -> Iterator[Path]:
        """Acquire and release an exclusive OS file lock on ``lock_file``."""
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        fd, locked_mode = self.open_lock_fd(lock_file, fcntl_mod=fcntl_mod, msvcrt_mod=msvcrt_mod)
        try:
            yield lock_file
        finally:
            self.unlock_and_close_lock_fd(fd, locked_mode, fcntl_mod=fcntl_mod, msvcrt_mod=msvcrt_mod)

    @abstractmethod
    def replace_file_atomic(self, src: Path, dst: Path) -> None: ...

    @abstractmethod
    def default_user_runtime_dir(self, app_dirname: str, *, env: Optional[Mapping[str, str]] = None) -> Path: ...

    @abstractmethod
    def normalize_git_path(self, raw: str, *, use_cygpath: bool = False) -> str: ...

    @abstractmethod
    def split_command_argv(
        self, cmd_str: Union[str, bytes, Sequence[str]], *, env_path: Optional[str] = None,
        resolve_extensionless: bool = True, fallback_python: bool = False,
    ) -> List[str]: ...

    @abstractmethod
    def find_executable(
        self, name: str, *, search_path: Optional[str] = None, posix_fallbacks: Sequence[str] = (),
        extra_posix_names: Sequence[str] = (), which_fn: Callable[..., Optional[str]] = shutil.which,
    ) -> Optional[str]: ...

    @abstractmethod
    def exec_process(self, binary: str, args: Sequence[str]) -> int: ...

    @abstractmethod
    def executable_link_matches(self, link_path: Path, src: Path) -> bool: ...

    @abstractmethod
    def create_executable_link_or_shim(self, src: Path, link_path: Path, *, allow_existing_file_replace: bool = True) -> str: ...

    @abstractmethod
    def wrap_local_key(self, raw: bytes, dpapi_fn: Callable[[bytes, bool], bytes]) -> Dict[str, Any]: ...


class PosixPlatformAdapter(PlatformAdapter):
    """Platform adapter for POSIX (Linux / macOS / WSL2) hosts."""

    @property
    def family(self) -> str:
        return "posix"

    def is_trusted_os_root_symlink(self, path: Path) -> bool:
        # macOS SIP ships root-owned compatibility symlinks (/var, /tmp, /etc -> private/*).
        if sys.platform != "darwin":
            return False
        raw = os.fspath(path)
        if raw not in {"/var", "/tmp", "/etc"}:
            return False
        try:
            st, target = os.lstat(raw), os.readlink(raw)
        except OSError:
            return False
        return stat.S_ISLNK(st.st_mode) and st.st_uid == 0 and target in {f"private{raw}", f"/private{raw}"}

    def chmod_if_supported(self, path: Union[Path, str], mode: int) -> None:
        os.chmod(path, mode)

    def write_exclusive_text(self, path: Path, text: str, *, mode: Optional[int] = None) -> None:
        if mode is not None:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        else:
            with open(path, "x", encoding="utf-8", newline="\n") as handle:
                handle.write(text)

    def append_private_line(self, path: Path, line: str, *, dir_mode: int = 0o700, file_mode: int = 0o600) -> None:
        if path.parent.is_symlink() or path.is_symlink():
            raise PermissionError(f"Refusing symlink path in append_private_line: '{path}'")
        os.chmod(path.parent, dir_mode)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, file_mode)
        with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
        os.chmod(path, file_mode)

    def validate_owned_stat(
        self,
        path: Path,
        st: os.stat_result,
        *,
        forbidden_mode_mask: int = 0o077,
        error_cls: type[Exception] = PermissionError,
        label: str = "path",
        require_uid: bool = True,
    ) -> None:
        if require_uid and hasattr(os, "getuid"):
            expected_uid = os.getuid()
            if st.st_uid != expected_uid:
                raise error_cls(f"{label} '{path}' is owned by uid {st.st_uid}, expected {expected_uid}")
        if forbidden_mode_mask and (st.st_mode & forbidden_mode_mask) != 0:
            raise error_cls(
                f"{label} '{path}' must not have unsafe permissions (mode {oct(st.st_mode & 0o777)})"
            )

    def is_stat_owned_and_safe(self, st: os.stat_result, *, forbidden_mode_mask: int = 0o022) -> bool:
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        if forbidden_mode_mask and (st.st_mode & forbidden_mode_mask) != 0:
            return False
        return True

    def open_lock_fd(
        self,
        lock_file: Path,
        *,
        fcntl_mod: Any = _UNSET,
        msvcrt_mod: Any = _UNSET,
    ) -> Tuple[Optional[int], str]:
        eff_fcntl = _fcntl if fcntl_mod is _UNSET else fcntl_mod
        if eff_fcntl is not None:
            open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(lock_file, open_flags, 0o600)
            try:
                eff_fcntl.flock(fd, eff_fcntl.LOCK_EX)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            return fd, "fcntl"
        if not lock_file.exists():
            lock_file.touch(exist_ok=True)
        return None, "rlock"

    def unlock_and_close_lock_fd(
        self,
        fd: Optional[int],
        locked_mode: str,
        *,
        fcntl_mod: Any = _UNSET,
        msvcrt_mod: Any = _UNSET,
    ) -> None:
        if fd is None:
            return
        eff_fcntl = _fcntl if fcntl_mod is _UNSET else fcntl_mod
        try:
            if locked_mode == "fcntl" and eff_fcntl is not None:
                eff_fcntl.flock(fd, eff_fcntl.LOCK_UN)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def replace_file_atomic(self, src: Path, dst: Path) -> None:
        os.replace(src, dst)

    def default_user_runtime_dir(self, app_dirname: str, *, env: Optional[Mapping[str, str]] = None) -> Path:
        eff_env = os.environ if env is None else env
        if hasattr(os, "getuid"):
            uid = os.getuid()
            xdg = str(eff_env.get("XDG_RUNTIME_DIR") or "").strip()
            if xdg:
                xdg_path = Path(xdg)
                try:
                    st = os.lstat(xdg_path)
                    # Require non-symlink user-owned 0700 XDG_RUNTIME_DIR before placing runtime state there.
                    if (
                        not stat.S_ISLNK(st.st_mode)
                        and stat.S_ISDIR(st.st_mode)
                        and st.st_uid == uid
                        and (st.st_mode & 0o077) == 0
                    ):
                        return xdg_path / app_dirname
                except OSError:
                    pass
            rt_dir = Path(tempfile.gettempdir()) / f"{app_dirname}-{uid}"
            try:
                os.mkdir(rt_dir, 0o700)
            except FileExistsError:
                pass
            st = os.lstat(rt_dir)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"Runtime dir '{rt_dir}' must not be a symlink or non-directory")
            self.validate_owned_stat(rt_dir, st, forbidden_mode_mask=0o077, label="Runtime dir")
            os.chmod(rt_dir, 0o700)
            return rt_dir
        return Path(tempfile.gettempdir()) / app_dirname

    def normalize_git_path(self, raw: str, *, use_cygpath: bool = False) -> str:
        return raw

    def split_command_argv(
        self,
        cmd_str: Union[str, bytes, Sequence[str]],
        *,
        env_path: Optional[str] = None,
        resolve_extensionless: bool = True,
        fallback_python: bool = False,
    ) -> List[str]:
        if not isinstance(cmd_str, (str, bytes)):
            argv = [str(part) for part in cmd_str]
            if not argv or not argv[0].strip():
                raise ValueError("Command cannot be empty")
            return argv
        text = (cmd_str.decode("utf-8") if isinstance(cmd_str, bytes) else cmd_str).strip()
        if not text:
            raise ValueError("Command cannot be empty")
        argv = shlex.split(text, posix=True)
        if not argv or not argv[0].strip():
            raise ValueError("Command cannot be empty")
        return argv

    def find_executable(
        self,
        name: str,
        *,
        search_path: Optional[str] = None,
        posix_fallbacks: Sequence[str] = (),
        extra_posix_names: Sequence[str] = (),
        which_fn: Callable[..., Optional[str]] = shutil.which,
    ) -> Optional[str]:
        for cand in (name, *extra_posix_names):
            found = which_fn(cand, path=search_path) if (search_path is not None and which_fn is shutil.which) else which_fn(cand)
            if found:
                return found
        for fallback in posix_fallbacks:
            if fallback and Path(fallback).exists():
                return fallback
        return None

    def exec_process(self, binary: str, args: Sequence[str]) -> int:
        os.execv(binary, [binary, *args])
        return 0

    def executable_link_matches(self, link_path: Path, src: Path) -> bool:
        return link_path.exists() and link_path.resolve() == src.resolve()

    def create_executable_link_or_shim(
        self,
        src: Path,
        link_path: Path,
        *,
        allow_existing_file_replace: bool = True,
    ) -> str:
        self.chmod_if_supported(src, src.stat().st_mode | 0o111)
        if link_path.is_symlink() or (allow_existing_file_replace and link_path.exists()):
            link_path.unlink()
        link_path.symlink_to(src)
        return f"linked {link_path} -> {src}"

    def wrap_local_key(self, raw: bytes, dpapi_fn: Callable[[bytes, bool], bytes]) -> Dict[str, Any]:
        return {"scheme": "file-0600-v1", "data": raw.hex()}


class WindowsPlatformAdapter(PlatformAdapter):
    """Platform adapter for native Windows hosts (including MSYS2/Cygwin Git environments)."""

    @property
    def family(self) -> str:
        return "windows"

    def chmod_if_supported(self, path: Union[Path, str], mode: int) -> None:
        return None

    def write_exclusive_text(self, path: Path, text: str, *, mode: Optional[int] = None) -> None:
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def append_private_line(
        self,
        path: Path,
        line: str,
        *,
        dir_mode: int = 0o700,
        file_mode: int = 0o600,
    ) -> None:
        with open(path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)

    def validate_owned_stat(
        self,
        path: Path,
        st: os.stat_result,
        *,
        forbidden_mode_mask: int = 0o077,
        error_cls: type[Exception] = PermissionError,
        label: str = "path",
        require_uid: bool = True,
    ) -> None:
        return None

    def is_stat_owned_and_safe(self, st: os.stat_result, *, forbidden_mode_mask: int = 0o022) -> bool:
        return True

    def open_lock_fd(
        self,
        lock_file: Path,
        *,
        fcntl_mod: Any = _UNSET,
        msvcrt_mod: Any = _UNSET,
    ) -> Tuple[Optional[int], str]:
        eff_msvcrt = _msvcrt if msvcrt_mod is _UNSET else msvcrt_mod
        if eff_msvcrt is not None:
            fd = os.open(lock_file, os.O_CREAT | os.O_RDWR)
            try:
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"0")
                deadline = time.monotonic() + 30.0
                while True:
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        eff_msvcrt.locking(fd, eff_msvcrt.LK_LOCK, 1)
                        return fd, "msvcrt"
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.02)
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
        if not lock_file.exists():
            lock_file.touch(exist_ok=True)
        return None, "rlock"

    def unlock_and_close_lock_fd(
        self,
        fd: Optional[int],
        locked_mode: str,
        *,
        fcntl_mod: Any = _UNSET,
        msvcrt_mod: Any = _UNSET,
    ) -> None:
        if fd is None:
            return
        eff_msvcrt = _msvcrt if msvcrt_mod is _UNSET else msvcrt_mod
        try:
            if locked_mode == "msvcrt" and eff_msvcrt is not None:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    eff_msvcrt.locking(fd, eff_msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def replace_file_atomic(self, src: Path, dst: Path) -> None:
        for attempt in range(25):
            try:
                os.replace(src, dst)
                return
            except PermissionError:
                if attempt >= 24:
                    raise
                time.sleep(0.01 * (attempt + 1))

    def default_user_runtime_dir(
        self,
        app_dirname: str,
        *,
        env: Optional[Mapping[str, str]] = None,
    ) -> Path:
        return Path(tempfile.gettempdir()) / app_dirname

    def normalize_git_path(self, raw: str, *, use_cygpath: bool = False) -> str:
        if not raw.startswith("/"):
            return raw
        msys_m = re.match(r"^/(?:cygdrive/)?([A-Za-z])(?:/(.*))?$", raw)
        if msys_m:
            drive = msys_m.group(1).upper()
            rest = msys_m.group(2)
            return f"{drive}:/{rest}" if rest is not None else f"{drive}:/"
        home_dir = Path.home()
        home_prefix = f"/home/{home_dir.name}/"
        if raw.lower().startswith(home_prefix.lower()):
            home_cand = home_dir / raw[len(home_prefix) :]
            if home_cand.exists():
                return str(home_cand.resolve())
            if home_cand.parent.exists():
                return str(home_cand)
        if raw.startswith("/tmp/"):
            tmp_cand = Path(tempfile.gettempdir()) / raw[len("/tmp/") :]
            if tmp_cand.exists():
                return str(tmp_cand.resolve())
        if use_cygpath:
            cygpath_bin = shutil.which("cygpath")
            if cygpath_bin:
                try:
                    cp = subprocess.run(
                        [cygpath_bin, "-w", raw],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    if cp.returncode == 0 and cp.stdout.strip():
                        return cp.stdout.strip()
                except (OSError, subprocess.SubprocessError):
                    pass
        return raw

    def split_command_argv(
        self,
        cmd_str: Union[str, bytes, Sequence[str]],
        *,
        env_path: Optional[str] = None,
        resolve_extensionless: bool = True,
        fallback_python: bool = False,
    ) -> List[str]:
        if not isinstance(cmd_str, (str, bytes)):
            argv = [str(part) for part in cmd_str]
            if not argv or not argv[0].strip():
                raise ValueError("Command cannot be empty")
        else:
            text = (cmd_str.decode("utf-8") if isinstance(cmd_str, bytes) else cmd_str).strip()
            if not text:
                raise ValueError("Command cannot be empty")
            # Preserve Windows backslashes with posix=False, then strip matching outer quotes.
            raw_tokens = shlex.split(text, posix=False)
            argv = []
            for tok in raw_tokens:
                if len(tok) >= 2 and ((tok[0] == '"' and tok[-1] == '"') or (tok[0] == "'" and tok[-1] == "'")):
                    tok = tok[1:-1]
                argv.append(tok)
            if not argv or not argv[0].strip():
                raise ValueError("Command cannot be empty")
        if resolve_extensionless and not Path(argv[0]).suffix and not Path(argv[0]).exists():
            resolved = shutil.which(argv[0], path=env_path)
            if resolved:
                argv[0] = resolved
            elif fallback_python and argv[0] in {"python3", "python"}:
                argv[0] = sys.executable
        return argv

    def find_executable(
        self,
        name: str,
        *,
        search_path: Optional[str] = None,
        posix_fallbacks: Sequence[str] = (),
        extra_posix_names: Sequence[str] = (),
        which_fn: Callable[..., Optional[str]] = shutil.which,
    ) -> Optional[str]:
        found = which_fn(name, path=search_path) if (search_path is not None and which_fn is shutil.which) else which_fn(name)
        if found:
            return found
        eff_path = search_path if search_path is not None else os.environ.get("PATH", "")
        for entry in eff_path.split(os.pathsep):
            cleaned = entry.strip()
            if cleaned and (Path(cleaned) / name).is_file():
                return str(Path(cleaned) / name)
        return None

    def exec_process(self, binary: str, args: Sequence[str]) -> int:
        return int(subprocess.run([binary, *args], check=False).returncode)

    def executable_link_matches(self, link_path: Path, src: Path) -> bool:
        if not link_path.exists():
            return False
        resolved_src = src.resolve()
        if link_path.resolve() == resolved_src:
            return True
        if link_path.is_file():
            try:
                marker = f"# brain-cli-shim: {resolved_src}"
                if marker not in link_path.read_text(encoding="utf-8", errors="ignore"):
                    return False
                cmd_path = link_path.with_name(f"{link_path.name}.cmd")
                cmd_marker = f"rem brain-cli-shim: {resolved_src}"
                return cmd_path.is_file() and cmd_marker in cmd_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return False
        return False

    def create_executable_link_or_shim(
        self,
        src: Path,
        link_path: Path,
        *,
        allow_existing_file_replace: bool = True,
    ) -> str:
        if link_path.is_symlink() or (allow_existing_file_replace and link_path.exists()):
            link_path.unlink()
        try:
            link_path.symlink_to(src)
            return f"linked {link_path} -> {src}"
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
            resolved_src = src.resolve()
            raw_src = str(resolved_src)
            if any(ch in raw_src for ch in ("\r", "\n", '"', "&", "|", "<", ">", "^", "%")):
                raise ValueError(f"Unsafe CLI source path for Windows shim: {raw_src!r}")
            quoted_posix = shlex.quote(resolved_src.as_posix())
            shim = f"#!/usr/bin/env sh\n# brain-cli-shim: {resolved_src}\nexec {quoted_posix} \"$@\"\n"
            with link_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(shim)
            cmd_path = link_path.with_name(f"{link_path.name}.cmd")
            if cmd_path.is_symlink():
                raise ValueError(f"Refusing symlink Windows shim path: {cmd_path}")
            src_dir = resolved_src.parent / "src"
            py_exe = str(sys.executable)
            if any(ch in py_exe for ch in ("\r", "\n", '"', "&", "|", "<", ">", "^", "%")):
                raise ValueError(f"Unsafe Python path for Windows shim: {py_exe!r}")
            if link_path.name == "brain" and (src_dir / "omnibus_engine" / "cli" / "main.py").is_file():
                cmd_shim = (
                    f"@echo off\nrem brain-cli-shim: {resolved_src}\nsetlocal\n"
                    f'set "PYTHONPATH={src_dir};%PYTHONPATH%"\n'
                    f'"{py_exe}" -m omnibus_engine.cli.main %*\n'
                )
            else:
                cmd_shim = f"@echo off\nrem brain-cli-shim: {resolved_src}\nbash \"{resolved_src.as_posix()}\" %*\n"
            with cmd_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(cmd_shim)
            return f"shimmed {link_path} -> {src}"

    def wrap_local_key(self, raw: bytes, dpapi_fn: Callable[[bytes, bool], bytes]) -> Dict[str, Any]:
        return {"scheme": "dpapi-v1", "data": base64.b64encode(dpapi_fn(raw, True)).decode("ascii")}


@contextmanager
def platform_adapter_override(
    adapter_or_family: Union[PlatformAdapter, str, None],
) -> Iterator[Optional[PlatformAdapter]]:
    """Temporarily override :func:`get_platform_adapter` on the current thread."""
    prev = getattr(_THREAD_ADAPTER_STATE, "adapter", None)
    if adapter_or_family is None:
        _THREAD_ADAPTER_STATE.adapter = None
        target: Optional[PlatformAdapter] = None
    elif isinstance(adapter_or_family, PlatformAdapter):
        _THREAD_ADAPTER_STATE.adapter = adapter_or_family
        target = adapter_or_family
    elif isinstance(adapter_or_family, str):
        target = get_platform_adapter(adapter_or_family)
        _THREAD_ADAPTER_STATE.adapter = target
    else:
        raise TypeError(f"Expected PlatformAdapter, str, or None; got {type(adapter_or_family).__name__}")
    try:
        yield target
    finally:
        if prev is None:
            if hasattr(_THREAD_ADAPTER_STATE, "adapter"):
                delattr(_THREAD_ADAPTER_STATE, "adapter")
        else:
            _THREAD_ADAPTER_STATE.adapter = prev


_POSIX_ADAPTER = PosixPlatformAdapter()
_WINDOWS_ADAPTER = WindowsPlatformAdapter()


def get_platform_adapter(
    platform_override: Union[PlatformAdapter, str, None] = None,
) -> PlatformAdapter:
    """Resolve the active :class:`PlatformAdapter` (explicit > thread-local > env > os.name)."""
    if platform_override is not None:
        if isinstance(platform_override, PlatformAdapter):
            return platform_override
        if isinstance(platform_override, str):
            fam = _normalize_family_name(platform_override)
            return _WINDOWS_ADAPTER if fam == "windows" else _POSIX_ADAPTER
        raise TypeError(f"Expected PlatformAdapter, str, or None; got {type(platform_override).__name__}")

    thread_adapter = getattr(_THREAD_ADAPTER_STATE, "adapter", None)
    if isinstance(thread_adapter, PlatformAdapter):
        return thread_adapter

    env_override = str(os.environ.get(PLATFORM_OVERRIDE_ENV) or "").strip()
    if env_override:
        fam = _normalize_family_name(env_override)
        # Never allow OMNIBUS_PLATFORM=windows env var to downgrade security checks on an actual POSIX host.
        if fam == "windows" and os.name != "nt":
            return _POSIX_ADAPTER
        return _WINDOWS_ADAPTER if fam == "windows" else _POSIX_ADAPTER

    return _WINDOWS_ADAPTER if os.name == "nt" else _POSIX_ADAPTER
