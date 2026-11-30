"""Owner-only file creation helpers shared by the supervisor and CLI.

Mirrors the plugin's token-writing primitives: on Windows the file is created
with a protected DACL granting access only to the owner before any byte is
written; on POSIX it is created with mode 0600 and O_EXCL.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Union

PathLike = Union[str, os.PathLike]


def _win32_private_sddl() -> str:
    """Build an owner-only SDDL anchored to TokenUser so UAC elevation never strands files under Administrators."""
    import ctypes
    from ctypes import wintypes

    prefix = ""
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = (
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    )
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR))
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.LocalFree.argtypes = (ctypes.c_void_p,)

    tok = wintypes.HANDLE()
    if advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
        try:
            needed = wintypes.DWORD()
            advapi.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))
            if needed.value:
                buf = ctypes.create_string_buffer(needed.value)
                if advapi.GetTokenInformation(tok, 1, buf, needed.value, ctypes.byref(needed)):
                    sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
                    sid_str = wintypes.LPWSTR()
                    if advapi.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str)):
                        try:
                            prefix = f"O:{sid_str.value}"
                        finally:
                            kernel.LocalFree(sid_str)
        finally:
            kernel.CloseHandle(tok)
    return f"{prefix}D:P(A;;FA;;;OW)"


def create_private_file(path: PathLike, content: bytes = b"") -> None:
    """Create a new file (fails if it exists) readable only by the current user."""
    target = os.fspath(path)
    if os.name != "nt":
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return

    import ctypes
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    convert.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD,
                                   wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.WriteFile.argtypes = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
    kernel.WriteFile.restype = wintypes.BOOL
    kernel.FlushFileBuffers.argtypes = (wintypes.HANDLE,)
    kernel.FlushFileBuffers.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    kernel.LocalFree.restype = ctypes.c_void_p

    descriptor = ctypes.c_void_p()
    if not convert(_win32_private_sddl(), 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        # GENERIC_WRITE, no sharing, CREATE_NEW, FILE_ATTRIBUTE_NORMAL
        handle = kernel.CreateFileW(target, 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if content:
                written = wintypes.DWORD()
                buffer = ctypes.create_string_buffer(content)
                if not kernel.WriteFile(handle, buffer, len(content), ctypes.byref(written), None) \
                        or written.value != len(content):
                    raise OSError("Incomplete private file write")
            if not kernel.FlushFileBuffers(handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(handle)
    finally:
        kernel.LocalFree(descriptor)


def write_private_file_atomic(path: PathLike, content: bytes) -> None:
    """Atomically replace `path` with owner-only `content`."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(f"{target.name}.{secrets.token_hex(8)}.tmp")
    try:
        create_private_file(temp, content)
        os.replace(temp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            temp.unlink()
        except OSError:
            pass
        raise


def ensure_private_dir(path: PathLike) -> Path:
    """Create a directory owned by the user (0700 on POSIX, protected owner-only DACL on Windows); refuses symlinks/junctions."""
    directory = Path(path)
    is_junction = getattr(os.path, "isjunction", lambda _p: False)
    if directory.is_symlink() or is_junction(str(directory)):
        raise PermissionError(f"Refusing symlink/junction directory: {directory}")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
        convert.restype = wintypes.BOOL
        get_owner = advapi.GetSecurityDescriptorOwner
        get_owner.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL))
        get_owner.restype = wintypes.BOOL
        get_dacl = advapi.GetSecurityDescriptorDacl
        get_dacl.argtypes = (
            ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)
        )
        get_dacl.restype = wintypes.BOOL
        set_sec = advapi.SetNamedSecurityInfoW
        set_sec.argtypes = (
            wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD,
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        )
        set_sec.restype = wintypes.DWORD
        kernel.LocalFree.argtypes = (ctypes.c_void_p,)

        descriptor = ctypes.c_void_p()
        if convert(_win32_private_sddl(), 1, ctypes.byref(descriptor), None):
            try:
                owner_ptr = ctypes.c_void_p()
                owner_defaulted = wintypes.BOOL()
                dacl_present = wintypes.BOOL()
                dacl_ptr = ctypes.c_void_p()
                dacl_defaulted = wintypes.BOOL()
                has_owner = bool(get_owner(descriptor, ctypes.byref(owner_ptr), ctypes.byref(owner_defaulted)) and owner_ptr.value)
                has_dacl = bool(get_dacl(descriptor, ctypes.byref(dacl_present), ctypes.byref(dacl_ptr), ctypes.byref(dacl_defaulted)) and dacl_present.value)
                if has_dacl:
                    flags = 0x80000004 | (0x00000001 if has_owner else 0)
                    set_sec(str(directory), 1, flags, owner_ptr if has_owner else None, None, dacl_ptr, None)
            finally:
                kernel.LocalFree(descriptor)
    return directory


_WIN32_RESERVED_STEMS = frozenset({
    "con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})


def is_sensitive_bridge_path(path_str: PathLike) -> bool:
    """Return True if any path component targets bridge token, registry, or session files (including ADS / trailing dots)."""
    raw = str(os.fspath(path_str)).replace("\\", "/")
    for part in raw.split("/"):
        if not part:
            continue
        stem = part.split(":", 1)[0].rstrip(" .").lower()
        if (
            stem.startswith(".ph4ntom_ida_bridge_token")
            or stem == ".ph4ntom_ida_instances.json"
            or stem.startswith(".ph4ntom_ida_sessions")
        ):
            return True
    return False


def has_ntfs_ads(path_str: PathLike) -> bool:
    """Return True on Windows when a path component contains an NTFS Alternate Data Stream (':')."""
    if os.name != "nt":
        return False
    raw = str(os.fspath(path_str)).strip().replace("\\", "/")
    if raw.startswith("//?/"):
        raw = raw[4:]
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        raw = raw[2:]
    return ":" in raw


def has_trailing_dots_or_spaces(path_str: PathLike) -> bool:
    """Return True when any path component (other than '.' or '..') ends with a dot or space."""
    raw = str(os.fspath(path_str)).replace("\\", "/")
    if raw.startswith("//?/") or raw.startswith("//./"):
        raw = raw[4:]
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        raw = raw[2:]
    for part in raw.split("/"):
        if not part or part in (".", ".."):
            continue
        if part[-1] in (" ", "."):
            return True
    return False


def has_win32_reserved_device_name(path_str: PathLike) -> bool:
    """Return True on Windows when any path component uses a reserved DOS device stem (CON, NUL, COM1..9, LPT1..9)."""
    if os.name != "nt":
        return False
    raw = str(os.fspath(path_str)).strip().replace("\\", "/")
    if raw.startswith("//?/") or raw.startswith("//./"):
        raw = raw[4:]
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        raw = raw[2:]
    for part in raw.split("/"):
        if not part or part in (".", ".."):
            continue
        stem = part.split(":", 1)[0].rstrip(" .").split(".", 1)[0].lower()
        if stem in _WIN32_RESERVED_STEMS:
            return True
    return False


def _win32_get_long_single(path_str: str) -> str:
    if os.name != "nt" or not path_str:
        return path_str
    try:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        get_long = kernel.GetLongPathNameW
        get_long.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
        get_long.restype = wintypes.DWORD
        needed = get_long(path_str, None, 0)
        if not needed:
            return path_str
        buf = ctypes.create_unicode_buffer(needed)
        written = get_long(path_str, buf, needed)
        if 0 < written < needed and buf.value:
            return buf.value
    except Exception:
        pass
    return path_str


def _expand_win32_long_path(path_str: PathLike) -> str:
    """Expand Windows 8.3 short path components on the longest existing ancestor prefix."""
    raw = str(os.fspath(path_str))
    if os.name != "nt" or not raw:
        return raw
    cur = Path(os.path.abspath(raw))
    tail_parts = []
    while not cur.exists() and cur.parent != cur:
        tail_parts.append(cur.name)
        cur = cur.parent
    expanded = Path(_win32_get_long_single(str(cur)))
    for comp in reversed(tail_parts):
        expanded = expanded / comp
    return str(expanded)


def validate_user_file_path(raw: str) -> Path:
    """Validate a client-supplied read/write file path against credential files, NTFS ADS, trailing dots, and symlinks."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or len(raw) > 4096:
        raise ValueError("File path must be a non-empty string")
    cleaned = raw.strip()
    if is_sensitive_bridge_path(cleaned):
        raise ValueError("Refusing to read or overwrite bridge credential/registry files")
    if has_ntfs_ads(cleaned):
        raise ValueError("NTFS alternate data streams are not permitted")
    if has_trailing_dots_or_spaces(cleaned):
        raise ValueError("Trailing dots or spaces in path components are not permitted")
    if has_win32_reserved_device_name(cleaned):
        raise ValueError("Windows reserved device names are not permitted")
    p = Path(cleaned).expanduser()
    if is_sensitive_bridge_path(str(p)):
        raise ValueError("Refusing to read or overwrite bridge credential/registry files")
    long_p = Path(_expand_win32_long_path(str(p)))
    if is_sensitive_bridge_path(str(long_p)):
        raise ValueError("Refusing to read or overwrite bridge credential/registry files")
    is_junc = getattr(os.path, "isjunction", lambda _x: False)
    for start_path in (p.absolute(), long_p.absolute()):
        cur = start_path
        while True:
            if cur.is_symlink() or is_junc(str(cur)):
                raise ValueError("Symlink or junction paths are not permitted")
            if cur.parent == cur:
                break
            cur = cur.parent
    resolved = Path(_expand_win32_long_path(str(long_p.resolve())))
    if is_sensitive_bridge_path(str(resolved)):
        raise ValueError("Refusing to read or overwrite bridge credential/registry files")
    if resolved.is_symlink() or is_junc(str(resolved)):
        raise ValueError("Symlink or junction paths are not permitted")
    return resolved

