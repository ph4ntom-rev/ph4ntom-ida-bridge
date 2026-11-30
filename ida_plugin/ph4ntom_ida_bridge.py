"""
ph4ntom IDA Bridge Server Plugin
=====================================
Lightweight HTTP server running inside IDA Pro 9.x.
All operations are thread-safe via ida_kernwin.execute_sync().

Installation:
  Copy this file to IDA's plugins directory or run via File > Script File.

Usage:
  Once loaded, the server listens on http://127.0.0.1:13370
  Use cli.py to interact from outside.
"""

import json
import threading
import traceback
import re
import secrets
import tempfile
import os
import sys
import socket
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote

# IDA imports
import ida_kernwin
import ida_funcs
import ida_name
import ida_bytes
import ida_segment
import ida_nalt
import ida_entry
import ida_idaapi
import ida_auto
import ida_lines
import ida_typeinf
try:
    import ida_range
except ImportError:
    pass
import idautils
import idc

# Hex-Rays (optional — decompiler may not be available)
try:
    import ida_hexrays
    HAS_HEXRAYS = True
except ImportError:
    HAS_HEXRAYS = False

# ─── Configuration ───────────────────────────────────────────────────────────

HOST = "127.0.0.1"
PORT = 13370
BRIDGE_VERSION = "7.0.0"
try:
    IDA_VERSION = ida_kernwin.get_kernel_version() if hasattr(ida_kernwin, 'get_kernel_version') else "unknown"
except Exception:
    IDA_VERSION = "unknown"
MAX_FUNCTIONS = 5000
MAX_STRINGS = 2000
MAX_BODY_SIZE = 5 * 1024 * 1024
MAX_TRANSFER = 1024 * 1024
REQUEST_TIMEOUT = 5
MAX_CONNECTIONS = 16
_cached_schema = None


def _schema_candidates():
    """Return schema locations for both plugin imports and IDA script execution."""
    directories = []
    script_path = globals().get('__file__')
    if script_path:
        script_dir = os.path.dirname(os.path.abspath(script_path))
        directories.extend((script_dir, os.path.dirname(script_dir)))

    try:
        import ida_diskio
        directories.extend((
            ida_diskio.idadir('plugins'),
            os.path.join(ida_diskio.get_user_idadir(), 'plugins'),
        ))
    except (ImportError, AttributeError, TypeError):
        pass

    directories.append(os.getcwd())
    seen = set()
    for directory in directories:
        if not directory:
            continue
        candidate = os.path.realpath(os.path.join(directory, 'api_schema.json'))
        if candidate not in seen:
            seen.add(candidate)
            yield candidate

# ─── Authentication ──────────────────────────────────────────────────────────

def _env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _write_secure_token(token, port=PORT):
    """Write the session token atomically with owner-only permissions."""
    configured = os.environ.get("IDA_BRIDGE_TOKEN_FILE")
    candidates = []
    if configured:
        candidates.append(os.path.abspath(os.path.expanduser(configured)))
    if not configured:
        suffix = f"_{port}" if (port and port not in (PORT, 0)) else ""
        candidates.extend([
            os.path.join(os.path.expanduser("~"), f".ph4ntom_ida_bridge_token{suffix}"),
            os.path.join(tempfile.gettempdir(), f".ph4ntom_ida_bridge_token{suffix}"),
        ])

    last_error = None
    for token_path in candidates:
        temp_path = None
        try:
            token_dir = os.path.dirname(token_path)
            if token_dir:
                os.makedirs(token_dir, mode=0o700, exist_ok=True)
            temp_path = token_path + "." + secrets.token_hex(8) + ".tmp"
            _create_private_file(temp_path, token.encode('ascii'))
            os.replace(temp_path, token_path)
            try:
                os.chmod(token_path, 0o600)
            except OSError:
                pass
            return token_path
        except OSError as exc:
            last_error = exc
            if temp_path:
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    raise RuntimeError("Unable to create a secure bridge token file: " + str(last_error))


def _create_private_file(path, content):
    """Protect the file before writing bytes, including a real Windows DACL."""
    if os.name != 'nt':
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return
    import ctypes
    from ctypes import wintypes
    class SecurityAttributes(ctypes.Structure):
        _fields_ = [('length', wintypes.DWORD), ('descriptor', ctypes.c_void_p), ('inherit', wintypes.BOOL)]
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    convert.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(SecurityAttributes), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.WriteFile.argtypes = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
    kernel.WriteFile.restype = wintypes.BOOL
    kernel.FlushFileBuffers.argtypes = (wintypes.HANDLE,)
    kernel.FlushFileBuffers.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.LocalFree.argtypes = (ctypes.c_void_p,)
    kernel.LocalFree.restype = ctypes.c_void_p
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = (
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    )
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = (ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR))
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    owner_prefix = ''
    tok = wintypes.HANDLE()
    if advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
        try:
            needed = wintypes.DWORD()
            advapi.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))
            if needed.value:
                tok_buf = ctypes.create_string_buffer(needed.value)
                if advapi.GetTokenInformation(tok, 1, tok_buf, needed.value, ctypes.byref(needed)):
                    sid_ptr = ctypes.cast(tok_buf, ctypes.POINTER(ctypes.c_void_p))[0]
                    sid_str = wintypes.LPWSTR()
                    if advapi.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str)):
                        try:
                            owner_prefix = f'O:{sid_str.value}'
                        finally:
                            kernel.LocalFree(sid_str)
        finally:
            kernel.CloseHandle(tok)
    descriptor = ctypes.c_void_p()
    if not convert(f'{owner_prefix}D:P(A;;FA;;;OW)', 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = kernel.CreateFileW(path, 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            written = wintypes.DWORD()
            buffer = ctypes.create_string_buffer(content)
            if not kernel.WriteFile(handle, buffer, len(content), ctypes.byref(written), None) or written.value != len(content):
                raise OSError('Incomplete token write')
            if not kernel.FlushFileBuffers(handle):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(handle)
    finally:
        kernel.LocalFree(descriptor)


def _write_private_file_atomic(target_path, content_bytes):
    """Write bytes atomically via a private temp file with owner-only ACLs."""
    parent_dir = os.path.dirname(os.path.abspath(target_path))
    if parent_dir:
        os.makedirs(parent_dir, mode=0o700, exist_ok=True)
    temp_path = f"{target_path}.{secrets.token_hex(8)}.tmp"
    try:
        _create_private_file(temp_path, content_bytes)
        os.replace(temp_path, target_path)
        try:
            os.chmod(target_path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        except OSError:
            pass
        raise


AUTH_TOKEN = secrets.token_hex(32)
_token_path = None  # Merely importing a plugin must not rotate a running server's token.
AUTH_ENABLED = not _env_flag("IDA_BRIDGE_DISABLE_AUTH", False)
ALLOW_SCRIPT_EXECUTION = _env_flag("IDA_BRIDGE_ALLOW_EXEC", False)
ALLOW_DBG_START = _env_flag("IDA_BRIDGE_ALLOW_DBG_START", False)
READ_ONLY = _env_flag("IDA_BRIDGE_READ_ONLY", False)
ALLOWED_IMPORT_ROOTS = tuple(
    os.path.realpath(os.path.expanduser(path.strip()))
    for path in os.environ.get("IDA_BRIDGE_ALLOWED_IMPORT_ROOTS", "").split(os.pathsep)
    if path.strip()
)
ALLOWED_EXPORT_ROOTS = tuple(
    os.path.realpath(os.path.expanduser(path.strip()))
    for path in os.environ.get("IDA_BRIDGE_ALLOWED_EXPORT_ROOTS", "").split(os.pathsep)
    if path.strip()
)


def _any_path_basename(raw):
    """Extract basename across both Windows ('\\') and POSIX ('/') module/file paths."""
    if not raw:
        return ""
    return str(raw).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _is_sensitive_bridge_filename(path_str):
    if not path_str:
        return False
    for part in str(path_str).replace("\\", "/").split("/"):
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


_WIN32_RESERVED_STEMS = frozenset({
    "con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})


def _has_ntfs_ads(path_str):
    if os.name != "nt" or not path_str:
        return False
    raw = str(path_str).strip().replace("\\", "/")
    if raw.startswith("//?/"):
        raw = raw[4:]
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        raw = raw[2:]
    return ":" in raw


def _has_trailing_dots_or_spaces(path_str):
    if not path_str:
        return False
    raw = str(path_str).replace("\\", "/")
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


def _has_win32_reserved_device_name(path_str):
    if os.name != "nt" or not path_str:
        return False
    raw = str(path_str).strip().replace("\\", "/")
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


def _expand_win32_long_path(path_str):
    if os.name != "nt" or not path_str:
        return str(path_str) if path_str is not None else ""
    raw = os.path.abspath(str(path_str))
    cur = raw
    tail_parts = []
    while not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        tail_parts.append(os.path.basename(cur))
        cur = parent
    long_base = cur
    try:
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        get_long = kernel.GetLongPathNameW
        get_long.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
        get_long.restype = wintypes.DWORD
        needed = get_long(cur, None, 0)
        if needed:
            buf = ctypes.create_unicode_buffer(needed)
            written = get_long(cur, buf, needed)
            if 0 < written < needed and buf.value:
                long_base = buf.value
    except Exception:
        pass
    for comp in reversed(tail_parts):
        long_base = os.path.join(long_base, comp)
    return long_base


def _has_symlink_component(path_str):
    is_junc = getattr(os.path, "isjunction", lambda _p: False)
    cur = os.path.abspath(path_str)
    visited = set()
    while cur and cur not in visited:
        visited.add(cur)
        if os.path.islink(cur) or is_junc(cur):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _path_within_roots(real_target, roots):
    norm_target = os.path.normcase(_expand_win32_long_path(os.path.realpath(real_target)))
    for root in roots or ():
        if not root:
            continue
        norm_root = os.path.normcase(_expand_win32_long_path(os.path.realpath(root)))
        try:
            if os.path.commonpath([norm_target, norm_root]) == norm_root:
                return True
        except ValueError:
            continue
    return False


def _validate_trusted_file_path(raw_path, *, write=False, roots=None):
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path or len(raw_path) > 4096:
        raise ValueError("File path must be a non-empty string")
    cleaned = raw_path.strip()
    if _is_sensitive_bridge_filename(cleaned):
        raise PermissionError("Refusing to read or overwrite bridge credential/registry files")
    if _has_ntfs_ads(cleaned):
        raise PermissionError("NTFS alternate data streams are not permitted for server-side file operations")
    if _has_trailing_dots_or_spaces(cleaned):
        raise ValueError("Trailing dots or spaces in path components are not permitted")
    if _has_win32_reserved_device_name(cleaned):
        raise ValueError("Windows reserved device names are not permitted")
    if write and READ_ONLY:
        raise PermissionError("Bridge is configured read-only")
    effective_roots = (
        tuple(roots)
        if roots is not None
        else (tuple(ALLOWED_EXPORT_ROOTS) if write else (tuple(ALLOWED_IMPORT_ROOTS) + tuple(ALLOWED_EXPORT_ROOTS)))
    )
    if not effective_roots:
        raise PermissionError(
            "Server-side file export is disabled by default. Export via the MCP/CLI client or set IDA_BRIDGE_ALLOWED_EXPORT_ROOTS."
            if write
            else "Server-side file import is disabled by default. Import via the MCP/CLI client or set IDA_BRIDGE_ALLOWED_IMPORT_ROOTS."
        )
    if cleaned.startswith(("\\\\", "//")) and not any(str(r).startswith(("\\\\", "//")) for r in effective_roots if r):
        raise PermissionError("UNC network paths are not permitted for server-side file operations")
    expanded = os.path.abspath(os.path.expanduser(cleaned))
    long_expanded = _expand_win32_long_path(expanded)
    if _is_sensitive_bridge_filename(expanded) or _is_sensitive_bridge_filename(long_expanded):
        raise PermissionError("Refusing to read or overwrite bridge credential/registry files")
    if _has_symlink_component(expanded) or _has_symlink_component(long_expanded):
        raise PermissionError("Symlink or junction paths are not permitted for server-side file operations")
    real_target = _expand_win32_long_path(os.path.realpath(long_expanded))
    if _is_sensitive_bridge_filename(real_target):
        raise PermissionError("Refusing to read or overwrite bridge credential/registry files")
    if write:
        if READ_ONLY:
            raise PermissionError("Bridge is configured read-only")
        export_roots = tuple(roots) if roots is not None else tuple(ALLOWED_EXPORT_ROOTS)
        if not export_roots or not _path_within_roots(real_target, export_roots):
            raise PermissionError(
                "Server-side file export is disabled by default. "
                "Export via the MCP/CLI client or set IDA_BRIDGE_ALLOWED_EXPORT_ROOTS."
            )
    else:
        trusted_roots = tuple(roots) if roots is not None else (tuple(ALLOWED_IMPORT_ROOTS) + tuple(ALLOWED_EXPORT_ROOTS))
        if not trusted_roots or not _path_within_roots(real_target, trusted_roots):
            raise PermissionError(
                "Server-side file import is disabled by default. "
                "Import via the MCP/CLI client or set IDA_BRIDGE_ALLOWED_IMPORT_ROOTS."
            )
    return real_target


def _require_condition_exec_allowed(condition):
    if condition is None:
        return None
    if not isinstance(condition, str) or len(condition) > 4096 or "\x00" in condition:
        raise ValueError("condition must be a string of at most 4096 characters without NUL bytes")
    cleaned = condition.strip()
    if cleaned and not ALLOW_SCRIPT_EXECUTION:
        raise PermissionError(
            "Conditional breakpoint expressions execute code in IDA and require IDA_BRIDGE_ALLOW_EXEC=1."
        )
    return cleaned


def _require_dbg_control_allowed():
    if not (ALLOW_SCRIPT_EXECUTION or ALLOW_DBG_START):
        raise PermissionError(
            "Local process launch/attach in the debugger is disabled by default. "
            "Set IDA_BRIDGE_ALLOW_DBG_START=1 or IDA_BRIDGE_ALLOW_EXEC=1 before starting IDA."
        )


# ─── Thread-Safe Execution ───────────────────────────────────────────────────

_sync_context = threading.local()
# Set by core/idalib_worker.py when the bridge runs inside a headless idalib
# process: callable(wrapper, write) -> int that runs `wrapper` on the kernel thread.
_MAIN_THREAD_EXECUTOR = None
# Set by core/idalib_worker.py: callable(save=bool) that closes the database and
# terminates the worker. GUI/idat sessions use idc.qexit() instead.
_SESSION_EXIT_HOOK = None


def _run_synced(func, write):
    active = getattr(_sync_context, "write", None)
    if active is not None:
        if write and not active:
            raise RuntimeError("Cannot write inside a read callback")
        return func()
    result, exc_holder, completed = [None], [None], [False]

    def wrapper():
        _sync_context.write = write
        try:
            result[0] = func()
        except (ValueError, TypeError, KeyError, OverflowError, PermissionError) as exc:
            exc_holder[0] = exc
        except Exception as exc:
            tb = traceback.format_exc()
            try:
                ida_kernwin.msg(f"[ph4ntom] Internal callback error:\n{tb}")
            except Exception:
                pass
            exc_holder[0] = RuntimeError(f"Internal server error ({type(exc).__name__})")
        finally:
            del _sync_context.write
            if write:
                # Any bridge-originated write may rename, patch, create or delete
                # items; cached list scans must never outlive it.
                _bump_db_generation("bridge_write")
            completed[0] = True
        return 0  # execute_sync callbacks must return an integer.

    executor = _MAIN_THREAD_EXECUTOR
    if executor is not None:
        # idalib worker: the kernel is single-threaded and owned by the worker's
        # main loop, which drains this queue instead of IDA's UI event loop.
        status = executor(wrapper, write)
    else:
        status = ida_kernwin.execute_sync(wrapper, ida_kernwin.MFF_WRITE if write else ida_kernwin.MFF_READ)
    if status == -1 or not completed[0]:
        raise RuntimeError("IDA rejected main-thread execution")
    if exc_holder[0] is not None:
        raise exc_holder[0]
    return result[0]


def safe_read(func):
    """Execute in IDA's main thread; reuse an enclosing bridge callback."""
    return _run_synced(func, False)


def safe_write(func):
    """Execute in IDA's main thread with write permission."""
    return _run_synced(func, True)


def _xref_type_str(t):
    """Convert xref type to string (IDA 9.x compat)."""
    _MAP = {0: "Data_Unknown", 1: "Data_Offset", 2: "Data_Write", 3: "Data_Read",
            16: "Code_Far_Call", 17: "Code_Near_Call", 18: "Code_Far_Jump",
            19: "Code_Near_Jump", 20: "Code_User", 21: "Code_Ordinary_Flow"}
    return _MAP.get(t, f"type_{t}")

def _compile_text_matcher(filter_str):
    """Compile a case-insensitive regex matcher, falling back to substring match on invalid regex."""
    if not filter_str:
        return None
    text_filter = str(filter_str)
    try:
        pat = re.compile(text_filter, re.IGNORECASE)
        return lambda candidate: bool(pat.search(candidate or ""))
    except re.error:
        needle = text_filter.lower()
        return lambda candidate: needle in (candidate or "").lower()


def _iter_func_items(func_obj, start_ea=None, end_ea=None):
    """Yield instruction heads across all chunks of `func_obj` (uses FuncItems when available)."""
    lo = max(func_obj.start_ea, start_ea) if start_ea is not None else func_obj.start_ea
    hi = end_ea
    if hasattr(idautils, 'FuncItems'):
        try:
            for item_ea in idautils.FuncItems(func_obj.start_ea):
                if start_ea is not None and item_ea < start_ea:
                    continue
                if hi is not None and item_ea >= hi:
                    continue
                yield item_ea
            return
        except Exception:
            pass
    limit_ea = min(func_obj.end_ea, hi) if hi is not None else func_obj.end_ea
    cur = lo
    while cur < limit_ea and cur != ida_idaapi.BADADDR:
        yield cur
        nxt = idc.next_head(cur, limit_ea) if hasattr(idc, 'next_head') else ida_idaapi.BADADDR
        if nxt == ida_idaapi.BADADDR or nxt <= cur:
            break
        cur = nxt


# ─── Sensor Functions (Read API) ─────────────────────────────────────────────

def get_info():
    """Get basic information about the loaded binary."""
    def _inner():
        try:
            import ida_ida
        except Exception:
            ida_ida = None
        # IDA 9.5+ compatible — inf_is_32bit() was replaced by inf_is_32bit_exactly() / inf_is_16bit()
        procname = ida_ida.inf_get_procname() if hasattr(ida_ida, 'inf_get_procname') else "unknown"
        is_64 = ida_ida.inf_is_64bit() if hasattr(ida_ida, 'inf_is_64bit') else False
        if hasattr(ida_ida, 'inf_is_32bit_exactly'):
            is_32 = ida_ida.inf_is_32bit_exactly()
        elif hasattr(ida_ida, 'inf_is_32bit'):
            is_32 = ida_ida.inf_is_32bit()
        elif hasattr(ida_ida, 'inf_is_16bit'):
            is_32 = not is_64 and not ida_ida.inf_is_16bit()
        else:
            is_32 = not is_64
        min_ea = ida_ida.inf_get_min_ea() if hasattr(ida_ida, 'inf_get_min_ea') else 0
        max_ea = ida_ida.inf_get_max_ea() if hasattr(ida_ida, 'inf_get_max_ea') else 0
        start_ea = ida_ida.inf_get_start_ea() if hasattr(ida_ida, 'inf_get_start_ea') else 0
        ida_ver = ida_kernwin.get_kernel_version() if hasattr(ida_kernwin, 'get_kernel_version') else "unknown"
        dbg_on = False
        try:
            import ida_dbg
            dbg_on = bool(ida_dbg.is_debugger_on()) if hasattr(ida_dbg, 'is_debugger_on') else False
        except Exception:
            pass
        imagebase = ida_nalt.get_imagebase() if hasattr(ida_nalt, 'get_imagebase') else min_ea
        md5_hex, sha256_hex, crc32_val = None, None, None
        try:
            raw_md5 = ida_nalt.retrieve_input_file_md5() if hasattr(ida_nalt, 'retrieve_input_file_md5') else None
            if isinstance(raw_md5, (bytes, bytearray)):
                md5_hex = raw_md5.hex()
            raw_sha = ida_nalt.retrieve_input_file_sha256() if hasattr(ida_nalt, 'retrieve_input_file_sha256') else None
            if isinstance(raw_sha, (bytes, bytearray)):
                sha256_hex = raw_sha.hex()
            if hasattr(ida_nalt, 'retrieve_input_file_crc32'):
                crc32_val = hex(ida_nalt.retrieve_input_file_crc32() & 0xFFFFFFFF)
        except Exception:
            pass
        return {
            "filename": ida_nalt.get_root_filename() if hasattr(ida_nalt, 'get_root_filename') else None,
            "filepath": ida_nalt.get_input_file_path() if hasattr(ida_nalt, 'get_input_file_path') else None,
            "idb_path": idc.get_idb_path() if hasattr(idc, 'get_idb_path') else None,
            "processor": procname,
            "bitness": 64 if is_64 else (32 if is_32 else 16),
            "file_type": ida_loader_type(),
            "imagebase": hex(imagebase) if isinstance(imagebase, int) and imagebase != ida_idaapi.BADADDR else hex(min_ea),
            "entry_point": hex(start_ea) if isinstance(start_ea, int) and start_ea != ida_idaapi.BADADDR else None,
            "min_ea": hex(min_ea),
            "max_ea": hex(max_ea),
            "func_count": int(ida_funcs.get_func_qty()) if hasattr(ida_funcs, 'get_func_qty') else 0,
            "md5": md5_hex,
            "sha256": sha256_hex,
            "crc32": crc32_val,
            "hexrays_available": HAS_HEXRAYS,
            "analysis_done": ida_auto.auto_is_ok() if hasattr(ida_auto, 'auto_is_ok') else True,
            "ida_version": ida_ver,
            "bridge_version": BRIDGE_VERSION,
            "debugger_on": dbg_on,
        }
    return safe_read(_inner)

def ida_loader_type():
    """Get file type string."""
    try:
        import ida_loader
        ft = ida_loader.get_file_type_name()
        return ft if ft else "unknown"
    except:
        return "unknown"

def get_functions(filter_str=None, start_ea=None, end_ea=None):
    """List functions with address, name, size, module_rva, and optional name/range filters."""
    matcher = _compile_text_matcher(filter_str)
    def _inner():
        funcs = []
        count = 0
        snapshot, cached = _functions_snapshot_inner()
        for ea, name, size in snapshot:
            if start_ea is not None and ea < start_ea:
                continue
            if end_ea is not None and ea >= end_ea:
                continue
            if matcher and not matcher(name):
                continue
            if count >= MAX_FUNCTIONS:
                break
            funcs.append({
                "ea": hex(ea),
                "module_rva": _format_module_rva_inner(ea),
                "name": name,
                "size": size,
            })
            count += 1
        return {"functions": funcs, "total": count, "truncated": count >= MAX_FUNCTIONS, "cached": cached}
    return safe_read(_inner)

def get_pseudocode(ea):
    """Decompile function at ea and return pseudocode text."""
    if not HAS_HEXRAYS:
        return {"error": "Hex-Rays decompiler is not available"}
    def _inner():
        try:
            cfunc = ida_hexrays.decompile(ea)
        except ida_hexrays.DecompilationFailure as e:
            return {"error": f"Decompilation failed: {str(e)}", "ea": hex(ea)}
        if cfunc is None:
            return {"error": "Decompilation returned None", "ea": hex(ea)}
        lines = []
        sv = cfunc.get_pseudocode()
        for i in range(sv.size()):
            line = ida_lines.tag_remove(sv[i].line)
            lines.append(line)
        # Collect local variable info
        lvars = []
        for lv in cfunc.lvars:
            lvars.append({
                "name": lv.name,
                "type": str(lv.type()),
                "is_arg": lv.is_arg_var,
            })
        func_name = ida_funcs.get_func_name(ea)
        return {
            "ea": hex(ea),
            "name": func_name,
            "pseudocode": "\n".join(lines),
            "local_vars": lvars,
        }
    return safe_read(_inner)

def _format_module_rva_inner(ea):
    """Format an effective address as 'module+0xRVA' (must run inside safe_read/safe_write)."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return None
    try:
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and ida_dbg.is_debugger_on():
            if hasattr(ida_dbg, 'get_modules'):
                for m in ida_dbg.get_modules():
                    mbase = getattr(m, 'base', ida_idaapi.BADADDR)
                    msize = getattr(m, 'size', 0)
                    if mbase != ida_idaapi.BADADDR and mbase <= ea < (mbase + msize if msize else ida_idaapi.BADADDR):
                        mod_base_name = _any_path_basename(getattr(m, 'name', '') or "") or "module"
                        return f"{mod_base_name}+{hex(ea - mbase)}"
            import ida_idd
            if hasattr(ida_idd, 'modinfo_t') and hasattr(ida_dbg, 'get_module_info'):
                mi = ida_idd.modinfo_t()
                if ida_dbg.get_module_info(ea, mi) and mi.base != ida_idaapi.BADADDR and ea >= mi.base:
                    mod_base_name = _any_path_basename(mi.name) if mi.name else "module"
                    return f"{mod_base_name}+{hex(ea - mi.base)}"
    except Exception:
        pass
    try:
        root_name = ida_nalt.get_root_filename() if hasattr(ida_nalt, 'get_root_filename') else None
        img_base = ida_nalt.get_imagebase() if hasattr(ida_nalt, 'get_imagebase') else 0
        if isinstance(img_base, int) and img_base not in (0, ida_idaapi.BADADDR) and root_name and ea >= img_base:
            return f"{root_name}+{hex(ea - img_base)}"
        if hasattr(ida_segment, 'getseg'):
            seg = ida_segment.getseg(ea)
            if seg is not None and getattr(seg, 'start_ea', ida_idaapi.BADADDR) != ida_idaapi.BADADDR and ea >= seg.start_ea:
                seg_name = ida_segment.get_segm_name(seg) if hasattr(ida_segment, 'get_segm_name') else getattr(seg, 'name', None)
                if seg_name:
                    return f"{seg_name}+{hex(ea - seg.start_ea)}"
        if img_base in (0, ida_idaapi.BADADDR):
            try:
                import ida_ida
                min_ea = ida_ida.inf_get_min_ea() if hasattr(ida_ida, 'inf_get_min_ea') else 0
            except Exception:
                min_ea = 0
            if root_name and min_ea != ida_idaapi.BADADDR and ea >= min_ea:
                return f"{root_name}+{hex(ea - min_ea)}"
    except Exception:
        pass
    return hex(ea)


def get_disasm(ea, end_ea=None, count=None):
    """Get disassembly listing for function at ea, or an address range if end_ea/count is given."""
    if end_ea is not None or count is not None:
        return get_disasm_range(ea, end_ea=end_ea, count=200 if count is None else count)
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        lines = []
        for current in _iter_func_items(f):
            disasm = idc.generate_disasm_line(current, 0)
            lines.append({"ea": hex(current), "module_rva": _format_module_rva_inner(current), "text": disasm})
        return {
            "ea": hex(ea),
            "module_rva": _format_module_rva_inner(ea),
            "name": ida_funcs.get_func_name(ea),
            "disasm": lines,
            "count": len(lines),
        }
    return safe_read(_inner)


def get_disasm_range(start_ea, end_ea=None, count=100):
    """Disassemble an arbitrary address range [start_ea, end_ea) or up to `count` instructions."""
    count = bounded_int(count if count is not None else 100, 'count', 1, 5000)
    def _inner():
        try:
            import ida_ida
        except Exception:
            ida_ida = None
        max_limit = end_ea if end_ea is not None else (ida_ida.inf_get_max_ea() if hasattr(ida_ida, 'inf_get_max_ea') else ida_idaapi.BADADDR)
        lines = []
        current = start_ea
        steps = 0
        while current < max_limit and current != ida_idaapi.BADADDR and steps < count:
            disasm = idc.generate_disasm_line(current, 0)
            item_size = max(1, ida_bytes.get_item_size(current) if hasattr(ida_bytes, 'get_item_size') else 1)
            raw = ida_bytes.get_bytes(current, min(item_size, 16))
            f = ida_funcs.get_func(current)
            lines.append({
                "ea": hex(current),
                "module_rva": _format_module_rva_inner(current),
                "bytes": raw.hex().upper() if raw else "",
                "text": disasm,
                "func": ida_funcs.get_func_name(f.start_ea) if f else None,
            })
            steps += 1
            nxt = idc.next_head(current, max_limit) if hasattr(idc, 'next_head') else ida_idaapi.BADADDR
            if nxt == ida_idaapi.BADADDR or nxt <= current:
                current += item_size
            else:
                current = nxt
        return {
            "start_ea": hex(start_ea),
            "start_module_rva": _format_module_rva_inner(start_ea),
            "end_ea": hex(end_ea) if end_ea is not None else (lines[-1]["ea"] if lines else hex(start_ea)),
            "disasm": lines,
            "count": len(lines),
        }
    return safe_read(_inner)


def get_xrefs_to(ea, exact=False, filter_str=None, start_ea=None, end_ea=None, xref_type=None):
    """Get all cross-references TO this address (supports IDA 9.5 XREF_EXACT and filtering)."""
    matcher = _compile_text_matcher(filter_str)
    def _inner():
        refs = []
        flags = 0
        if exact:
            try:
                import ida_xref
                flags = getattr(ida_xref, 'XREF_EXACT', 0)
            except ImportError:
                flags = 0
        type_filt = (xref_type or "").strip().lower()
        iterator = idautils.XrefsTo(ea, flags) if flags else idautils.XrefsTo(ea)
        for xref in iterator:
            if start_ea is not None and xref.frm < start_ea:
                continue
            if end_ea is not None and xref.frm >= end_ea:
                continue
            t_str = _xref_type_str(xref.type)
            if type_filt and type_filt not in t_str.lower():
                continue
            func = ida_funcs.get_func(xref.frm)
            fname = ida_funcs.get_func_name(func.start_ea) if func else (
                ida_name.get_name(xref.frm) if hasattr(ida_name, 'get_name') else None
            )
            if matcher and not matcher(fname or ""):
                continue
            refs.append({
                "from_ea": hex(xref.frm),
                "from_module_rva": _format_module_rva_inner(xref.frm),
                "to_ea": hex(getattr(xref, 'to', ea)),
                "from_func": fname,
                "from_func_ea": hex(func.start_ea) if func else None,
                "type": t_str,
            })
        return {
            "ea": hex(ea),
            "module_rva": _format_module_rva_inner(ea),
            "xrefs_to": refs,
            "count": len(refs),
            "exact": bool(exact),
        }
    return safe_read(_inner)


def get_xrefs_from(ea, filter_str=None, start_ea=None, end_ea=None, xref_type=None):
    """Get all cross-references FROM this function or address."""
    matcher = _compile_text_matcher(filter_str)
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        refs = []
        seen = set()
        type_filt = (xref_type or "").strip().lower()
        for current in _iter_func_items(f, start_ea=start_ea, end_ea=end_ea):
            for xref in idautils.XrefsFrom(current):
                if xref.type == 21:  # skip ordinary instruction flow
                    continue
                t_str = _xref_type_str(xref.type)
                if type_filt and type_filt not in t_str.lower():
                    continue
                target_func = ida_funcs.get_func(xref.to)
                tname = ida_funcs.get_func_name(target_func.start_ea) if target_func else (
                    ida_name.get_name(xref.to) if hasattr(ida_name, 'get_name') else None
                )
                if matcher and not matcher(tname or ""):
                    continue
                key = (current, xref.to, xref.type)
                if key not in seen:
                    seen.add(key)
                    refs.append({
                        "from_ea": hex(current),
                        "to_ea": hex(xref.to),
                        "to_module_rva": _format_module_rva_inner(xref.to),
                        "to_func": tname,
                        "to_func_ea": hex(target_func.start_ea) if target_func else None,
                        "type": t_str,
                    })
        return {
            "ea": hex(ea),
            "module_rva": _format_module_rva_inner(ea),
            "xrefs_from": refs,
            "count": len(refs),
        }
    return safe_read(_inner)


def get_strings(filter_regex=None, offset=0, limit=MAX_STRINGS, start_ea=None, end_ea=None, refresh=False):
    """Get strings in the binary with regex/range filtering and full pagination beyond 2000."""
    offset = bounded_int(0 if offset is None else offset, 'offset', 0, 2 ** 31 - 1)
    limit = bounded_int(MAX_STRINGS if limit is None else limit, 'limit', 1, 10000)
    matcher = _compile_text_matcher(filter_regex)
    def _inner():
        snapshot, cached = _strings_snapshot_inner(refresh)
        result = []
        matched_total = 0
        for str_ea, str_len, text in snapshot:
            if start_ea is not None and str_ea < start_ea:
                continue
            if end_ea is not None and str_ea >= end_ea:
                continue
            if matcher and not matcher(text):
                continue
            if offset <= matched_total < offset + limit:
                result.append({
                    "ea": hex(str_ea),
                    "module_rva": _format_module_rva_inner(str_ea),
                    "value": text,
                    "length": str_len,
                })
            matched_total += 1
        return {
            "strings": result,
            "offset": offset,
            "limit": limit,
            "returned": len(result),
            "total": matched_total,
            "truncated": (offset + len(result)) < matched_total,
            "cached": cached,
        }
    return safe_read(_inner)

def get_imports():
    """Get all imported functions grouped by module."""
    def _inner():
        modules = {}
        nimps = ida_nalt.get_import_module_qty()
        for i in range(nimps):
            mod_name = ida_nalt.get_import_module_name(i)
            if not mod_name:
                continue
            entries = []
            def cb(ea, name, ordinal):
                entries.append({
                    "ea": hex(ea) if ea else None,
                    "name": name if name else f"ordinal_{ordinal}",
                    "ordinal": ordinal,
                })
                return True
            ida_nalt.enum_import_names(i, cb)
            modules[mod_name] = entries
        return {"imports": modules, "module_count": nimps}
    return safe_read(_inner)

def get_exports():
    """Get all exported functions."""
    def _inner():
        exports = []
        for i in range(ida_entry.get_entry_qty()):
            ordinal = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ordinal)
            name = ida_entry.get_entry_name(ordinal)
            exports.append({"ea": hex(ea), "name": name, "ordinal": ordinal})
        return {"exports": exports, "count": len(exports)}
    return safe_read(_inner)

def get_segments():
    """Get all segments."""
    def _inner():
        segs = []
        for seg in idautils.Segments():
            s = ida_segment.getseg(seg)
            segs.append({
                "ea": hex(s.start_ea),
                "end_ea": hex(s.end_ea),
                "name": ida_segment.get_segm_name(s),
                "size": s.size(),
                "perm": f"{'r' if s.perm & ida_segment.SEGPERM_READ else '-'}{'w' if s.perm & ida_segment.SEGPERM_WRITE else '-'}{'x' if s.perm & ida_segment.SEGPERM_EXEC else '-'}",
            })
        return {"segments": segs, "count": len(segs)}
    return safe_read(_inner)

def _is_bad_type_size(sz):
    bad_sz = getattr(ida_typeinf, "BADSIZE", (1 << 64) - 1)
    return not isinstance(sz, int) or sz < 0 or sz == bad_sz or sz >= (1 << 62)


def _safe_tinfo_size(tif, default=None):
    sz = tif.get_size()
    return default if _is_bad_type_size(sz) else sz


def _safe_udm_byte_size(bit_size, default=None):
    return default if _is_bad_type_size(bit_size) else (bit_size // 8)


def _is_empty_udt_tinfo(tif):
    if callable(getattr(tif, "is_empty_udt", None)):
        try:
            return bool(tif.is_empty_udt())
        except Exception:
            pass
    if callable(getattr(tif, "get_udt_nmembers", None)):
        try:
            n = tif.get_udt_nmembers()
            if isinstance(n, int) and n >= 0:
                return n == 0
        except Exception:
            pass
    if callable(getattr(ida_typeinf, "udt_type_data_t", None)) and callable(getattr(tif, "get_udt_details", None)):
        try:
            udt = ida_typeinf.udt_type_data_t()
            if tif.get_udt_details(udt):
                return len(udt) == 0
        except Exception:
            pass
    return False


def get_structs():
    """Get all defined structures."""
    def _inner():
        structs = []
        til = ida_typeinf.get_idati()
        for ordinal in range(1, ida_typeinf.get_ordinal_limit(til)):
            tif = ida_typeinf.tinfo_t()
            if not tif.get_numbered_type(til, ordinal):
                continue
            if tif.is_struct() or tif.is_union():
                structs.append({
                    "id": ordinal,
                    "name": ida_typeinf.get_numbered_type_name(til, ordinal),
                    "size": _safe_tinfo_size(tif, None),
                    "is_union": tif.is_union(),
                })
        return {"structs": structs, "count": len(structs)}
    return safe_read(_inner)

def get_struct_details(name_or_id):
    """Get struct members with offsets and types."""
    if isinstance(name_or_id, str):
        name_or_id = _text_arg(name_or_id, 'name', 256)
    else:
        name_or_id = bounded_int(name_or_id, 'id', 1, 2 ** 31 - 1)
    def _inner():
        til = ida_typeinf.get_idati()
        tif = ida_typeinf.tinfo_t()
        if isinstance(name_or_id, str):
            sid = ida_typeinf.get_type_ordinal(til, name_or_id)
            found = tif.get_named_type(til, name_or_id)
        else:
            sid = name_or_id
            found = tif.get_numbered_type(til, sid)
        if not found or not (tif.is_struct() or tif.is_union()):
            return {"error": f"Structure not found: {name_or_id}"}
        sname = tif.get_type_name() or str(name_or_id)
        ssize = _safe_tinfo_size(tif, None)
        members = []
        udt = ida_typeinf.udt_type_data_t()
        if tif.get_udt_details(udt):
            for member in udt:
                moff = member.offset // 8
                members.append({
                    "name": member.name,
                    "offset": hex(moff),
                    "offset_dec": moff,
                    "size": _safe_udm_byte_size(member.size, None),
                    "type": str(member.type),
                })
        return {"name": sname, "id": sid, "size": ssize, "members": members, "count": len(members)}
    return safe_read(_inner)

def get_enums():
    """Get all enums."""
    def _inner():
        enums = []
        til = ida_typeinf.get_idati()
        for ordinal in range(1, ida_typeinf.get_ordinal_limit(til)):
            tif = ida_typeinf.tinfo_t()
            if not tif.get_numbered_type(til, ordinal) or not tif.is_enum():
                continue
            details = ida_typeinf.enum_type_data_t()
            count = len(details) if tif.get_enum_details(details) else 0
            enums.append({
                "id": ordinal,
                "name": ida_typeinf.get_numbered_type_name(til, ordinal),
                "width": _safe_tinfo_size(tif, None),
                "count": count,
            })
        return {"enums": enums, "count": len(enums)}
    return safe_read(_inner)

def get_enum_details(name_or_id):
    """Get enum members with values."""
    if isinstance(name_or_id, str):
        name_or_id = _text_arg(name_or_id, 'name', 256)
    else:
        name_or_id = bounded_int(name_or_id, 'id', 1, 2 ** 31 - 1)
    def _inner():
        til = ida_typeinf.get_idati()
        tif = ida_typeinf.tinfo_t()
        if isinstance(name_or_id, str):
            eid = ida_typeinf.get_type_ordinal(til, name_or_id)
            found = tif.get_named_type(til, name_or_id)
        else:
            eid = name_or_id
            found = tif.get_numbered_type(til, eid)
        if not found or not tif.is_enum():
            return {"error": f"Enum not found: {name_or_id}"}
        ename = tif.get_type_name() or str(name_or_id)
        members = []
        details = ida_typeinf.enum_type_data_t()
        if tif.get_enum_details(details):
            for member in details:
                members.append({
                    "name": member.name,
                    "value": member.value,
                    "value_hex": hex(member.value),
                })
        return {"name": ename, "id": eid, "members": members, "count": len(members)}
    return safe_read(_inner)

def find_func_by_name(name):
    """Find function by name (exact or partial match)."""
    name = _text_arg(name, 'name', 1024)
    def _inner():
        results = []
        for ea in idautils.Functions():
            fname = ida_funcs.get_func_name(ea)
            if fname and (name in fname or name.lower() in fname.lower()):
                results.append({"ea": hex(ea), "name": fname})
        return {"results": results, "count": len(results)}
    return safe_read(_inner)

_HEX_PATTERN_TOKEN_RE = re.compile(r'^(?:\?|\?\?|(?:[0-9a-fA-F]{2})+)$')

def search_bytes(pattern, start_ea=None, max_results=50):
    """Search for byte pattern. Pattern format: 'E8 ?? ?? ?? ?? 48 8B' where ?? = wildcard."""
    pattern = _text_arg(pattern, 'pattern', 2048)
    max_results = bounded_int(max_results, 'max_results', 1, 10000)
    tokens = pattern.split()
    if not tokens or not all(_HEX_PATTERN_TOKEN_RE.fullmatch(tok) for tok in tokens):
        raise ValueError("pattern must consist of hexadecimal bytes (e.g. '48 8B') and '?' / '??' wildcards")
    norm_bytes = []
    for tok in tokens:
        if tok in ('?', '??'):
            norm_bytes.append('?')
        else:
            for idx in range(0, len(tok), 2):
                norm_bytes.append(tok[idx:idx + 2].upper())
    if not norm_bytes or len(norm_bytes) > 512:
        raise ValueError("pattern must consist of 1 to 512 hexadecimal bytes and '?' / '??' wildcards")
    ida_pattern = ' '.join(norm_bytes)
    def _inner():
        try:
            import ida_ida
        except Exception:
            ida_ida = None
        s_ea = start_ea if start_ea else (ida_ida.inf_get_min_ea() if hasattr(ida_ida, 'inf_get_min_ea') else 0)
        max_ea = ida_ida.inf_get_max_ea() if hasattr(ida_ida, 'inf_get_max_ea') else 0xFFFFFFFF
        results = []
        current = s_ea
        for _ in range(max_results):
            if hasattr(ida_bytes, 'find_bytes'):
                found = ida_bytes.find_bytes(
                    ida_pattern,
                    current,
                    range_end=max_ea,
                    flags=ida_bytes.BIN_SEARCH_FORWARD | ida_bytes.BIN_SEARCH_NOSHOW,
                    radix=16,
                )
            else:
                import ida_search
                found = ida_search.find_binary(
                    current, max_ea, ida_pattern, 16, ida_search.SEARCH_DOWN
                )
            if found == idc.BADADDR:
                break
            func = ida_funcs.get_func(found)
            results.append({
                "ea": hex(found),
                "func": ida_funcs.get_func_name(func.start_ea) if func else None,
                "func_ea": hex(func.start_ea) if func else None,
            })
            current = found + 1
        return {"pattern": pattern, "results": results, "count": len(results)}
    return safe_read(_inner)

def read_bytes(ea, size):
    """Read raw bytes at address."""
    size = bounded_int(size, 'size', 1, MAX_TRANSFER)
    def _inner():
        data = ida_bytes.get_bytes(ea, size)
        if data is None:
            return {"error": f"Cannot read {size} bytes at {hex(ea)}"}
        hex_str = ' '.join(f'{b:02X}' for b in data)
        ascii_preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:256])
        return {"ea": hex(ea), "size": len(data), "hex": hex_str, "ascii": ascii_preview}
    return safe_read(_inner)

def get_names(filter_str=None, max_count=1000, offset=0, limit=None, start_ea=None, end_ea=None):
    """List named items (functions, data labels, etc.) with pagination beyond 1000 and range/regex filters."""
    eff_limit = bounded_int(limit if limit is not None else max_count, 'limit', 1, 10000)
    offset = bounded_int(offset, 'offset', 0, 2 ** 31 - 1)
    matcher = _compile_text_matcher(filter_str)
    def _inner():
        names = []
        matched_total = 0
        for ea, name in idautils.Names():
            if start_ea is not None and ea < start_ea:
                continue
            if end_ea is not None and ea >= end_ea:
                continue
            if matcher and not matcher(name):
                continue
            if offset <= matched_total < offset + eff_limit:
                names.append({
                    "ea": hex(ea),
                    "module_rva": _format_module_rva_inner(ea),
                    "name": name,
                })
            matched_total += 1
        return {
            "names": names,
            "offset": offset,
            "limit": eff_limit,
            "returned": len(names),
            "count": len(names),
            "total": matched_total,
            "truncated": (offset + len(names)) < matched_total,
        }
    return safe_read(_inner)


_C_CPP_RESERVED_IDENTS = frozenset({
    "auto", "bool", "break", "case", "catch", "char", "class", "const", "constexpr", "continue",
    "default", "delete", "do", "double", "dynamic_cast", "else", "enum", "explicit", "export",
    "extern", "false", "float", "for", "friend", "goto", "if", "inline", "int", "long", "mutable",
    "namespace", "new", "noexcept", "nullptr", "operator", "private", "protected", "public",
    "register", "reinterpret_cast", "return", "short", "signed", "sizeof", "static",
    "static_assert", "static_cast", "struct", "switch", "template", "this", "thread_local",
    "throw", "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using",
    "virtual", "void", "volatile", "wchar_t", "while",
})


def _format_vtable_member_from_proto(proto_str, field_name):
    """Convert an IDA function prototype string into a valid C function pointer field, or None."""
    if not proto_str or not isinstance(proto_str, str):
        return None
    cleaned = re.sub(
        r'\b__(?:fastcall|thiscall|cdecl|stdcall|vectorcall|usercall|userpurge|hidden|return_ptr|struct_ptr)\b',
        ' ',
        proto_str,
    )
    cleaned = re.sub(r'@<[^>]+>', '', cleaned)
    m = re.match(r'^\s*(.+?)\s*\((.*)\)\s*;?\s*$', cleaned)
    if not m:
        return None
    ret_type = re.sub(r'\s+', ' ', m.group(1)).strip()
    args_str = re.sub(r'\bthis\b', 'self', re.sub(r'\s+', ' ', m.group(2)).strip()) or "void *self"
    if not ret_type or any(tok in ret_type for tok in ('::', '<', '>')) or any(tok in args_str for tok in ('::', '<', '>')):
        return None
    return f"    {ret_type} (*{field_name})({args_str});"


def get_vtable(ea, max_entries=256):
    """Read vtable at address — follows consecutive function pointers with prototypes and offsets."""
    max_entries = bounded_int(max_entries if max_entries is not None else 256, 'max_entries', 1, 1024)
    def _inner():
        try:
            import ida_ida
        except Exception:
            ida_ida = None
        is_64 = ida_ida.inf_is_64bit() if hasattr(ida_ida, 'inf_is_64bit') else True
        procname = (ida_ida.inf_get_procname() if hasattr(ida_ida, 'inf_get_procname') else "").lower()
        is_arm32 = (not is_64) and procname.startswith("arm")
        ptr_size = 8 if is_64 else 4
        bad_addr = getattr(idc, 'BADADDR', ida_idaapi.BADADDR)
        entries = []
        current = ea
        for i in range(max_entries):
            raw_ptr = ida_bytes.get_qword(current) if is_64 else ida_bytes.get_dword(current)
            if raw_ptr == 0 or raw_ptr == bad_addr or raw_ptr == ida_idaapi.BADADDR:
                break
            is_thumb = bool(is_arm32 and (raw_ptr & 1))
            ptr = (raw_ptr & ~1) if is_thumb else raw_ptr
            func = ida_funcs.get_func(ptr)
            if not func:
                # Also accept executable code pointers even if function boundaries aren't created yet
                flags = ida_bytes.get_full_flags(ptr) if hasattr(ida_bytes, 'get_full_flags') else ida_bytes.get_flags(ptr)
                if not ida_bytes.is_code(flags):
                    break
            fname = ida_funcs.get_func_name(func.start_ea) if func else (
                (ida_name.get_name(ptr) if hasattr(ida_name, 'get_name') else None) or f"sub_{ptr:x}"
            )
            demangled = None
            try:
                demangled = ida_name.demangle_name(fname, 0) if hasattr(ida_name, 'demangle_name') else None
            except Exception:
                pass
            proto = None
            if hasattr(ida_typeinf, 'tinfo_t') and hasattr(ida_nalt, 'get_tinfo'):
                try:
                    tinfo = ida_typeinf.tinfo_t()
                    if ida_nalt.get_tinfo(tinfo, ptr):
                        proto = str(tinfo)
                except Exception:
                    proto = None
            entry_obj = {
                "index": i,
                "offset": hex(i * ptr_size),
                "offset_dec": i * ptr_size,
                "ea": hex(current),
                "target": hex(ptr),
                "target_module_rva": _format_module_rva_inner(ptr),
                "name": fname,
                "demangled": demangled,
                "prototype": proto,
                "func_size": func.size() if func else None,
            }
            if is_thumb:
                entry_obj["thumb"] = True
            entries.append(entry_obj)
            current += ptr_size
        return {
            "vtable_ea": hex(ea),
            "vtable_module_rva": _format_module_rva_inner(ea),
            "ptr_size": ptr_size,
            "entries": entries,
            "count": len(entries),
        }
    return safe_read(_inner)


def create_vtable_struct_api(ea, struct_name=None, max_entries=256, name=None):
    """Create or update a C structure with typed function pointer members for a vtable at `ea`."""
    if name is not None and not isinstance(name, str):
        raise ValueError("name must be a string")
    if struct_name is not None and not isinstance(struct_name, str):
        raise ValueError("struct_name must be a string")
    max_entries = bounded_int(max_entries, 'max_entries', 1, 4096)
    vt = get_vtable(ea, max_entries=max_entries)
    entries = vt.get("entries", [])
    if not entries:
        return {"success": False, "error": f"No valid vtable entries found at {hex(ea)}"}
    sname = (name or struct_name or "").strip() or f"VTable_{ea:X}"
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', sname) or sname in _C_CPP_RESERVED_IDENTS:
        raise ValueError("Invalid struct name")
    typed_fields = []
    generic_fields = []
    seen_field_names = set()
    has_custom_proto = False
    for entry in entries:
        idx = entry["index"]
        raw_name = entry.get("name") or f"vfunc_{idx}"
        clean = re.sub(r'[^A-Za-z0-9_]', '_', raw_name).strip('_') or f"vfunc_{idx}"
        if clean[0].isdigit() or clean in _C_CPP_RESERVED_IDENTS:
            clean = "fn_" + clean
        if clean in seen_field_names:
            clean = f"{clean}_{idx}"
        seen_field_names.add(clean)
        generic_decl = f"    void *(*{clean})(void *self);"
        typed_decl = _format_vtable_member_from_proto(entry.get("prototype"), clean)
        if typed_decl:
            has_custom_proto = True
            typed_fields.append(typed_decl)
        else:
            typed_fields.append(generic_decl)
        generic_fields.append(generic_decl)
    c_decl = f"struct {sname} {{\n" + "\n".join(typed_fields) + "\n};"
    res = create_struct(c_decl, replace=True)
    if has_custom_proto and not res.get("success"):
        c_decl = f"struct {sname} {{\n" + "\n".join(generic_fields) + "\n};"
        res = create_struct(c_decl, replace=True)
    res["vtable_ea"] = hex(ea)
    res["struct_name"] = sname
    res["entry_count"] = len(entries)
    res["c_declaration"] = c_decl
    return res


def decompile_batch(ea_list, output_path=None, fmt="json"):
    """Decompile multiple functions at once and optionally save results to a JSON or C file."""
    out_path = _validate_trusted_file_path(output_path, write=True) if output_path else None
    results = []
    succeeded = 0
    for item in ea_list:
        ea = parse_ea(item) if not isinstance(item, int) else item
        r = get_pseudocode(ea)
        results.append(r)
        if not r.get("error"):
            succeeded += 1
    out = {
        "results": results,
        "count": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
    }
    if out_path:
        os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
        if str(fmt).lower() == "c" or out_path.lower().endswith((".c", ".cc", ".cpp", ".h")):
            chunks = []
            for r in results:
                chunks.append(f"// === Function: {r.get('name', 'unknown')} @ {r.get('ea', '?')} ===")
                if r.get("error"):
                    chunks.append(f"// ERROR: {r['error']}\n")
                else:
                    chunks.append(r.get("pseudocode", "") + "\n")
            with open(out_path, "w", encoding="utf-8") as f:
                f.write("\n".join(chunks))
        else:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(out, f, indent=2, ensure_ascii=False)
        out["saved_to"] = out_path
    return out

def get_func_details(ea):
    """Get detailed function info: calling convention, frame, flags."""
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        name = ida_funcs.get_func_name(ea)
        flags = f.flags
        flag_names = []
        if flags & ida_funcs.FUNC_NORET: flag_names.append("NORET")
        if flags & ida_funcs.FUNC_LIB: flag_names.append("LIB")
        if flags & ida_funcs.FUNC_THUNK: flag_names.append("THUNK")
        if flags & ida_funcs.FUNC_FRAME: flag_names.append("FRAME")
        tinfo = ida_typeinf.tinfo_t()
        proto = None
        if ida_nalt.get_tinfo(tinfo, ea):
            proto = str(tinfo)
        cmt = idc.get_func_cmt(ea, True) or idc.get_func_cmt(ea, False)
        return {
            "ea": hex(ea), "name": name, "start": hex(f.start_ea), "end": hex(f.end_ea),
            "size": f.size(), "flags": flag_names, "prototype": proto, "comment": cmt,
            "frame_size": idc.get_frame_size(ea),
        }
    return safe_read(_inner)

def save_database():
    """Save the IDA database."""
    def _inner():
        import ida_loader
        ok = bool(ida_loader.save_database(None, 0))
        return {"success": ok, "message": "Database saved" if ok else "IDA refused to save the database"}
    return safe_write(_inner)

def wait_for_analysis():
    """Wait for auto-analysis to complete."""
    def _inner():
        ida_auto.auto_wait()
        return {"success": True, "message": "Analysis complete"}
    return safe_read(_inner)

def set_color(ea, color_rgb):
    """Set background color of an address (RGB as int, e.g. 0x00FF00 for green)."""
    color_rgb = bounded_int(color_rgb, 'color', 0, 0xFFFFFFFF)
    def _inner():
        if callable(getattr(ida_bytes, "is_mapped", None)) and not ida_bytes.is_mapped(ea):
            raise ValueError(f"Address {hex(ea)} is not mapped")
        idc.set_color(ea, idc.CIC_ITEM, color_rgb)
        return {"success": True, "ea": hex(ea), "color": hex(color_rgb)}
    return safe_write(_inner)

def make_function(ea):
    """Create a function at address."""
    def _inner():
        ok = ida_funcs.add_func(ea)
        return {"success": ok, "ea": hex(ea)}
    return safe_write(_inner)

def delete_function(ea):
    """Delete function at address."""
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        ok = ida_funcs.del_func(f.start_ea)
        return {"success": ok, "ea": hex(ea)}
    return safe_write(_inner)

_C_IDENT_RE = re.compile(r'^[A-Za-z_$][A-Za-z0-9_$]*$')


def _ident_arg(value, name, max_len=256, *, c_strict=False, forbid_reserved=False):
    if not isinstance(value, str) or not value or len(value) > max_len or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty identifier of at most {max_len} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{name} must not contain whitespace or control characters")
    if c_strict and not _C_IDENT_RE.fullmatch(value):
        raise ValueError(f"{name} must be a valid C identifier")
    if forbid_reserved and value in _C_CPP_RESERVED_IDENTS:
        raise ValueError(f"{name} cannot use reserved C/C++ keyword '{value}'")
    return value


def add_struct_member_api(struct_name, member_name, offset, size, type_str=None):
    """Add a member to an existing structure."""
    struct_name = _ident_arg(struct_name, 'struct', 256)
    member_name = _ident_arg(member_name, 'member', 256, c_strict=True, forbid_reserved=True)
    if type_str is not None:
        if not isinstance(type_str, str) or "\x00" in type_str:
            raise ValueError("type must be a string without NUL bytes")
        if type_str != "":
            type_str = _c_decl_arg(type_str, "type")
    size = bounded_int(size, 'size', 1, MAX_TRANSFER)
    offset = bounded_int(offset, 'offset', -1, MAX_TRANSFER)
    def _inner():
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(ida_typeinf.get_idati(), struct_name) or not (tif.is_struct() or tif.is_union()):
            return {"error": f"Structure '{struct_name}' not found"}
        member_type = ida_typeinf.tinfo_t()
        if type_str:
            ida_typeinf.parse_decl(member_type, None, type_str.rstrip(';') + ';', ida_typeinf.PT_TYP | ida_typeinf.PT_SIL)
            if member_type.empty():
                return {"error": f"Cannot parse member type: {type_str}"}
            if _safe_tinfo_size(member_type, None) != size:
                return {"error": "Member type size does not match the requested size"}
        else:
            member_type = ida_typeinf.tinfo_t({1: ida_typeinf.BTF_UINT8, 2: ida_typeinf.BTF_UINT16,
                4: ida_typeinf.BTF_UINT32, 8: ida_typeinf.BTF_UINT64}.get(size, ida_typeinf.BTF_UINT8))
            if size not in (1, 2, 4, 8):
                element = ida_typeinf.tinfo_t(member_type)
                if not member_type.create_array(element, size):
                    return {"error": "Cannot create member array type"}
        if offset == -1:
            if tif.is_union() or _is_empty_udt_tinfo(tif):
                actual_offset = 0
            else:
                cur_sz = _safe_tinfo_size(tif, 0)
                actual_offset = 0 if cur_sz >= MAX_TRANSFER else cur_sz
        else:
            actual_offset = offset
        tif.add_udm(member_name, member_type, actual_offset * 8)
        members = get_struct_details(struct_name).get('members', [])
        ok = any(m['name'] == member_name and m['offset_dec'] == actual_offset and m['size'] == size for m in members)
        return {"success": ok, "struct": struct_name, "member": member_name, "offset": hex(actual_offset)}
    return safe_write(_inner)

def _comment_arg(value, name="comment", max_len=65536):
    if not isinstance(value, str) or len(value) > max_len or "\x00" in value:
        raise ValueError(f"{name} must be a string of at most {max_len} characters without NUL bytes")
    return value


def create_enum_api(name, width=4):
    """Create a new enum."""
    name = _ident_arg(name, 'name', 256, c_strict=True, forbid_reserved=True)
    width_checked = bounded_int(width, 'width', 1, 8)
    def _inner():
        if width_checked not in (1, 2, 4, 8):
            return {"error": "Enum width must be 1, 2, 4 or 8 bytes"}
        if idc.get_enum(name) != idc.BADADDR:
            return {"error": f"Enum '{name}' already exists"}
        eid = idc.add_enum(-1, name, 0)
        if eid == idc.BADADDR:
            return {"error": f"Failed to create enum '{name}'"}
        idc.set_enum_width(eid, width_checked)
        if idc.get_enum_width(eid) != width_checked:
            idc.del_enum(eid)
            return {"error": "IDA refused the enum width"}
        return {"success": idc.get_enum_width(eid) == width_checked, "name": name, "id": eid, "width": width_checked}
    return safe_write(_inner)

def add_enum_member_api(enum_name, member_name, value):
    """Add a member to an existing enum."""
    enum_name = _ident_arg(enum_name, 'enum', 256)
    member_name = _ident_arg(member_name, 'member', 256, c_strict=True, forbid_reserved=True)
    value = bounded_int(value, 'value', -(1 << 63), (1 << 64) - 1)
    def _inner():
        eid = idc.get_enum(enum_name)
        if eid == idc.BADADDR:
            return {"error": f"Enum '{enum_name}' not found"}
        if callable(getattr(idc, "get_enum_width", None)):
            width = idc.get_enum_width(eid)
            if isinstance(width, int) and width in (1, 2, 4, 8):
                bits = 8 * width
                if not (-(1 << (bits - 1)) <= value < (1 << bits)):
                    raise ValueError(f"Value {value} does not fit in {width}-byte enum '{enum_name}'")
        err = idc.add_enum_member(eid, member_name, value)
        if err != 0:
            return {"error": f"Failed to add member (error code {err})"}
        return {"success": True, "enum": enum_name, "member": member_name, "value": value}
    return safe_write(_inner)

# ─── Effector Functions (Write API) ──────────────────────────────────────────

def rename_function(ea, new_name):
    """Rename function at ea."""
    new_name = _ident_arg(new_name, 'name', 1024, forbid_reserved=True)
    def _inner():
        func = ida_funcs.get_func(ea)
        if not func or func.start_ea != ea:
            return {"error": "Address must be a function start"}
        if callable(getattr(ida_name, "validate_name", None)) and hasattr(ida_name, "VNT_IDENT"):
            if ida_name.validate_name(new_name, ida_name.VNT_IDENT) != new_name:
                raise ValueError("Invalid IDA function name")
        if callable(getattr(ida_name, "get_name_ea", None)):
            owner = ida_name.get_name_ea(ida_idaapi.BADADDR, new_name)
            if isinstance(owner, int) and owner not in (ida_idaapi.BADADDR, ea):
                return {"success": False, "error": f"Name '{new_name}' already exists"}
        ok = ida_name.set_name(ea, new_name, ida_name.SN_NOWARN)
        ok = bool(ok) and ida_name.get_name(ea) == new_name
        if ok:
            _mark_func_cfunc_dirty_inner(ea)
        return {"success": ok, "ea": hex(ea), "new_name": new_name}
    return safe_write(_inner)

def set_function_comment(ea, comment, repeatable=True):
    """Set comment on function."""
    comment = _comment_arg(comment, "comment")
    repeatable = _req_bool(repeatable, "repeatable")
    def _inner():
        if callable(getattr(ida_funcs, "get_func", None)):
            func = ida_funcs.get_func(ea)
            if not func or func.start_ea != ea:
                return {"error": "Address must be a function start"}
        ok = idc.set_func_cmt(ea, comment, repeatable)
        ok = bool(ok) and (idc.get_func_cmt(ea, repeatable) or "") == comment
        return {"success": ok, "ea": hex(ea), "comment": comment}
    return safe_write(_inner)

def set_address_comment(ea, comment, repeatable=False):
    """Set inline comment at address."""
    comment = _comment_arg(comment, "comment")
    repeatable = _req_bool(repeatable, "repeatable")
    def _inner():
        if callable(getattr(ida_bytes, "is_mapped", None)) and not ida_bytes.is_mapped(ea):
            raise ValueError(f"Address {hex(ea)} is not mapped")
        ok = idc.set_cmt(ea, comment, repeatable)
        ok = bool(ok) and (idc.get_cmt(ea, repeatable) or "") == comment
        return {"success": ok, "ea": hex(ea), "comment": comment}
    return safe_write(_inner)

def rename_local_var(func_ea, old_name, new_name):
    """Rename a local variable in a decompiled function."""
    old_name = _ident_arg(old_name, 'old', 256)
    new_name = _ident_arg(new_name, 'new', 256, c_strict=True, forbid_reserved=True)
    if not HAS_HEXRAYS:
        return {"error": "Hex-Rays decompiler is not available"}
    def _inner():
        try:
            cfunc = ida_hexrays.decompile(func_ea)
        except ida_hexrays.DecompilationFailure as e:
            return {"error": f"Decompilation failed: {str(e)}"}
        if cfunc is None:
            return {"error": "Decompilation returned None"}
        if not any(lv.name == old_name for lv in cfunc.lvars):
            available = [lv.name for lv in cfunc.lvars]
            return {"error": f"Variable '{old_name}' not found", "available_vars": available}
        if any(lv.name == new_name and lv.name != old_name for lv in cfunc.lvars):
            return {"error": "Another variable already has the requested name"}
        ok = bool(ida_hexrays.rename_lvar(cfunc.entry_ea, old_name, new_name))
        ida_hexrays.mark_cfunc_dirty(cfunc.entry_ea)
        refreshed = ida_hexrays.decompile(cfunc.entry_ea)
        ok = ok and any(lv.name == new_name for lv in refreshed.lvars)
        return {"success": ok, "ea": hex(func_ea), "old": old_name, "new": new_name}
    return safe_write(_inner)

def _c_decl_arg(value, name="declaration"):
    if not isinstance(value, str) or "\x00" in value or len(value) > 65536 or not value.strip(" \t\r\n;"):
        raise ValueError(f"{name} must be a non-empty C declaration")
    return value


def _parse_decls_rollback_on_error_inner(c_decl, flags):
    til = None
    existing_ords = None
    if (
        callable(getattr(ida_typeinf, "get_idati", None))
        and callable(getattr(ida_typeinf, "get_ordinal_limit", None))
        and callable(getattr(ida_typeinf, "get_numbered_type_name", None))
        and callable(getattr(ida_typeinf, "del_numbered_type", None))
    ):
        try:
            til = ida_typeinf.get_idati()
            old_limit = ida_typeinf.get_ordinal_limit(til)
            existing_ords = {o for o in range(1, old_limit) if ida_typeinf.get_numbered_type_name(til, o)}
        except Exception:
            til, existing_ords = None, None
    count = idc.parse_decls(c_decl, flags | getattr(idc, "PT_SIL", getattr(ida_typeinf, "PT_SIL", 0)))
    if count != 0 and til is not None and existing_ords is not None:
        try:
            new_limit = ida_typeinf.get_ordinal_limit(til)
            for ord_i in range(1, new_limit):
                if ord_i not in existing_ords and ida_typeinf.get_numbered_type_name(til, ord_i):
                    ida_typeinf.del_numbered_type(til, ord_i)
        except Exception:
            pass
    return count


def create_struct(c_definition, replace=False):
    """Create a structure from C syntax."""
    c_definition = _c_decl_arg(c_definition, "definition")
    replace = _req_bool(replace, "replace")
    def _inner():
        try:
            flags = getattr(idc, 'PT_TYP', 1)
            if replace:
                flags |= getattr(idc, 'PT_REPLACE', 0x80)
            count = _parse_decls_rollback_on_error_inner(c_definition, flags)
        except Exception as e:
            return {"error": f"Parse error: {str(e)}", "input": c_definition}
        if count != 0:
            return {"success": False, "error": "C declaration parsing failed", "parse_errors": count}
        return {"success": True, "parse_errors": 0, "definition": c_definition}
    return safe_write(_inner)

def set_func_type(ea, type_str):
    """Apply type/prototype to a function."""
    type_str = _c_decl_arg(type_str, "type")
    def _inner():
        if callable(getattr(ida_funcs, "get_func", None)):
            func = ida_funcs.get_func(ea)
            if not func or func.start_ea != ea:
                return {"error": "Address must be a function start", "ea": hex(ea)}
        result = idc.SetType(ea, type_str)
        if result:
            if HAS_HEXRAYS:
                ida_hexrays.clear_cached_cfuncs()
            return {"success": True, "ea": hex(ea), "type": type_str}
        return {"error": f"Failed to set type '{type_str}' at {hex(ea)}", "ea": hex(ea)}
    return safe_write(_inner)

_BATCH_FIELDS = {
    "rename-func": ("name",), "comment-func": ("comment",), "comment": ("comment",),
    "rename-var": ("old", "new"), "create-struct": ("definition",), "set-type": ("type",),
    "patch-bytes": ("bytes",), "patch-asm": ("assembly",),
}
_BATCH_REVERSIBLE = {"rename-func", "comment-func", "comment", "patch-bytes", "patch-asm"}
_BATCH_PATCH_OPS = {"patch-bytes", "patch-asm"}


def execute_batch(mutations, dry_run=False, mode="rollback"):
    """Prevalidate a bounded batch, then compensate supported values on failure.

    This is not an IDB transaction: analysis side effects and a process crash cannot
    be undone. Types and decompiler locals require explicit best_effort mode.
    """
    if type(dry_run) is not bool or mode not in ("rollback", "best_effort"):
        return {"status": "error", "success": False, "phase": "validation", "error": "Invalid dry_run or mode"}
    if not isinstance(mutations, list) or not 1 <= len(mutations) <= 256:
        return {"status": "error", "success": False, "phase": "validation", "error": "Provide 1 to 256 mutations"}

    def _inner():
        prepared = []
        planned_names = set()
        for i, mut in enumerate(mutations):
            try:
                if not isinstance(mut, dict) or not isinstance(mut.get("op"), str):
                    raise ValueError("Each mutation requires a string op")
                op = mut["op"]
                if op not in _BATCH_FIELDS:
                    raise ValueError("Unknown operation: " + op)
                if mode == "rollback" and op not in _BATCH_REVERSIBLE:
                    raise ValueError(op + " requires mode=best_effort; rollback is not supported")
                allowed = {"op", *_BATCH_FIELDS[op]}
                if op != "create-struct":
                    allowed.add("ea")
                if op in ("comment", "comment-func"):
                    allowed.add("repeatable")
                if op == "patch-asm":
                    allowed.add("nop_pad")
                if set(mut) - allowed:
                    raise ValueError("Unexpected mutation fields")
                for field in _BATCH_FIELDS[op]:
                    value = mut.get(field)
                    if not isinstance(value, str) or len(value) > 65536 or "\x00" in value:
                        raise ValueError("Invalid string field: " + field)
                    if field != "comment" and not value.strip():
                        raise ValueError("Empty field: " + field)
                    if field in ("type", "definition") and not value.strip(" \t\r\n;"):
                        raise ValueError(field + " must be a non-empty C declaration")
                item = dict(mut)
                if op != "create-struct":
                    ea_raw = mut.get("ea")
                    if isinstance(ea_raw, bool) or not isinstance(ea_raw, (str, int)):
                        raise ValueError("ea must be a hexadecimal or symbolic address string")
                    if isinstance(ea_raw, str):
                        if "\x00" in ea_raw:
                            raise ValueError("ea must not contain NUL bytes")
                        ea_str_clean = ea_raw.strip()
                        if not ea_str_clean or len(ea_str_clean) > 256:
                            raise ValueError("ea must be a non-empty address string")
                        ea = parse_ea(ea_str_clean)
                    else:
                        ea = parse_ea(ea_raw)
                    if ea == ida_idaapi.BADADDR or not ida_bytes.is_mapped(ea):
                        raise ValueError("Address is not mapped")
                    item["ea"] = ea
                    if op in ("rename-func", "comment-func", "rename-var", "set-type"):
                        function = ida_funcs.get_func(ea)
                        if not function or function.start_ea != ea:
                            raise ValueError("Address must be a function start")
                if op in ("comment", "comment-func"):
                    item["repeatable"] = mut.get("repeatable", op == "comment-func")
                    if type(item["repeatable"]) is not bool:
                        raise ValueError("repeatable must be boolean")
                if op == "rename-func":
                    name = _ident_arg(item["name"], "name", 1024, forbid_reserved=True)
                    if ida_name.validate_name(name, ida_name.VNT_IDENT) != name:
                        raise ValueError("Invalid IDA name")
                    owner = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
                    if owner not in (ida_idaapi.BADADDR, item["ea"]) or name in planned_names:
                        raise ValueError("Name already exists or is repeated in the batch")
                    planned_names.add(name)
                if op == "rename-var":
                    _ident_arg(item["old"], "old", 256)
                    _ident_arg(item["new"], "new", 256, c_strict=True, forbid_reserved=True)
                    if not HAS_HEXRAYS:
                        raise ValueError("Hex-Rays is not available")
                if op in _BATCH_PATCH_OPS:
                    item["new_bytes"] = _prepare_batch_patch_inner(item)
                    new_end = item["ea"] + len(item["new_bytes"]) // 2
                    if any(prev["op"] in _BATCH_PATCH_OPS and prev["ea"] < new_end
                           and item["ea"] < prev["ea"] + len(prev["new_bytes"]) // 2 for prev in prepared):
                        raise ValueError("Overlapping patch ranges in one batch")
                prepared.append(item)
            except Exception as exc:
                return {"status": "error", "success": False, "phase": "validation", "failed_at": i,
                        "error": str(exc), "applied": 0, "rollback_attempted": False}

        if dry_run:
            return {"status": "preview", "success": True, "mode": mode, "count": len(prepared), "applied": 0,
                    "plan": [dict(item, ea=hex(item["ea"])) if "ea" in item else item for item in prepared],
                    "limitations": "Preview checks shape, addresses and names; it does not parse types or modify IDB. Execution revalidates."}

        global _BATCH_UNDO_SEQ
        _BATCH_UNDO_SEQ += 1
        first_ea = next((it["ea"] for it in prepared if isinstance(it.get("ea"), int)), 0)
        batch_label = f"ph4ntom: batch #{_BATCH_UNDO_SEQ} @ {hex(first_ea)}"
        batch_undo_created = _create_undo_point_inner("batch", first_ea, label=batch_label)
        results, undo = [], []
        for i, item in enumerate(prepared):
            op, ea = item["op"], item.get("ea")
            try:
                # Capture immediately before each call, including a call that might
                # mutate and then raise. Reverse order restores repeated writes.
                if mode == "rollback":
                    undo.append((i, item, _batch_read_value(item)))
                if op == "rename-func":
                    result = {"success": bool(ida_name.set_name(ea, item["name"], ida_name.SN_NOWARN))}
                    result["success"] = result["success"] and ida_name.get_name(ea) == item["name"]
                elif op == "comment-func":
                    result = set_function_comment(ea, item["comment"], item["repeatable"])
                elif op == "comment":
                    result = set_address_comment(ea, item["comment"], item["repeatable"])
                elif op == "rename-var":
                    result = rename_local_var(ea, item["old"], item["new"])
                elif op == "create-struct":
                    result = create_struct(item["definition"])
                elif op in _BATCH_PATCH_OPS:
                    result = _apply_batch_patch_inner(item)
                else:
                    result = set_func_type(ea, item["type"])
                if not isinstance(result, dict) or result.get("error") or result.get("success") is not True:
                    raise RuntimeError(result.get("error", "IDA rejected operation") if isinstance(result, dict) else "Invalid operation result")
                results.append(result)
            except Exception as exc:
                rollback = _do_rollback(undo) if mode == "rollback" else []
                rb_complete = all(entry["success"] for entry in rollback) if undo else False
                if mode == "rollback" and (rb_complete or not undo):
                    _unwind_batch_undo_point_inner(
                        batch_undo_created,
                        batch_label,
                        bool(results) or any(entry.get("changed") for entry in rollback),
                    )
                return {"status": "error", "success": False, "phase": "execution", "mode": mode,
                        "failed_at": i, "error": str(exc), "completed_before_error": results,
                        "rollback_attempted": bool(undo), "rollback": rollback,
                        "rolled_back": sum(entry["success"] for entry in rollback),
                        "rollback_complete": rb_complete,
                        "state": "restored_values" if undo and rb_complete else "inspect_required"}
        return {"status": "ok", "success": True, "mode": mode, "results": results, "count": len(results)}

    return (safe_read if dry_run else safe_write)(_inner)


def _batch_read_value(item):
    ea, op = item["ea"], item["op"]
    if op in _BATCH_PATCH_OPS:
        return ida_bytes.get_bytes(ea, len(bytes.fromhex(item["new_bytes"])))
    if op == "rename-func":
        return ida_name.get_name(ea)
    getter = idc.get_func_cmt if op == "comment-func" else idc.get_cmt
    return getter(ea, item["repeatable"]) or ""


def _do_rollback(actions):
    """Return an independently verified result for every attempted restoration."""
    results = []
    for index, item, value in reversed(actions):
        entry = {"index": index, "op": item["op"], "success": False}
        try:
            if _batch_read_value(item) == value:
                entry.update(success=True, changed=False)
            else:
                if item["op"] in _BATCH_PATCH_OPS:
                    ok = value is not None
                    if ok:
                        ida_bytes.patch_bytes(item["ea"], value)
                        redecode_plan = item.get("redecode_span")
                        if redecode_plan is not None:
                            _redecode_patch_inner(
                                *redecode_plan,
                                extra_cmts=item.get("saved_cmts"),
                                func_snap=item.get("saved_func_meta"),
                            )
                        elif item["op"] == "patch-asm" and ida_bytes.is_code(ida_bytes.get_flags(item["ea"])):
                            _redecode_patch_inner(item["ea"], len(value))
                        else:
                            _mark_func_cfunc_dirty_inner(item["ea"])
                elif item["op"] == "rename-func":
                    ok = ida_name.set_name(item["ea"], value, ida_name.SN_NOWARN)
                else:
                    setter = idc.set_func_cmt if item["op"] == "comment-func" else idc.set_cmt
                    ok = setter(item["ea"], value, item["repeatable"])
                entry.update(success=bool(ok) and _batch_read_value(item) == value, changed=True)
                if not entry["success"]:
                    entry["error"] = "IDA rejected restoration or readback differed"
        except Exception as exc:
            entry["error"] = str(exc)
        results.append(entry)
    return results


# ─── Extended Sensor Functions ───────────────────────────────────────────────

def get_call_graph(ea, depth=3):
    """Get recursive call graph from function within a single main-thread read transaction."""
    depth = bounded_int(depth, 'depth', 1, 20)

    def _outer():
        visited = set()

        def _walk(addr, d):
            if d < 0 or len(visited) >= MAX_FUNCTIONS:
                return None
            f = ida_funcs.get_func(addr)
            if not f:
                return None
            start = f.start_ea
            if start in visited:
                return None
            visited.add(start)
            name = ida_funcs.get_func_name(start)
            children = []
            if d >= 1:
                callees = []
                seen = set()
                for current in _iter_func_items(f):
                    for xref in idautils.XrefsFrom(current):
                        if xref.type in (16, 17):  # Code_Far_Call, Code_Near_Call
                            tf = ida_funcs.get_func(xref.to)
                            if tf and tf.start_ea not in seen:
                                seen.add(tf.start_ea)
                                callees.append(tf.start_ea)
                for callee_ea in callees:
                    child = _walk(callee_ea, d - 1)
                    if child:
                        children.append(child)
            return {"ea": hex(start), "name": name, "calls": children, "call_count": len(children)}

        root = _walk(ea, depth)
        return root if root else {"error": f"No function at {hex(ea)}"}

    return safe_read(_outer)

def get_basic_blocks(ea):
    """Get basic blocks (CFG) of function."""
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        import ida_gdl
        fc = ida_gdl.FlowChart(f)
        blocks = []
        for block in fc:
            succs = [{"ea": hex(s.start_ea)} for s in block.succs()]
            preds = [{"ea": hex(p.start_ea)} for p in block.preds()]
            blocks.append({
                "start": hex(block.start_ea),
                "end": hex(block.end_ea),
                "size": block.end_ea - block.start_ea,
                "successors": succs,
                "predecessors": preds,
            })
        return {"ea": hex(ea), "name": ida_funcs.get_func_name(ea), "blocks": blocks, "count": len(blocks)}
    return safe_read(_inner)

def get_switch_info(ea):
    """Get switch/jump table info at address (supports 32/64-bit, PIC signed offsets, and multi-case targets)."""
    def _inner():
        import ida_nalt as _nalt
        si = _nalt.get_switch_info(ea)
        if not si:
            return {"error": f"No switch at {hex(ea)}"}
        bad_addr = getattr(idc, 'BADADDR', ida_idaapi.BADADDR)
        cases = []
        try:
            import ida_xref
            if hasattr(ida_xref, 'calc_switch_cases'):
                calc = ida_xref.calc_switch_cases(ea, si)
                if calc is not None and getattr(calc, 'targets', None) is not None:
                    nc = len(calc.targets)
                    for idx in range(nc):
                        vals = [int(v) for v in calc.cases[idx]] if idx < len(calc.cases) else [idx]
                        tgt = int(calc.targets[idx])
                        cases.append({
                            "index": idx,
                            "values": vals,
                            "target": hex(tgt) if tgt != bad_addr else None,
                        })
                    return {
                        "ea": hex(ea),
                        "cases": cases,
                        "count": len(cases),
                        "default": hex(si.defjump) if getattr(si, 'defjump', bad_addr) != bad_addr else None,
                    }
        except Exception:
            pass
        jt = si.jumps
        ncases = si.get_jtable_size()
        el_size = si.get_jtable_element_size() if hasattr(si, 'get_jtable_element_size') else 8
        shift = si.get_shift() if hasattr(si, 'get_shift') else 0
        elbase = getattr(si, 'elbase', 0) or 0
        flags = getattr(si, 'flags', 0) or 0
        is_signed = bool(flags & getattr(_nalt, 'SWI_SIGNED', 0x200))
        for i in range(ncases):
            slot_ea = jt + i * el_size
            if el_size == 1:
                raw = ida_bytes.get_byte(slot_ea)
                if is_signed and raw >= 0x80:
                    raw -= 0x100
            elif el_size == 2:
                raw = ida_bytes.get_word(slot_ea)
                if is_signed and raw >= 0x8000:
                    raw -= 0x10000
            elif el_size == 4:
                raw = ida_bytes.get_dword(slot_ea)
                if is_signed and raw >= 0x80000000:
                    raw -= 0x100000000
            else:
                raw = ida_bytes.get_qword(slot_ea) if hasattr(ida_bytes, 'get_qword') else idc.get_qword(slot_ea)
                if is_signed and raw >= (1 << 63):
                    raw -= (1 << 64)
            target = (elbase + (raw << shift)) if (elbase or shift or is_signed) else raw
            cases.append({"index": i, "values": [i], "target": hex(target) if target is not None else "indirect"})
        return {
            "ea": hex(ea),
            "cases": cases,
            "count": ncases,
            "default": hex(si.defjump) if getattr(si, 'defjump', bad_addr) != bad_addr else None,
        }
    return safe_read(_inner)

def get_comment_at(ea):
    """Read all comments at address."""
    def _inner():
        regular = idc.get_cmt(ea, False) or ""
        repeatable = idc.get_cmt(ea, True) or ""
        func_cmt = ""
        func_rep = ""
        f = ida_funcs.get_func(ea)
        if f and f.start_ea == ea:
            func_cmt = idc.get_func_cmt(ea, False) or ""
            func_rep = idc.get_func_cmt(ea, True) or ""
        return {
            "ea": hex(ea),
            "comment": regular, "repeatable_comment": repeatable,
            "func_comment": func_cmt, "func_repeatable_comment": func_rep,
        }
    return safe_read(_inner)

def search_text_in_disasm(text, max_results=50):
    """Search for text in disassembly listings."""
    text = _text_arg(text, 'text', 1024)
    max_results = bounded_int(max_results, 'max_results', 1, 10000)
    def _inner():
        import ida_ida, ida_search
        min_ea = ida_ida.inf_get_min_ea() if hasattr(ida_ida, 'inf_get_min_ea') else 0
        max_ea = ida_ida.inf_get_max_ea() if hasattr(ida_ida, 'inf_get_max_ea') else 0xFFFFFFFF
        results = []
        current = min_ea
        for _ in range(max_results):
            found = ida_search.find_text(current, 0, 0, text, ida_search.SEARCH_DOWN)
            if found == idc.BADADDR:
                break
            disasm = idc.generate_disasm_line(found, 0)
            func = ida_funcs.get_func(found)
            results.append({
                "ea": hex(found),
                "disasm": disasm,
                "func": ida_funcs.get_func_name(func.start_ea) if func else None,
            })
            current = idc.next_head(found, max_ea)
            if current == idc.BADADDR:
                break
        return {"text": text, "results": results, "count": len(results)}
    return safe_read(_inner)

def get_global_vars(max_count=500):
    """Get global variables (named data items)."""
    def _inner():
        gvars = []
        count = 0
        for ea, name in idautils.Names():
            if count >= max_count:
                break
            f = ida_funcs.get_func(ea)
            if f:
                continue  # skip function names
            seg = ida_segment.getseg(ea)
            if seg:
                sname = ida_segment.get_segm_name(seg)
                if sname in ('.text', '.plt', '.init', '.fini'):
                    continue
            size = idc.get_item_size(ea)
            gvars.append({"ea": hex(ea), "name": name, "size": size})
            count += 1
        return {"global_vars": gvars, "count": count, "truncated": count >= max_count}
    return safe_read(_inner)

def get_stack_vars(ea):
    """Get stack variables of function."""
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        frame = ida_typeinf.tinfo_t()
        if not frame.get_func_frame(f):
            return {"ea": hex(ea), "stack_vars": [], "count": 0}
        svars = []
        details = ida_typeinf.udt_type_data_t()
        if frame.get_udt_details(details):
            for member in details:
                moff = member.offset // 8
                svars.append({
                    "name": member.name,
                    "offset": hex(moff),
                    "offset_dec": moff,
                    "size": _safe_udm_byte_size(member.size, None),
                    "type": str(member.type),
                })
        return {"ea": hex(ea), "name": ida_funcs.get_func_name(ea), "stack_vars": svars, "count": len(svars)}
    return safe_read(_inner)

def get_func_args(ea):
    """Get function argument types from Hex-Rays decompiler."""
    if not HAS_HEXRAYS:
        return {"error": "Hex-Rays decompiler not available"}
    def _inner():
        try:
            cfunc = ida_hexrays.decompile(ea)
        except:
            return {"error": f"Cannot decompile {hex(ea)}"}
        if not cfunc:
            return {"error": "Decompilation returned None"}
        args = []
        for lv in cfunc.lvars:
            if lv.is_arg_var:
                args.append({"name": lv.name, "type": str(lv.type()), "index": len(args)})
        return {"ea": hex(ea), "name": ida_funcs.get_func_name(ea), "args": args, "count": len(args)}
    return safe_read(_inner)

def get_bookmarks():
    """Get all IDA bookmarks."""
    def _inner():
        bookmarks = []
        for i in range(1024):
            ea = idc.get_bookmark(i)
            if ea is None or ea == idc.BADADDR:
                continue
            desc = idc.get_bookmark_desc(i)
            bookmarks.append({"slot": i, "ea": hex(ea), "description": desc or ""})
        return {"bookmarks": bookmarks, "count": len(bookmarks)}
    return safe_read(_inner)

def get_patches():
    """List all patched bytes."""
    def _inner():
        patches = []
        def cb(ea, fpos, orig, patched):
            patches.append({
                "ea": hex(ea), "file_offset": fpos,
                "original": orig, "patched": patched,
            })
            return 0
        ida_bytes.visit_patched_bytes(0, idc.BADADDR, cb)
        return {"patches": patches, "count": len(patches)}
    return safe_read(_inner)

def get_function_gaps():
    """Find gaps between functions (potential undiscovered code)."""
    def _inner():
        gaps = []
        prev_end = None
        for ea in idautils.Functions():
            f = ida_funcs.get_func(ea)
            if not f:
                continue
            if prev_end is not None and ea > prev_end:
                gap_size = ea - prev_end
                if gap_size >= 4:  # minimum meaningful gap
                    gaps.append({"start": hex(prev_end), "end": hex(ea), "size": gap_size})
            prev_end = f.end_ea
        return {"gaps": gaps, "count": len(gaps)}
    return safe_read(_inner)

# ─── Extended Effector Functions ─────────────────────────────────────────────

def patch_bytes_at(ea, hex_bytes):
    """Patch bytes at address. hex_bytes: '90 90 90' or '909090'."""
    if not isinstance(hex_bytes, str):
        raise ValueError("bytes must be a hex string")
    data = bytes.fromhex(hex_bytes)
    bounded_int(len(data), 'patch size', 1, MAX_TRANSFER)
    def _inner():
        _ensure_within_single_segment_inner(ea, len(data))
        if ida_bytes.get_bytes(ea, len(data)) is None:
            return {'success': False, 'error': 'Patch range must contain initialized bytes'}
        redecode_plan = _plan_byte_redecode_inner(ea, len(data))
        _create_undo_point_inner("patch_bytes", ea)
        ida_bytes.patch_bytes(ea, data)
        ok = ida_bytes.get_bytes(ea, len(data)) == data
        if ok:
            if redecode_plan is not None:
                _redecode_patch_inner(*redecode_plan)
            else:
                _mark_func_cfunc_dirty_inner(ea)
        return {"success": ok, "ea": hex(ea), "size": len(data), "patched": hex_bytes}
    return safe_write(_inner)

def _ensure_within_single_segment_inner(ea, span):
    check_len = max(int(span), 1)
    if callable(getattr(ida_segment, "getseg", None)):
        seg = ida_segment.getseg(ea)
        if seg is None:
            raise ValueError(f"Address {hex(ea)} is not inside any segment")
        seg_end = getattr(seg, "end_ea", None)
        if isinstance(seg_end, int) and ea + check_len > seg_end:
            raise ValueError(
                f"Range ({check_len} byte(s) at {hex(ea)}) crosses segment end ({hex(seg_end)})"
            )


def make_code_at(ea, size=0):
    """Convert bytes to code at address."""
    size = bounded_int(size, 'size', 0, MAX_TRANSFER)
    def _inner():
        _ensure_within_single_segment_inner(ea, size)
        if callable(getattr(ida_bytes, "is_loaded", None)) and not ida_bytes.is_loaded(ea):
            raise ValueError(f"Address {hex(ea)} has no loaded bytes")
        if size > 0:
            idc.del_items(ea, 0, size)
        ok = idc.create_insn(ea)
        return {"success": ok != 0, "ea": hex(ea)}
    return safe_write(_inner)

def make_data_at(ea, size, dtype=None):
    """Convert to data at address."""
    size = bounded_int(size, 'size', 1, MAX_TRANSFER)
    def _inner():
        _ensure_within_single_segment_inner(ea, size)
        if callable(getattr(ida_bytes, "is_mapped", None)) and not ida_bytes.is_mapped(ea):
            raise ValueError(f"Address {hex(ea)} is not mapped")
        flag = ida_bytes.FF_BYTE
        if size == 2: flag = ida_bytes.FF_WORD
        elif size == 4: flag = ida_bytes.FF_DWORD
        elif size == 8: flag = ida_bytes.FF_QWORD
        idc.del_items(ea, 0, size)
        ok = ida_bytes.create_data(ea, flag, size, 0)
        return {"success": ok, "ea": hex(ea), "size": size}
    return safe_write(_inner)

def undefine_range(ea, size):
    """Undefine bytes at address range."""
    size = bounded_int(size, 'size', 1, MAX_TRANSFER)
    def _inner():
        _ensure_within_single_segment_inner(ea, size)
        idc.del_items(ea, 0, size)
        return {"success": True, "ea": hex(ea), "size": size}
    return safe_write(_inner)

def set_name_at(ea, name):
    """Set name at any address (not just functions)."""
    if not isinstance(name, str) or len(name) > 1024 or "\x00" in name:
        raise ValueError("name must be a string of at most 1024 characters without NUL bytes")
    if name != "":
        name = _ident_arg(name, "name", 1024, forbid_reserved=True)
    def _inner():
        if callable(getattr(ida_bytes, "is_mapped", None)) and not ida_bytes.is_mapped(ea):
            raise ValueError(f"Address {hex(ea)} is not mapped")
        if name != "":
            if callable(getattr(ida_name, "validate_name", None)) and hasattr(ida_name, "VNT_IDENT"):
                if ida_name.validate_name(name, ida_name.VNT_IDENT) != name:
                    raise ValueError("Invalid IDA symbol name")
            if callable(getattr(ida_name, "get_name_ea", None)):
                owner = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
                if isinstance(owner, int) and owner not in (ida_idaapi.BADADDR, ea):
                    raise ValueError(f"Name '{name}' already exists")
        ok = bool(ida_name.set_name(ea, name, ida_name.SN_NOWARN))
        if ok:
            if name == "":
                if hasattr(ida_bytes, "has_user_name") and hasattr(ida_bytes, "get_flags"):
                    ok = not bool(ida_bytes.has_user_name(ida_bytes.get_flags(ea)))
            else:
                ok = ida_name.get_name(ea) == name
        if ok:
            _mark_func_cfunc_dirty_inner(ea)
        return {"success": ok, "ea": hex(ea), "name": name}
    return safe_write(_inner)

def apply_struct_at(ea, struct_name):
    """Apply structure type at address."""
    struct_name = _text_arg(struct_name, 'struct', 256)
    def _inner():
        sid = idc.get_struc_id(struct_name)
        if sid == idc.BADADDR:
            return {"error": f"Structure '{struct_name}' not found"}
        size = idc.get_struc_size(sid)
        if _is_bad_type_size(size) or size <= 0:
            return {"error": f"Structure '{struct_name}' has no defined size"}
        _ensure_within_single_segment_inner(ea, size)
        idc.del_items(ea, 0, size)
        ok = idc.create_struct(ea, size, struct_name)
        return {"success": ok, "ea": hex(ea), "struct": struct_name, "size": size}
    return safe_write(_inner)

def delete_struct_api(name):
    """Delete a structure."""
    name = _text_arg(name, 'name', 256)
    def _inner():
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(ida_typeinf.get_idati(), name) or not (tif.is_struct() or tif.is_union()):
            return {"error": f"Structure '{name}' not found"}
        return delete_local_type(name)
    return safe_write(_inner)

def delete_enum_api(name):
    """Delete an enum."""
    name = _text_arg(name, 'name', 256)
    def _inner():
        eid = idc.get_enum(name)
        if eid == idc.BADADDR:
            return {"error": f"Enum '{name}' not found"}
        idc.del_enum(eid)
        return {"success": idc.get_enum(name) == idc.BADADDR, "name": name}
    return safe_write(_inner)

def add_bookmark_api(ea, description, slot=-1):
    """Add a bookmark."""
    if description is None:
        description = ""
    if not isinstance(description, str) or len(description) > 1024 or "\x00" in description:
        raise ValueError("description must be a string of at most 1024 characters without NUL bytes")
    slot = bounded_int(slot, 'slot', -1, 1023)
    def _inner():
        if callable(getattr(ida_bytes, "is_mapped", None)) and not ida_bytes.is_mapped(ea):
            raise ValueError(f"Address {hex(ea)} is not mapped")
        desc = description.strip() or f"Bookmark {hex(ea)}"
        if slot < 0:
            # Find first free slot
            for s in range(1024):
                if idc.get_bookmark(s) is None or idc.get_bookmark(s) == idc.BADADDR:
                    idc.put_bookmark(ea, 0, 0, 0, s, desc)
                    return {"success": True, "ea": hex(ea), "slot": s, "description": desc}
            return {"error": "No free bookmark slots"}
        idc.put_bookmark(ea, 0, 0, 0, slot, desc)
        return {"success": True, "ea": hex(ea), "slot": slot, "description": desc}
    return safe_write(_inner)

def delete_bookmark_api(slot):
    """Delete a bookmark."""
    slot = bounded_int(slot, 'slot', 0, 1023)
    def _inner():
        bad = getattr(idc, "BADADDR", ida_idaapi.BADADDR)
        if callable(getattr(idc, "get_bookmark", None)):
            existing = idc.get_bookmark(slot)
            if existing is None or existing == bad:
                return {"success": True, "slot": slot, "deleted": False}
        idc.put_bookmark(bad, 0, 0, 0, slot, None)
        return {"success": True, "slot": slot, "deleted": True}
    return safe_write(_inner)

def import_c_header(filepath):
    """Import a C header from an explicitly allowed directory."""
    abs_path = _validate_trusted_file_path(filepath, write=False, roots=ALLOWED_IMPORT_ROOTS)
    def _inner():
        if not os.path.isfile(abs_path):
            return {"success": False, "error": "Header file not found"}
        flags = getattr(idc, "PT_FILE", 0x00010000) | getattr(idc, "PT_TYP", 0x0002)
        errors = _parse_decls_rollback_on_error_inner(abs_path, flags)
        return {"success": errors == 0, "parse_errors": errors, "file": os.path.basename(abs_path)}
    return safe_write(_inner)

def reanalyze_range(start_ea, end_ea):
    """Force reanalysis of address range."""
    if start_ea >= end_ea:
        raise ValueError("start address must be less than end address")
    if end_ea - start_ea > 64 * 1024 * 1024:
        raise ValueError("Reanalyze range exceeds maximum allowed 64 MiB")
    def _inner():
        idc.plan_and_wait(start_ea, end_ea)
        return {"success": True, "start": hex(start_ea), "end": hex(end_ea)}
    return safe_write(_inner)

def execute_dynamic_python(script_code):
    """Execute arbitrary Python script dynamically within IDA."""
    def _inner():
        import io
        import sys
        import traceback
        import idaapi
        import idc
        import idautils
        import ida_funcs
        import ida_bytes
        import ida_typeinf
        import ida_name
        
        # Setup local variables with a 'result' dict
        local_vars = {
            "idaapi": idaapi,
            "idc": idc,
            "idautils": idautils,
            "ida_funcs": ida_funcs,
            "ida_bytes": ida_bytes,
            "ida_typeinf": ida_typeinf,
            "ida_name": ida_name,
            "result": {}
        }
        
        old_stdout = sys.stdout
        old_stderr = sys.stderr
        redir_out = io.StringIO()
        redir_err = io.StringIO()
        sys.stdout = redir_out
        sys.stderr = redir_err
        
        success = True
        error_msg = ""
        try:
            if hasattr(ida_auto, "auto_mark_range"):
                try: ida_auto.auto_mark_range(0, ida_idaapi.BADADDR, ida_auto.AU_USED)
                # This SDK hint is optional; script execution remains valid without it.
                except Exception: pass  # nosec B110
            # This is the explicit, authenticated, opt-in capability of /api/exec.
            exec(script_code, globals(), local_vars)  # nosec B102
        except Exception:
            success = False
            error_msg = traceback.format_exc()
        finally:
            sys.stdout = old_stdout
            sys.stderr = old_stderr
            
        return {
            "success": success,
            "stdout": redir_out.getvalue(),
            "stderr": redir_err.getvalue(),
            "error": error_msg,
            "result": local_vars.get("result", {})
        }
    return safe_write(_inner)

# ─── Hex-Rays Advanced API ───────────────────────────────────────────────────

def get_ctree_json(ea):
    if not HAS_HEXRAYS: return {"error": "Hex-Rays not available"}
    def _inner():
        try: cfunc = ida_hexrays.decompile(ea)
        except: return {"error": f"Decompile failed at {hex(ea)}"}
        if not cfunc: return {"error": "Decompilation returned None"}
        items = []
        class Vis(ida_hexrays.ctree_visitor_t):
            def __init__(self): ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
            def visit_insn(self, ins):
                items.append({"kind":"insn","op":ins.opname,"ea":hex(ins.ea) if ins.ea!=ida_idaapi.BADADDR else None})
                return 0
            def visit_expr(self, expr):
                d = {"kind":"expr","op":expr.opname,"ea":hex(expr.ea) if expr.ea!=ida_idaapi.BADADDR else None,"dtype":str(expr.type)}
                if expr.op == ida_hexrays.cot_num: d["value"] = expr.numval()
                elif expr.op == ida_hexrays.cot_str: d["string"] = expr.string
                elif expr.op == ida_hexrays.cot_obj:
                    d["obj_ea"] = hex(expr.obj_ea); d["obj_name"] = ida_name.get_name(expr.obj_ea)
                elif expr.op == ida_hexrays.cot_var:
                    lv = cfunc.lvars[expr.v.idx]; d["var_name"] = lv.name; d["var_type"] = str(lv.type())
                elif expr.op == ida_hexrays.cot_call and expr.x and expr.x.op == ida_hexrays.cot_obj:
                    d["call_target"] = hex(expr.x.obj_ea); d["call_name"] = ida_name.get_name(expr.x.obj_ea)
                items.append(d); return 0
        Vis().apply_to(cfunc.body, None)
        return {"ea":hex(ea),"name":ida_funcs.get_func_name(ea),"ctree":items,"count":len(items)}
    return safe_read(_inner)

def set_lvar_type_api(func_ea, var_name, type_str):
    return _modify_lvar(func_ea, var_name, type_str=type_str)


def _modify_lvar(func_ea, var_name, *, type_str=None, comment=None):
    var_name = _text_arg(var_name, 'var')
    if type_str is not None:
        type_str = _c_decl_arg(type_str, 'type')
    if comment is not None:
        comment = _comment_arg(comment, "comment")
    if not HAS_HEXRAYS:
        return {"error": "Hex-Rays not available"}
    def _inner():
        cfunc = ida_hexrays.decompile(func_ea)
        if not cfunc:
            return {"error": "Decompilation returned None"}
        variable = next((v for v in cfunc.lvars if v.name == var_name), None)
        if variable is None:
            return {"error": f"Var '{var_name}' not found"}
        info = ida_hexrays.lvar_saved_info_t()
        info.ll = ida_hexrays.lvar_locator_t(variable.location, variable.defea)
        if type_str is not None:
            tif = ida_typeinf.tinfo_t()
            ida_typeinf.parse_decl(tif, None, type_str.rstrip(';') + ';', ida_typeinf.PT_TYP | ida_typeinf.PT_SIL)
            if tif.empty():
                return {"error": f"Cannot parse type: {type_str}"}
            info.type = tif
            flags = ida_hexrays.MLI_TYPE
        else:
            info.cmt = comment
            flags = ida_hexrays.MLI_CMT
        ok = bool(ida_hexrays.modify_user_lvar_info(cfunc.entry_ea, flags, info))
        ida_hexrays.mark_cfunc_dirty(cfunc.entry_ea)
        refreshed = ida_hexrays.decompile(cfunc.entry_ea)
        found = next((v for v in refreshed.lvars if v.name == var_name), None)
        if type_str is not None:
            ok = ok and found is not None and found.type() == info.type
        else:
            saved = ida_hexrays.lvar_uservec_t()
            ida_hexrays.restore_user_lvar_settings(saved, cfunc.entry_ea)
            ok = ok and any(v.ll == info.ll and v.cmt == comment for v in saved.lvvec)
        return {"success": bool(ok), "ea": hex(func_ea), "var": var_name,
                **({"type": str(info.type)} if type_str is not None else {"comment": comment})}
    return safe_write(_inner)

def get_lvar_map(ea):
    if not HAS_HEXRAYS: return {"error": "Hex-Rays not available"}
    def _inner():
        try: cfunc = ida_hexrays.decompile(ea)
        except: return {"error": f"Decompile failed at {hex(ea)}"}
        if not cfunc: return {"error": "None"}
        lvars = []
        for i, lv in enumerate(cfunc.lvars):
            lvars.append({"idx":i,"name":lv.name,"type":str(lv.type()),"is_arg":lv.is_arg_var,
                          "is_stk":lv.is_stk_var(),"is_reg":lv.is_reg_var(),"width":lv.width})
        return {"ea":hex(ea),"name":ida_funcs.get_func_name(ea),"lvars":lvars,"count":len(lvars)}
    return safe_read(_inner)

def set_lvar_comment_api(func_ea, var_name, cmt):
    return _modify_lvar(func_ea, var_name, comment=cmt)

# ─── Microcode API ───────────────────────────────────────────────────────────

def get_microcode(ea, maturity=7):
    maturity = bounded_int(maturity, 'maturity', 0, 8)
    if not HAS_HEXRAYS: return {"error": "Hex-Rays not available"}
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f: return {"error": f"No function at {hex(ea)}"}
        try:
            mbr = ida_hexrays.mba_ranges_t()
            mbr.ranges.push_back(ida_range.range_t(f.start_ea, f.end_ea))
            hf = ida_hexrays.hexrays_failure_t()
            ml = ida_hexrays.mlist_t()
            mba = ida_hexrays.gen_microcode(mbr, hf, ml, ida_hexrays.DECOMP_NO_WAIT, maturity)
            if not mba: return {"error": f"Microcode gen failed: {hf.desc()}"}
            lines = []
            for i in range(mba.qty):
                blk = mba.get_mblock(i)
                insn = blk.head
                while insn:
                    lines.append({"block":i,"ea":hex(insn.ea),"text":insn.dstr()})
                    insn = insn.next
            return {"ea":hex(ea),"name":ida_funcs.get_func_name(ea),"maturity":maturity,"microcode":lines,"count":len(lines)}
        except Exception as e:
            return {"error": str(e)}
    return safe_read(_inner)

# ─── Type System Extended ────────────────────────────────────────────────────

def get_local_types():
    def _inner():
        til = ida_typeinf.get_idati()
        types = []
        for ordinal in range(1, ida_typeinf.get_ordinal_limit(til)):
            name = ida_typeinf.get_numbered_type_name(til, ordinal)
            if name:
                tif = ida_typeinf.tinfo_t()
                if tif.get_numbered_type(til, ordinal):
                    types.append({"ordinal":ordinal,"name":name,"type":str(tif),"size":_safe_tinfo_size(tif, None)})
        return {"types":types,"count":len(types)}
    return safe_read(_inner)

def get_type_by_name(name):
    name = _text_arg(name, 'name', 256)
    def _inner():
        tif = ida_typeinf.tinfo_t()
        if tif.get_named_type(ida_typeinf.get_idati(), name):
            details = {"name":name,"type":str(tif),"size":_safe_tinfo_size(tif, None),"is_struct":tif.is_struct(),
                       "is_union":tif.is_union(),"is_enum":tif.is_enum(),"is_ptr":tif.is_ptr(),
                       "is_func":tif.is_func(),"is_array":tif.is_array()}
            if tif.is_struct() or tif.is_union():
                udt = ida_typeinf.udt_type_data_t()
                if tif.get_udt_details(udt):
                    members = []
                    for m in udt:
                        members.append({"name":m.name,"offset":m.offset//8,"size":_safe_udm_byte_size(m.size, None),"type":str(m.type)})
                    details["members"] = members
            return details
        return {"error":f"Type '{name}' not found"}
    return safe_read(_inner)

def create_type_from_c(c_decl):
    c_decl = _c_decl_arg(c_decl, "definition")
    def _inner():
        count = _parse_decls_rollback_on_error_inner(c_decl, getattr(idc, 'PT_TYP', 1))
        return {"success": count == 0, "parse_errors": count, "definition": c_decl}
    return safe_write(_inner)

def delete_local_type(name):
    name = _text_arg(name, 'name', 256)
    def _inner():
        til = ida_typeinf.get_idati()
        ordinal = ida_typeinf.get_type_ordinal(til, name)
        if ordinal == 0: return {"error":f"Type '{name}' not found"}
        ok = ida_typeinf.del_numbered_type(til, ordinal)
        return {"success":ok,"name":name,"ordinal":ordinal}
    return safe_write(_inner)

def get_type_libraries():
    def _inner():
        tils = []
        til = ida_typeinf.get_idati()
        tils.append({"name":"local","desc":"Local type library","ntypes":ida_typeinf.get_ordinal_count(til)})
        for i in range(ida_typeinf.get_idati().nbases):
            base = ida_typeinf.get_idati().base(i)
            tils.append({"name":base.name,"desc":base.desc,"ntypes":ida_typeinf.get_ordinal_count(base)})
        return {"libraries":tils,"count":len(tils)}
    return safe_read(_inner)

_BARE_TIL_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


def load_til_api(name):
    raw_name = _text_arg(name, 'name', 4096)
    is_path_like = ("/" in raw_name or "\\" in raw_name or ":" in raw_name or ".." in raw_name)
    if is_path_like:
        if not ALLOWED_IMPORT_ROOTS:
            raise PermissionError(
                "Loading external .til paths requires IDA_BRIDGE_ALLOWED_IMPORT_ROOTS; pass a bare built-in TIL name"
            )
        til_target = _validate_trusted_file_path(raw_name, write=False, roots=ALLOWED_IMPORT_ROOTS)
        if not til_target.lower().endswith(".til"):
            raise ValueError("External type library path must end with '.til'")
    else:
        til_stem = raw_name.rstrip(" .").split(".", 1)[0].lower()
        if (
            raw_name.strip() != raw_name
            or _has_trailing_dots_or_spaces(raw_name)
            or til_stem in _WIN32_RESERVED_STEMS
            or _has_win32_reserved_device_name(raw_name)
            or not _BARE_TIL_RE.fullmatch(raw_name)
        ):
            raise ValueError("Invalid type library name")
        til_target = raw_name

    def _inner():
        if is_path_like and not os.path.isfile(til_target):
            return {"success": False, "error": "Type library file not found", "name": os.path.basename(til_target)}
        flags = getattr(ida_typeinf, "ADDTIL_SILENT", getattr(ida_typeinf, "ADDTIL_DEFAULT", 0))
        result = ida_typeinf.add_til(til_target, flags)
        ok_codes = (getattr(ida_typeinf, "ADDTIL_OK", 1), getattr(ida_typeinf, "ADDTIL_COMP", 2))
        ok = (result is True) or (isinstance(result, int) and not isinstance(result, bool) and result in ok_codes)
        disp_name = os.path.basename(til_target) if is_path_like else raw_name
        if not ok:
            aborted_code = getattr(ida_typeinf, "ADDTIL_ABORTED", 3)
            reason = (
                f"Type library '{disp_name}' is incompatible and was rejected (ADDTIL_ABORTED)"
                if result == aborted_code
                else f"Failed to load type library '{disp_name}'"
            )
            return {"success": False, "error": reason, "name": disp_name, "code": int(result) if isinstance(result, int) else 0}
        return {"success": True, "name": disp_name, "code": int(result) if isinstance(result, int) else 1}
    return safe_write(_inner)

# ─── Segments Extended ───────────────────────────────────────────────────────

def create_segment_api(start, end, name, sclass="DATA", bitness=2):
    if start >= end:
        raise ValueError("start address must be less than end address")
    if end - start > 256 * 1024 * 1024:
        raise ValueError("Segment size exceeds maximum allowed 256 MiB")
    name = _ident_arg(name, 'name', 256)
    sclass = _ident_arg(sclass, 'class', 64)
    bitness = bounded_int(bitness, 'bitness', 0, 2)
    def _inner():
        if callable(getattr(ida_segment, "getseg", None)):
            if ida_segment.getseg(start) is not None or ida_segment.getseg(end - 1) is not None:
                raise ValueError("Requested range overlaps an existing segment")
        if callable(getattr(ida_segment, "get_next_seg", None)):
            nxt = ida_segment.get_next_seg(start)
            nxt_start = getattr(nxt, "start_ea", None) if nxt is not None else None
            if isinstance(nxt_start, int) and nxt_start < end:
                raise ValueError("Requested range overlaps an existing segment")
        if callable(getattr(ida_segment, "get_segm_by_name", None)) and ida_segment.get_segm_by_name(name) is not None:
            raise ValueError(f"Segment '{name}' already exists")
        seg = ida_segment.segment_t()
        seg.start_ea = start; seg.end_ea = end; seg.bitness = bitness
        ok = ida_segment.add_segm_ex(seg, name, sclass, ida_segment.ADDSEG_NOSREG)
        return {"success":ok!=0,"start":hex(start),"end":hex(end),"name":name}
    return safe_write(_inner)

def delete_segment_api(ea):
    def _inner():
        flags = getattr(ida_segment, "SEGMOD_KILL", 1) | getattr(ida_segment, "SEGMOD_SILENT", 0)
        ok = ida_segment.del_segm(ea, flags)
        return {"success":ok,"ea":hex(ea)}
    return safe_write(_inner)

def set_segment_attrs_api(ea, attrs):
    if not isinstance(attrs, dict):
        raise ValueError("attrs must be a JSON object")
    new_name = _ident_arg(attrs["name"], "name", 256) if "name" in attrs else None
    new_class = _ident_arg(attrs["class"], "class", 64) if "class" in attrs else None
    new_perm = None
    if "perm" in attrs:
        p = attrs["perm"]
        if not isinstance(p, str) or not p or len(p) > 8 or (set(p.lower()) - set("rwx-")):
            raise ValueError("perm must be a non-empty permission string containing only 'r', 'w', 'x', or '-'")
        p_low = p.lower()
        new_perm = 0
        if "r" in p_low:
            new_perm |= getattr(ida_segment, "SEGPERM_READ", 4)
        if "w" in p_low:
            new_perm |= getattr(ida_segment, "SEGPERM_WRITE", 2)
        if "x" in p_low:
            new_perm |= getattr(ida_segment, "SEGPERM_EXEC", 1)
    if new_name is None and new_class is None and new_perm is None:
        raise ValueError("Provide at least one of 'name', 'class', or 'perm'")
    def _inner():
        seg = ida_segment.getseg(ea)
        if not seg:
            return {"error": f"No segment at {hex(ea)}"}
        if new_name is not None and callable(getattr(ida_segment, "get_segm_by_name", None)):
            existing = ida_segment.get_segm_by_name(new_name)
            if existing is not None:
                same_seg = existing is seg
                ex_start = getattr(existing, "start_ea", None)
                seg_start = getattr(seg, "start_ea", None)
                if not same_seg and (ex_start is None or seg_start is None or ex_start != seg_start):
                    raise ValueError(f"Segment '{new_name}' already exists")
        has_get_name = callable(getattr(ida_segment, "get_segm_name", None))
        has_get_class = callable(getattr(ida_segment, "get_segm_class", None))
        old_name = ida_segment.get_segm_name(seg) if has_get_name else None
        old_class = ida_segment.get_segm_class(seg) if has_get_class else None
        old_perm = getattr(seg, "perm", None)
        ok = True
        if new_name is not None:
            res_n = ida_segment.set_segm_name(seg, new_name)
            if res_n is False or res_n == 0:
                ok = False
            elif has_get_name:
                if ida_segment.get_segm_name(seg) != new_name:
                    ok = False
                else:
                    try:
                        if ida_segment.get_segm_name(seg, 1) != new_name:
                            ok = False
                    except TypeError:
                        pass
        if ok and new_class is not None:
            res_c = ida_segment.set_segm_class(seg, new_class)
            if res_c is False or res_c == 0:
                ok = False
            elif has_get_class and ida_segment.get_segm_class(seg) != new_class:
                ok = False
        if ok and new_perm is not None:
            seg.perm = new_perm
            res_u = seg.update()
            if res_u is False or res_u == 0:
                ok = False
        if not ok:
            if new_name is not None and old_name is not None:
                try:
                    ida_segment.set_segm_name(seg, old_name)
                except Exception:
                    pass
            if new_class is not None and old_class is not None:
                try:
                    ida_segment.set_segm_class(seg, old_class)
                except Exception:
                    pass
            if new_perm is not None and old_perm is not None:
                try:
                    seg.perm = old_perm
                    seg.update()
                except Exception:
                    pass
            return {"success": False, "error": f"Failed to update segment attributes at {hex(ea)}", "ea": hex(ea)}
        return {"success": True, "ea": hex(ea)}
    return safe_write(_inner)

# ─── Instruction-Level API ───────────────────────────────────────────────────

def get_instruction(ea):
    def _inner():
        import ida_ua
        insn = ida_ua.insn_t()
        sz = ida_ua.decode_insn(insn, ea)
        if sz == 0: return {"error":f"Cannot decode at {hex(ea)}"}
        ops = []
        for i in range(8):
            op = insn.ops[i]
            if op.type == 0: break
            od = {"n":i,"type":op.type,"dtype":op.dtype,"value":op.value,"addr":hex(op.addr) if op.addr else None}
            if op.type == 1: od["reg"] = op.reg
            elif op.type == 5: od["imm"] = op.value
            ops.append(od)
        return {"ea":hex(ea),"mnem":idc.print_insn_mnem(ea),"size":sz,"disasm":idc.generate_disasm_line(ea,0),"operands":ops}
    return safe_read(_inner)

def get_operands(ea):
    def _inner():
        ops = []
        for i in range(8):
            t = idc.get_operand_type(ea, i)
            if t == 0 and i > 0: break
            ops.append({"n":i,"type":t,"value":idc.get_operand_value(ea,i),"text":idc.print_operand(ea,i)})
        return {"ea":hex(ea),"operands":ops,"count":len(ops)}
    return safe_read(_inner)

# ─── Cross-References Extended ───────────────────────────────────────────────

def get_data_xrefs(ea):
    def _inner():
        refs = []
        for xref in idautils.XrefsTo(ea):
            if xref.type < 16:
                func = ida_funcs.get_func(xref.frm)
                refs.append({"from":hex(xref.frm),"type":_xref_type_str(xref.type),
                             "func":ida_funcs.get_func_name(func.start_ea) if func else None})
        return {"ea":hex(ea),"data_xrefs":refs,"count":len(refs)}
    return safe_read(_inner)

def get_code_xrefs(ea):
    def _inner():
        refs = []
        for xref in idautils.XrefsTo(ea):
            if xref.type >= 16:
                func = ida_funcs.get_func(xref.frm)
                refs.append({"from":hex(xref.frm),"type":_xref_type_str(xref.type),
                             "func":ida_funcs.get_func_name(func.start_ea) if func else None})
        return {"ea":hex(ea),"code_xrefs":refs,"count":len(refs)}
    return safe_read(_inner)

# ─── IDA 9.5 Decompiler & Class Model API ────────────────────────────────────

def get_decompiler_timeout_api():
    if not HAS_HEXRAYS:
        return {"error": "Hex-Rays not available"}
    def _inner():
        if not hasattr(ida_hexrays, 'get_decompiler_timeout'):
            return {"supported": False, "timeout_ms": 0, "seconds": 0.0, "timeout_seconds": 0.0}
        ms = int(ida_hexrays.get_decompiler_timeout())
        secs = round(ms / 1000.0, 3)
        return {"supported": True, "timeout_ms": ms, "seconds": secs, "timeout_seconds": secs}
    return safe_read(_inner)

def set_decompiler_timeout_api(timeout_ms=None, *, seconds=None):
    if seconds is not None:
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float, str)):
            raise ValueError("seconds must be a number")
        try:
            sec_val = float(seconds)
        except (ValueError, TypeError, OverflowError) as exc:
            raise ValueError("seconds must be a finite number between 0 and 3600") from exc
        if not (0.0 <= sec_val <= 3600.0):
            raise ValueError("seconds must be between 0 and 3600")
        timeout_ms = int(round(sec_val * 1000.0))
    else:
        timeout_ms = bounded_int(0 if timeout_ms is None else timeout_ms, 'timeout_ms', 0, 3600000)
    if not HAS_HEXRAYS:
        return {"error": "Hex-Rays not available"}
    def _inner():
        if not hasattr(ida_hexrays, 'set_decompiler_timeout'):
            return {"error": "set_decompiler_timeout requires IDA 9.5+"}
        prev = ida_hexrays.set_decompiler_timeout(timeout_ms)
        prev_ms = int(prev) if prev is not None else 0
        secs = round(timeout_ms / 1000.0, 3)
        return {
            "success": True,
            "timeout_ms": timeout_ms,
            "seconds": secs,
            "timeout_seconds": secs,
            "previous_ms": prev_ms,
            "previous_seconds": round(prev_ms / 1000.0, 3),
        }
    return safe_write(_inner)

_CLASS_REGEX_META = set("^()[]{}+|\\")


def _is_wildcard_class_glob(pat):
    if not pat or not ("*" in pat or "?" in pat):
        return False
    if any(ch in _CLASS_REGEX_META for ch in pat):
        return False
    if ".*" in pat or ".?" in pat or pat.endswith("$"):
        return False
    if "*" in pat:
        return True
    return pat.startswith("?") or "??" in pat


def _compile_class_filter(filter_pattern):
    if filter_pattern is None or filter_pattern == "":
        return False, None
    if not isinstance(filter_pattern, str) or "\x00" in filter_pattern or len(filter_pattern) > 1024:
        raise ValueError("filter must be a string of at most 1024 characters without NUL bytes")
    if _is_wildcard_class_glob(filter_pattern):
        norm = re.sub(r"\*+", "*", filter_pattern.lower())
        return True, (lambda candidate, g=norm: _glob_fullmatch(g, (candidate or "").lower()))
    return False, _compile_text_matcher(filter_pattern)


def get_classes_api(filter_pattern=None, toplevel_only=False, include_hidden=False):
    is_glob, matcher = _compile_class_filter(filter_pattern)
    def _inner():
        if HAS_HEXRAYS and hasattr(ida_hexrays, 'get_classes') and hasattr(ida_hexrays, 'classes_t'):
            out = ida_hexrays.classes_t()
            flt = None
            if (is_glob and filter_pattern) or toplevel_only or include_hidden:
                flt = ida_hexrays.class_filter_t()
                if is_glob and filter_pattern:
                    flt.name = str(filter_pattern)
                flags = 0
                if toplevel_only:
                    flags |= getattr(ida_hexrays, 'GCL_TOPLEVEL_ONLY', 1)
                if include_hidden:
                    flags |= getattr(ida_hexrays, 'GCL_INCLUDE_HIDDEN', 2)
                flt.flags = flags
            if ida_hexrays.get_classes(out, flt):
                kind_map = {
                    getattr(ida_hexrays, 'CK_CLASS', 0): 'class',
                    getattr(ida_hexrays, 'CK_STRUCT', 1): 'struct',
                    getattr(ida_hexrays, 'CK_INTERFACE', 2): 'interface',
                    getattr(ida_hexrays, 'CK_ENUM', 3): 'enum',
                    getattr(ida_hexrays, 'CK_UNION', 4): 'union',
                    getattr(ida_hexrays, 'CK_ANNOTATION', 5): 'annotation',
                }
                classes = []
                for i in range(out.size()):
                    c = out.at(i)
                    if matcher and not is_glob:
                        fqn = f"{c.outer}::{c.name}" if c.outer else c.name
                        if not (matcher(c.name or "") or matcher(fqn or "")):
                            continue
                    classes.append({
                        "name": c.name,
                        "outer": c.outer or None,
                        "ea": hex(c.ea) if c.ea != ida_idaapi.BADADDR else None,
                        "kind": kind_map.get(c.kind, str(c.kind)),
                        "flags": int(c.flags),
                        "type": str(c.tif) if c.tif and not c.tif.empty() else None,
                    })
                return {"classes": classes, "count": len(classes), "source": "hexrays_class_model"}
        # Fallback to UDT structures when decompiler class model is not active
        structs = get_structs().get("structs", [])
        if matcher:
            structs = [s for s in structs if s.get("name") and matcher(s["name"])]
        classes = [
            {
                "name": s["name"],
                "outer": None,
                "ea": None,
                "kind": "union" if s.get("is_union") else "struct",
                "flags": 0,
                "size": s.get("size", 0),
            }
            for s in structs
        ]
        return {"classes": classes, "count": len(classes), "source": "udt_fallback"}
    return safe_read(_inner)

def get_class_details_api(name, ea=None, render=True, no_bodies=False):
    name = _text_arg(name, 'name', 512)
    def _inner():
        if HAS_HEXRAYS and hasattr(ida_hexrays, 'get_class_info') and hasattr(ida_hexrays, 'class_info_t'):
            cls = ida_hexrays.class_t()
            cls.name = str(name)
            if ea is not None:
                cls.ea = ea
            info = ida_hexrays.class_info_t()
            if ida_hexrays.get_class_info(info, cls, 0):
                fields = []
                for f in info.fields:
                    fields.append({
                        "name": f.name,
                        "type": f.typestr or str(f.type),
                        "value": f.value or None,
                        "decl": f.decl,
                        "ea": hex(f.ea) if f.ea != ida_idaapi.BADADDR else None,
                        "flags": int(f.flags),
                    })
                methods = []
                for m in info.methods:
                    methods.append({
                        "name": m.name,
                        "type": m.typestr or str(m.type),
                        "decl": m.decl,
                        "ea": hex(m.ea) if m.ea != ida_idaapi.BADADDR else None,
                        "flags": int(m.flags),
                    })
                rendered_code = None
                if render and hasattr(ida_hexrays, 'render_class'):
                    rc_flags = getattr(ida_hexrays, 'RCF_NO_BODIES', 1) if no_bodies else 0
                    ok, lines = ida_hexrays.render_class(info.cls, rc_flags)
                    if ok and lines:
                        rendered_code = "\n".join(lines)
                return {
                    "name": info.cls.name,
                    "ea": hex(info.cls.ea) if info.cls.ea != ida_idaapi.BADADDR else None,
                    "source_file": info.source_file or None,
                    "type_params": info.type_params or None,
                    "supertypes": list(info.supertypes),
                    "interfaces": list(info.interfaces),
                    "attributes": list(info.attrs),
                    "nested": list(info.nested),
                    "header": list(info.decl),
                    "fields": fields,
                    "methods": methods,
                    "rendered": rendered_code,
                    "source": "hexrays_class_model",
                }
        struct_res = get_struct_details(name)
        if not struct_res.get("error"):
            struct_res["source"] = "udt_fallback"
            return struct_res
        return {"error": f"Class '{name}' not found"}
    return safe_read(_inner)

# ─── Debugger API (Extended for IDA 9.5) ─────────────────────────────────────

import collections
import time as _time

_dbg_events = collections.deque(maxlen=500)
_dbg_events_lock = threading.Lock()
_last_dbg_stop_reason = None
_bp_policies = {}  # ea -> {"tid": int|None, "action": str, "auto_continue": bool, "log_regs": list, "hit_count": int, "module_rva": str|None}

def _record_dbg_event(event):
    entry = dict(event)
    entry.setdefault("timestamp", round(_time.time(), 3))
    with _dbg_events_lock:
        _dbg_events.append(entry)
    _publish_event(event)

def _explicit_dbg_status(ida_dbg_mod, state=None):
    """Return explicit debugger status: not_attached, running, paused, or breakpoint_hit."""
    try:
        dbg_on = bool(ida_dbg_mod.is_debugger_on()) if hasattr(ida_dbg_mod, 'is_debugger_on') else False
        if not dbg_on:
            return "not_attached"
        if state is None:
            state = ida_dbg_mod.get_process_state() if hasattr(ida_dbg_mod, 'get_process_state') else -1
        if state == 0:
            return "not_attached"
        if state == 1:
            return "running"
        if state == -1:
            return "breakpoint_hit" if _last_dbg_stop_reason == "breakpoint_hit" else "paused"
        if hasattr(ida_dbg_mod, 'is_debugger_busy') and ida_dbg_mod.is_debugger_busy():
            return "running"
        return "breakpoint_hit" if _last_dbg_stop_reason == "breakpoint_hit" else "paused"
    except Exception:
        return "not_attached"

def _read_regs_inner(ida_dbg_mod, tid=None, include_all=False, reg_names=None):
    """Read live register values (inside safe_read/safe_write) without polluting with None values."""
    try:
        import ida_idd
    except Exception:
        ida_idd = None
    regs = {}
    rv = ida_idd.regval_t() if (ida_idd is not None and hasattr(ida_idd, 'regval_t')) else None
    cur_tid = ida_dbg_mod.get_current_thread() if hasattr(ida_dbg_mod, 'get_current_thread') else None
    same_thread = (tid is None or cur_tid is None or int(tid) == int(cur_tid))
    candidates = reg_names or [
        "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","eflags",
        "eax","ebx","ecx","edx","esi","edi","ebp","esp","eip",
        "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15",
        "x16","x17","x18","x19","x20","x21","x22","x23","x24","x25","x26","x27","x28","x29","x30","nzcv",
        "r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12","sp","lr","pc","cpsr",
        "v0","v1","a0","a1","a2","a3","fp","ra",
    ]
    if same_thread:
        for name in candidates:
            try:
                if rv is not None and hasattr(ida_dbg_mod, 'get_reg_val') and ida_dbg_mod.get_reg_val(name, rv):
                    regs[name] = hex(rv.ival)
                elif hasattr(ida_dbg_mod, 'get_reg_val'):
                    val = ida_dbg_mod.get_reg_val(name)
                    if isinstance(val, int):
                        regs[name] = hex(val)
            except Exception:
                continue
    if (not same_thread or include_all or not regs) and (not reg_names or not same_thread):
        try:
            target_tid = int(tid) if tid is not None else (cur_tid if cur_tid is not None else 0)
            dbg = ida_idd.get_dbg() if (ida_idd is not None and hasattr(ida_idd, 'get_dbg')) else None
            wanted = {r.lower() for r in reg_names} if reg_names else None
            if dbg and hasattr(ida_dbg_mod, 'get_reg_vals'):
                regvals = ida_dbg_mod.get_reg_vals(target_tid)
                for ridx, rval_obj in enumerate(regvals):
                    rinfo = dbg.regs(ridx)
                    if wanted is not None and rinfo.name.lower() not in wanted:
                        continue
                    val = rval_obj.pyval(rinfo.dtype)
                    if isinstance(val, int):
                        regs[rinfo.name] = hex(val)
                    elif isinstance(val, bytes):
                        regs[rinfo.name] = val.hex()
                    elif val is not None:
                        regs[rinfo.name] = str(val)
        except Exception:
            pass
    return regs

def _dbg_available():
    try:
        import ida_dbg
        return ida_dbg is not None
    except Exception:
        return False

def _bpt_const(ida_dbg_mod, name, default):
    if hasattr(ida_dbg_mod, name):
        return getattr(ida_dbg_mod, name)
    try:
        import ida_idd
        if hasattr(ida_idd, name):
            return getattr(ida_idd, name)
    except Exception:
        pass
    if hasattr(idc, name):
        return getattr(idc, name)
    return default

def _auto_select_debugger(ida_dbg_mod):
    """Automatically load the matching local debugger if none is loaded yet."""
    try:
        if hasattr(ida_dbg_mod, 'dbg_is_loaded') and ida_dbg_mod.dbg_is_loaded():
            return True
        if not hasattr(ida_dbg_mod, 'load_debugger'):
            return False
        import ida_ida
        ft = ida_ida.inf_get_filetype() if hasattr(ida_ida, 'inf_get_filetype') else -1
        dbg_name = None
        if hasattr(ida_ida, 'f_PE') and ft == ida_ida.f_PE:
            dbg_name = "win32"
        elif hasattr(ida_ida, 'f_ELF') and ft == ida_ida.f_ELF:
            dbg_name = "linux"
        elif hasattr(ida_ida, 'f_MACHO') and ft == ida_ida.f_MACHO:
            dbg_name = "mac"
        elif os.name == 'nt':
            dbg_name = "win32"
        if dbg_name:
            return bool(ida_dbg_mod.load_debugger(dbg_name, False))
    except Exception:
        pass
    return False

def _dbg_state_name(state):
    if state == -1:
        return "suspended"
    if state == 1:
        return "running"
    if state == 0:
        return "no_process"
    return f"state_{state}"

def _dbg_read_ip_sp(ida_dbg_mod):
    ip_val, sp_val = None, None
    try:
        if hasattr(ida_dbg_mod, 'get_ip_val'):
            v = ida_dbg_mod.get_ip_val()
            if isinstance(v, int):
                ip_val = v
            elif isinstance(v, (list, tuple)) and len(v) >= 2 and v[0]:
                ip_val = v[1]
    except Exception:
        pass
    try:
        if hasattr(ida_dbg_mod, 'get_sp_val'):
            v = ida_dbg_mod.get_sp_val()
            if isinstance(v, int):
                sp_val = v
            elif isinstance(v, (list, tuple)) and len(v) >= 2 and v[0]:
                sp_val = v[1]
    except Exception:
        pass
    if ip_val is None:
        for rname in ("rip", "eip", "pc"):
            try:
                v = ida_dbg_mod.get_reg_val(rname)
                if isinstance(v, int):
                    ip_val = v
                    break
            except Exception:
                continue
    if sp_val is None:
        for rname in ("rsp", "esp", "sp"):
            try:
                v = ida_dbg_mod.get_reg_val(rname)
                if isinstance(v, int):
                    sp_val = v
                    break
            except Exception:
                continue
    return ip_val, sp_val

def _dbg_wait_sliced(timeout_sec=5, resume=False, wait_for_suspend=True, silent=True, wfne=None, for_helper=False):
    """Poll wait_for_next_event in 40ms WFNE_USEC | WFNE_SILENT slices so IDA's UI stays responsive and concurrent /api/dbg/pause never deadlocks."""
    timeout_sec = bounded_int(timeout_sec, 'timeout', 0, 300)
    resume = _req_bool(resume, 'resume')
    wait_for_suspend = _req_bool(wait_for_suspend, 'wait_for_suspend')
    silent = _req_bool(silent, 'silent')
    if wfne is not None:
        wfne = bounded_int(wfne, 'wfne', 0, 0xFFFFFFFF)
    deadline = _time.monotonic() + timeout_sec
    first_poll = [True]

    while True:
        def _poll_once():
            import ida_dbg
            try:
                import ida_idd
            except Exception:
                ida_idd = None
            if not hasattr(ida_dbg, 'wait_for_next_event'):
                return ("done", {} if for_helper else {"error": "wait_for_next_event is not available"})
            if wfne is not None:
                poll_flags = int(wfne)
                if silent:
                    poll_flags |= getattr(ida_dbg, 'WFNE_SILENT', 4)
            else:
                poll_flags = getattr(ida_dbg, 'WFNE_SUSP', 2) if wait_for_suspend else getattr(ida_dbg, 'WFNE_ANY', 1)
                if silent:
                    poll_flags |= getattr(ida_dbg, 'WFNE_SILENT', 4)
            if first_poll[0] and resume:
                poll_flags |= getattr(ida_dbg, 'WFNE_CONT', 8)
            if timeout_sec > 0 and not (poll_flags & getattr(ida_dbg, 'WFNE_NOWAIT', 16)):
                poll_flags |= getattr(ida_dbg, 'WFNE_USEC', 0x20)
                slice_timeout = 40000  # IDA 9.5 minimum non-zero WFNE_USEC slice (40ms)
            else:
                slice_timeout = 0
            code = ida_dbg.wait_for_next_event(poll_flags, slice_timeout)
            dec_timeout = getattr(ida_dbg, 'DEC_TIMEOUT', 0)
            stopping = (_server is not None and _server.stopping.is_set())
            if code == dec_timeout and timeout_sec > 0 and _time.monotonic() < deadline and not stopping:
                return ("retry", code)

            state = ida_dbg.get_process_state() if hasattr(ida_dbg, 'get_process_state') else 0
            status = _explicit_dbg_status(ida_dbg, state)
            ip_val, sp_val = _dbg_read_ip_sp(ida_dbg)
            timed_out = (code == dec_timeout)
            if for_helper:
                out = {
                    "wait_code": int(code) if isinstance(code, int) else str(code),
                    "timed_out": timed_out,
                    "status": status,
                    "process_state": state,
                    "state_name": _dbg_state_name(state),
                    "ip": hex(ip_val) if ip_val is not None else None,
                    "ip_module_rva": _format_module_rva_inner(ip_val) if ip_val is not None else None,
                    "sp": hex(sp_val) if sp_val is not None else None,
                }
            else:
                out = {
                    "success": isinstance(code, int) and code > 0,
                    "status": status,
                    "event_code": int(code) if isinstance(code, int) else str(code),
                    "timed_out": timed_out,
                    "process_state": state,
                    "state_name": _dbg_state_name(state),
                    "ip": hex(ip_val) if ip_val is not None else None,
                    "ip_module_rva": _format_module_rva_inner(ip_val) if ip_val is not None else None,
                    "sp": hex(sp_val) if sp_val is not None else None,
                }
            if state == -1 or status in ("paused", "breakpoint_hit"):
                out["registers"] = _read_regs_inner(ida_dbg)
            if ip_val is not None:
                try:
                    out["disasm_at_ip"] = idc.generate_disasm_line(ip_val, 0)
                    func = ida_funcs.get_func(ip_val)
                    out["func_at_ip"] = ida_funcs.get_func_name(func.start_ea) if func else None
                except Exception:
                    pass
            if not for_helper and isinstance(code, int) and code > 0 and hasattr(ida_dbg, 'get_debug_event'):
                try:
                    ev = ida_dbg.get_debug_event()
                    if ev:
                        out["event"] = {
                            "eid": int(ev.eid()),
                            "event_name": ida_idd.get_debug_event_name(ev) if (ida_idd is not None and hasattr(ida_idd, 'get_debug_event_name')) else str(ev.eid()),
                            "pid": int(ev.pid),
                            "tid": int(ev.tid),
                            "ea": hex(ev.ea) if ev.ea != ida_idaapi.BADADDR else None,
                            "handled": bool(ev.handled),
                        }
                        exc_eid = getattr(ida_idd, 'EXCEPTION', 0x40) if ida_idd is not None else 0x40
                        if ev.eid() == exc_eid:
                            if hasattr(ev, 'exc'):
                                exc_obj = ev.exc()
                                if exc_obj is not None:
                                    out["event"]["exc_code"] = hex(int(exc_obj.code))
                                    out["event"]["exc_ea"] = hex(int(exc_obj.ea)) if getattr(exc_obj, 'ea', ida_idaapi.BADADDR) != ida_idaapi.BADADDR else None
                                    out["event"]["exc_info"] = str(getattr(exc_obj, 'info', ''))
                            elif ida_idd is not None and hasattr(ida_idd, 'get_event_exc_code'):
                                out["event"]["exc_code"] = hex(ida_idd.get_event_exc_code(ev))
                                out["event"]["exc_ea"] = hex(ida_idd.get_event_exc_ea(ev))
                                out["event"]["exc_info"] = ida_idd.get_event_exc_info(ev)
                except Exception:
                    pass
            return ("done", out)

        tag, payload = safe_write(_poll_once)
        first_poll[0] = False
        if tag == "done":
            return payload
        rem = deadline - _time.monotonic()
        if rem > 0 and not (_server is not None and _server.stopping.is_set()):
            _time.sleep(min(0.01, max(0.002, rem)))


def _dbg_wait_helper(ida_dbg_mod, timeout_sec=5):
    """Compatibility helper delegating to non-blocking sliced debugger wait."""
    return _dbg_wait_sliced(timeout_sec=timeout_sec, wait_for_suspend=True, silent=True, for_helper=True)

def dbg_get_status():
    """Return comprehensive live debugger status with explicit status enum."""
    def _inner():
        import ida_dbg
        dbg_on = bool(ida_dbg.is_debugger_on()) if hasattr(ida_dbg, 'is_debugger_on') else False
        dbg_loaded = bool(ida_dbg.dbg_is_loaded()) if hasattr(ida_dbg, 'dbg_is_loaded') else dbg_on
        state = ida_dbg.get_process_state() if hasattr(ida_dbg, 'get_process_state') else 0
        can_query = bool(ida_dbg.dbg_can_query()) if hasattr(ida_dbg, 'dbg_can_query') else False
        busy = bool(ida_dbg.is_debugger_busy()) if hasattr(ida_dbg, 'is_debugger_busy') else False
        dbg_name = None
        try:
            import ida_idd
            dbg_name = ida_idd.dbg_get_name() if hasattr(ida_idd, 'dbg_get_name') else None
        except Exception:
            pass
        tid = ida_dbg.get_current_thread() if (dbg_on and hasattr(ida_dbg, 'get_current_thread')) else None
        tqty = ida_dbg.get_thread_qty() if (dbg_on and hasattr(ida_dbg, 'get_thread_qty')) else 0
        ip_val, sp_val = _dbg_read_ip_sp(ida_dbg) if dbg_on else (None, None)
        func_name, disasm = None, None
        if ip_val is not None:
            try:
                f = ida_funcs.get_func(ip_val)
                func_name = ida_funcs.get_func_name(f.start_ea) if f else None
                disasm = idc.generate_disasm_line(ip_val, 0)
            except Exception:
                pass
        return {
            "status": _explicit_dbg_status(ida_dbg, state),
            "debugger_on": dbg_on,
            "debugger_loaded": dbg_loaded,
            "debugger_name": dbg_name,
            "process_state": state,
            "state_name": _dbg_state_name(state),
            "can_query": can_query,
            "is_busy": busy,
            "current_tid": tid,
            "thread_count": tqty,
            "ip": hex(ip_val) if ip_val is not None else None,
            "ip_module_rva": _format_module_rva_inner(ip_val) if ip_val is not None else None,
            "sp": hex(sp_val) if sp_val is not None else None,
            "current_func": func_name,
            "disasm_at_ip": disasm,
            "step_trace_enabled": bool(ida_dbg.is_step_trace_enabled()) if hasattr(ida_dbg, 'is_step_trace_enabled') else False,
            "insn_trace_enabled": bool(ida_dbg.is_insn_trace_enabled()) if hasattr(ida_dbg, 'is_insn_trace_enabled') else False,
            "func_trace_enabled": bool(ida_dbg.is_func_trace_enabled()) if hasattr(ida_dbg, 'is_func_trace_enabled') else False,
            "bblk_trace_enabled": bool(ida_dbg.is_bblk_trace_enabled()) if hasattr(ida_dbg, 'is_bblk_trace_enabled') else False,
            "tev_count": int(ida_dbg.get_tev_qty()) if hasattr(ida_dbg, 'get_tev_qty') else 0,
        }
    return safe_read(_inner)

def dbg_load_backend(name=None, remote=False, host="", port=-1, password="", use_remote=None, hostname=None):
    """Load a debugger backend (e.g. win32, linux, mac, gdb, windbg, dalvik) and configure remote target."""
    if use_remote is not None:
        if not isinstance(use_remote, bool):
            raise ValueError("remote must be a boolean")
        remote = use_remote
    elif not isinstance(remote, bool):
        raise ValueError("remote must be a boolean")
    if name is not None and (not isinstance(name, str) or len(name) > 128 or "\x00" in name):
        raise ValueError("name must be a string of at most 128 characters without NUL bytes")
    dbg_name_clean = (name or "").strip()
    if dbg_name_clean and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", dbg_name_clean):
        raise ValueError("Invalid debugger backend name")
    if hostname is not None and not host:
        host = hostname
    if host is not None and (not isinstance(host, str) or len(host) > 512 or "\x00" in host):
        raise ValueError("host must be a string without NUL bytes")
    if password is not None and (not isinstance(password, str) or len(password) > 512 or "\x00" in password):
        raise ValueError("password must be a string without NUL bytes")
    if port is not None:
        port = bounded_int(port, 'port', -1, 65535)
    if not remote:
        _require_dbg_control_allowed()
    elif not dbg_name_clean:
        raise ValueError("Debugger backend name is required when remote=true")
    def _inner():
        import ida_dbg
        dbg_name = dbg_name_clean
        if not dbg_name:
            _auto_select_debugger(ida_dbg)
            try:
                import ida_idd
                dbg_name = ida_idd.dbg_get_name() if hasattr(ida_idd, 'dbg_get_name') else "auto"
            except Exception:
                dbg_name = "auto"
            loaded = bool(ida_dbg.dbg_is_loaded()) if hasattr(ida_dbg, 'dbg_is_loaded') else True
            return {"success": loaded, "debugger": dbg_name, "remote": bool(remote)}
        if (remote or host) and hasattr(ida_dbg, 'set_remote_debugger'):
            ida_dbg.set_remote_debugger(str(host or ""), str(password or ""), int(port if port is not None else -1))
        ok = bool(ida_dbg.load_debugger(str(dbg_name), bool(remote))) if hasattr(ida_dbg, 'load_debugger') else False
        return {"success": ok, "debugger": str(dbg_name), "remote": bool(remote), "host": host or None, "port": port}
    return safe_write(_inner)

def dbg_start_process(path=None, args="", sdir=None):
    _require_dbg_control_allowed()
    if path is not None and (not isinstance(path, str) or len(path) > 4096 or "\x00" in path):
        raise ValueError("path must be a string without NUL bytes")
    if args is not None and (not isinstance(args, str) or len(args) > 8192 or "\x00" in args):
        raise ValueError("args must be a string without NUL bytes")
    if sdir is not None and (not isinstance(sdir, str) or len(sdir) > 4096 or "\x00" in sdir):
        raise ValueError("sdir must be a string without NUL bytes")
    def _inner():
        import ida_dbg
        _auto_select_debugger(ida_dbg)
        p = path if path else ida_nalt.get_input_file_path()
        ok = ida_dbg.start_process(p, args, sdir or "")
        return {"success": ok == 1, "code": ok, "path": p, "args": args}
    return safe_write(_inner)

def dbg_exit_process():
    """Terminate the debugged process."""
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        ok = bool(ida_dbg.exit_process()) if hasattr(ida_dbg, 'exit_process') else False
        if ok:
            _last_dbg_stop_reason = None
        return {"success": ok}
    return safe_write(_inner)

def dbg_list_processes():
    """Snapshot running processes available to attach."""
    def _inner():
        import ida_dbg
        try:
            import ida_idd
        except Exception:
            ida_idd = None
        if ALLOW_SCRIPT_EXECUTION or ALLOW_DBG_START:
            _auto_select_debugger(ida_dbg)
        if ida_idd is None or not hasattr(ida_dbg, 'get_processes') or not hasattr(ida_idd, 'procinfo_vec_t'):
            return {"processes": [], "count": 0}
        proclist = ida_idd.procinfo_vec_t()
        qty = ida_dbg.get_processes(proclist)
        if qty < 0:
            return {"error": "Cannot enumerate processes (debugger backend not ready)", "processes": [], "count": 0}
        procs = []
        for i in range(len(proclist)):
            p = proclist[i]
            procs.append({"pid": int(p.pid), "name": str(p.name)})
        return {"processes": procs, "count": len(procs)}
    return safe_read(_inner)

def dbg_attach_process(pid):
    _require_dbg_control_allowed()
    if pid is None or (isinstance(pid, str) and not pid.strip()):
        raise ValueError("pid is required")
    pid = bounded_int(pid, 'pid', -1, 2 ** 31 - 1)
    def _inner():
        import ida_dbg
        _auto_select_debugger(ida_dbg)
        ok = ida_dbg.attach_process(pid, -1)
        return {"success": ok == 1, "code": ok, "pid": pid}
    return safe_write(_inner)

def dbg_detach():
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        ok = bool(ida_dbg.detach_process())
        if ok:
            _last_dbg_stop_reason = None
        return {"success": ok}
    return safe_write(_inner)

_VALID_BP_ACTIONS = frozenset({"stop", "log_and_continue", "log_continue", "continue", "auto_continue"})
_VALID_BP_ELANGS = frozenset({"", "python", "idc"})


def _validate_bp_action_arg(action):
    if action is None:
        return None
    if not isinstance(action, str) or len(action) > 64 or "\x00" in action:
        raise ValueError("action must be a string without NUL bytes")
    norm = action.strip().lower()
    if not norm:
        return None
    if norm not in _VALID_BP_ACTIONS:
        raise ValueError("action must be 'stop' or 'log_and_continue'")
    return norm


def _validate_bp_elang_arg(elang):
    if elang is None:
        return None
    if not isinstance(elang, str) or len(elang) > 64 or "\x00" in elang:
        raise ValueError("elang must be a string without NUL bytes")
    norm = elang.strip().lower()
    if norm not in _VALID_BP_ELANGS:
        raise ValueError("elang must be 'Python' or 'IDC'")
    return "" if not norm else ("Python" if norm == "python" else "IDC")


def _resolve_bpt_type(ida_dbg_mod, mode_str, is_hw):
    if mode_str is not None and not isinstance(mode_str, str):
        raise ValueError("mode must be a string")
    mode = (mode_str or "").strip().lower()
    if not mode:
        if is_hw:
            return _bpt_const(ida_dbg_mod, "BPT_EXEC", 0), True, "exec"
        return _bpt_const(ida_dbg_mod, "BPT_SOFT", 4), False, "soft"
    if mode in ("write", "w"):
        return _bpt_const(ida_dbg_mod, "BPT_WRITE", 1), True, "write"
    if mode in ("read", "r"):
        return _bpt_const(ida_dbg_mod, "BPT_READ", 2), True, "read"
    if mode in ("rw", "rdwr", "readwrite"):
        return _bpt_const(ida_dbg_mod, "BPT_RDWR", 3), True, "rdwr"
    if mode == "hw_exec":
        return _bpt_const(ida_dbg_mod, "BPT_EXEC", 0), True, "exec"
    if mode in ("exec", "x"):
        if is_hw:
            return _bpt_const(ida_dbg_mod, "BPT_EXEC", 0), True, "exec"
        return _bpt_const(ida_dbg_mod, "BPT_SOFT", 4), False, "soft"
    if mode in ("soft", "sw", "software"):
        return _bpt_const(ida_dbg_mod, "BPT_SOFT", 4), False, "soft"
    raise ValueError(f"Invalid breakpoint mode '{mode_str}'")

def _parse_log_regs_arg(log_regs):
    if log_regs is None:
        return []
    if isinstance(log_regs, str):
        if len(log_regs) > 1024 or "\x00" in log_regs:
            raise ValueError("log_regs must not contain NUL bytes")
        return [r.strip() for r in log_regs.split(",") if r.strip()]
    if isinstance(log_regs, (list, tuple)):
        if len(log_regs) > 64:
            raise ValueError("log_regs may contain at most 64 register names")
        out = []
        for item in log_regs:
            if not isinstance(item, str) or len(item) > 64 or "\x00" in item:
                raise ValueError("log_regs items must be strings without NUL bytes")
            if item.strip():
                out.append(item.strip())
        return out
    raise ValueError("log_regs must be a comma-separated string or list of register names")


def dbg_set_bp(ea, is_hw=False, bp_type=None, size=0, condition=None, elang="Python", pass_count=0,
               trace_only=False, enabled=True, hardware=None, mode=None, tid=None, action=None,
               auto_continue=False, log_regs=None):
    condition = _require_condition_exec_allowed(condition)
    is_hw = _req_bool(is_hw, "hardware")
    if hardware is not None:
        is_hw = _req_bool(hardware, "hardware")
    trace_only = _req_bool(trace_only, "trace_only")
    enabled = _req_bool(enabled, "enabled")
    auto_continue = _req_bool(auto_continue, "auto_continue")
    if mode is not None and (not isinstance(mode, str) or len(mode) > 64 or "\x00" in mode):
        raise ValueError("mode must be a string without NUL bytes")
    if bp_type is not None and (not isinstance(bp_type, str) or len(bp_type) > 64 or "\x00" in bp_type):
        raise ValueError("mode must be a string without NUL bytes")
    if elang is not None:
        elang = _validate_bp_elang_arg(elang)
    if mode is not None and bp_type is None:
        bp_type = mode
    if bp_type is not None:
        _resolve_bpt_type(None, bp_type, is_hw)
    size = bounded_int(size, 'breakpoint size', 0, 64)
    pass_count = bounded_int(pass_count, 'pass_count', 0, 2 ** 31 - 1)
    if tid is not None:
        tid = bounded_int(tid, 'tid', 0, 2 ** 31 - 1)
    validated_act = _validate_bp_action_arg(action)
    act_norm = validated_act or ("log_and_continue" if auto_continue else "stop")
    if act_norm in ("log_and_continue", "log_continue", "continue", "auto_continue"):
        auto_continue = True
        act_norm = "log_and_continue"
    else:
        act_norm = "stop"
    log_regs = _parse_log_regs_arg(log_regs)
    def _inner():
        import ida_dbg
        dbg_on = bool(ida_dbg.is_debugger_on()) if callable(getattr(ida_dbg, "is_debugger_on", None)) else False
        if not dbg_on and callable(getattr(ida_bytes, "is_mapped", None)) and not ida_bytes.is_mapped(ea):
            raise ValueError(f"Address {hex(ea)} is not mapped")
        btype, hw_flag, mode_name = _resolve_bpt_type(ida_dbg, bp_type, is_hw)
        bp_size = size if size > 0 else (1 if hw_flag else 0)
        # Keep exact 3-arg or 1-arg add_bpt call when default software/hw exec is used
        if hw_flag or (bp_type and str(bp_type).lower() not in ("exec", "x", "soft", "sw", "software")) or size > 1:
            ok = bool(ida_dbg.add_bpt(ea, bp_size, btype))
        else:
            ok = bool(ida_dbg.add_bpt(ea))
        if ok and (condition or pass_count > 0 or trace_only or not enabled):
            if hasattr(ida_dbg, 'bpt_t') and hasattr(ida_dbg, 'get_bpt') and hasattr(ida_dbg, 'update_bpt'):
                bp = ida_dbg.bpt_t()
                if ida_dbg.get_bpt(ea, bp):
                    if condition:
                        bp.condition = condition
                        if elang:
                            bp.elang = str(elang)
                    if pass_count > 0:
                        bp.pass_count = int(pass_count)
                    if trace_only:
                        bpt_trace = getattr(ida_dbg, 'BPT_TRACE', 2)
                        bpt_brk = getattr(ida_dbg, 'BPT_BRK', 1)
                        bp.flags = (bp.flags | bpt_trace) & ~bpt_brk
                    if not enabled:
                        bpt_enabled = getattr(ida_dbg, 'BPT_ENABLED', 8)
                        bp.flags &= ~bpt_enabled
                    ida_dbg.update_bpt(bp)
        mod_rva = _format_module_rva_inner(ea)
        if ok:
            prev = _bp_policies.get(ea, {})
            _bp_policies[ea] = {
                "tid": tid,
                "action": act_norm,
                "auto_continue": bool(auto_continue),
                "log_regs": log_regs,
                "hit_count": int(prev.get("hit_count", 0)),
                "module_rva": mod_rva,
            }
        return {
            "success": ok,
            "ea": hex(ea),
            "module_rva": mod_rva,
            "hardware": hw_flag,
            "mode": mode_name,
            "size": bp_size,
            "condition": condition,
            "pass_count": pass_count,
            "trace_only": bool(trace_only),
            "enabled": bool(enabled),
            "tid": tid,
            "action": act_norm,
            "auto_continue": bool(auto_continue),
            "log_regs": log_regs,
        }
    return safe_write(_inner)

def dbg_del_bp(ea):
    def _inner():
        import ida_dbg
        ok = bool(ida_dbg.del_bpt(ea))
        _bp_policies.pop(ea, None)
        return {"success": ok, "ea": hex(ea), "module_rva": _format_module_rva_inner(ea)}
    return safe_write(_inner)

def dbg_toggle_bp(ea, enabled=True, enable=None):
    if enable is not None:
        enabled = _req_bool(enable, "enable")
    else:
        enabled = _req_bool(enabled, "enabled")
    def _inner():
        import ida_dbg
        if enabled:
            ok = bool(ida_dbg.enable_bpt(ea, True) if hasattr(ida_dbg, 'enable_bpt') else False)
        else:
            if hasattr(ida_dbg, 'disable_bpt'):
                ok = bool(ida_dbg.disable_bpt(ea))
            elif hasattr(ida_dbg, 'enable_bpt'):
                ok = bool(ida_dbg.enable_bpt(ea, False))
            else:
                ok = False
        return {"success": ok, "ea": hex(ea), "module_rva": _format_module_rva_inner(ea), "enabled": enabled}
    return safe_write(_inner)

def dbg_update_bp(ea, condition=None, elang=None, pass_count=None, trace_only=None, enabled=None,
                  mode=None, size=None, tid=None, action=None, auto_continue=None, log_regs=None):
    condition = _require_condition_exec_allowed(condition)
    trace_only = _opt_bool(trace_only, "trace_only")
    enabled = _opt_bool(enabled, "enabled")
    auto_continue = _opt_bool(auto_continue, "auto_continue")
    if pass_count is not None:
        pass_count = bounded_int(pass_count, 'pass_count', 0, 2 ** 31 - 1)
    if size is not None:
        size = bounded_int(size, 'breakpoint size', 0, 64)
    if tid is not None and tid != -1:
        tid = bounded_int(tid, 'tid', 0, 2 ** 31 - 1)
    action = _validate_bp_action_arg(action)
    if mode is not None:
        if not isinstance(mode, str) or len(mode) > 64 or "\x00" in mode:
            raise ValueError("mode must be a string without NUL bytes")
        _resolve_bpt_type(None, mode, True)
    if elang is not None:
        elang = _validate_bp_elang_arg(elang)
    parsed_log_regs = _parse_log_regs_arg(log_regs) if log_regs is not None else None
    def _inner():
        import ida_dbg
        if not (hasattr(ida_dbg, 'bpt_t') and hasattr(ida_dbg, 'get_bpt') and hasattr(ida_dbg, 'update_bpt')):
            return {"error": "Breakpoint update API not available"}
        bp = ida_dbg.bpt_t()
        if not ida_dbg.get_bpt(ea, bp):
            return {"error": f"No breakpoint found at {hex(ea)}"}
        if condition is not None:
            bp.condition = condition
            if not condition and hasattr(bp, 'elang'):
                bp.elang = ""
        eff_cond = condition if condition is not None else (getattr(bp, 'condition', '') or '').strip()
        if elang is not None and eff_cond:
            bp.elang = str(elang)
        if pass_count is not None:
            bp.pass_count = int(pass_count)
        if mode is not None:
            btype, _, _ = _resolve_bpt_type(ida_dbg, mode, True)
            bp.type = btype
        if size is not None and size > 0:
            bp.size = int(size)
        if trace_only is not None:
            bpt_trace = getattr(ida_dbg, 'BPT_TRACE', 2)
            bpt_brk = getattr(ida_dbg, 'BPT_BRK', 1)
            if trace_only:
                bp.flags = (bp.flags | bpt_trace) & ~bpt_brk
            else:
                bp.flags = (bp.flags | bpt_brk) & ~bpt_trace
        if enabled is not None:
            bpt_enabled = getattr(ida_dbg, 'BPT_ENABLED', 8)
            if enabled:
                bp.flags |= bpt_enabled
            else:
                bp.flags &= ~bpt_enabled
        ok = bool(ida_dbg.update_bpt(bp))
        pol = _bp_policies.setdefault(ea, {
            "tid": None, "action": "stop", "auto_continue": False,
            "log_regs": [], "hit_count": 0, "module_rva": _format_module_rva_inner(ea)
        })
        if tid is not None:
            pol["tid"] = None if tid in (0, -1) else tid
        if action is not None:
            act_norm = str(action).strip().lower()
            pol["action"] = "log_and_continue" if act_norm in ("log_and_continue", "log_continue", "continue", "auto_continue") else "stop"
            pol["auto_continue"] = pol["action"] == "log_and_continue"
        if auto_continue is not None:
            pol["auto_continue"] = bool(auto_continue)
            pol["action"] = "log_and_continue" if pol["auto_continue"] else "stop"
        if parsed_log_regs is not None:
            pol["log_regs"] = parsed_log_regs
        return {
            "success": ok,
            "ea": hex(ea),
            "module_rva": pol.get("module_rva") or _format_module_rva_inner(ea),
            "condition": getattr(bp, 'condition', None),
            "pass_count": getattr(bp, 'pass_count', 0),
            "enabled": bool(bp.flags & getattr(ida_dbg, 'BPT_ENABLED', 8)),
            "tid": pol.get("tid"),
            "action": pol.get("action", "stop"),
            "auto_continue": bool(pol.get("auto_continue", False)),
            "log_regs": pol.get("log_regs", []),
            "hit_count": pol.get("hit_count", 0),
        }
    return safe_write(_inner)

def dbg_list_bps():
    def _inner():
        import ida_dbg
        type_names = {
            _bpt_const(ida_dbg, "BPT_EXEC", 0): "exec",
            _bpt_const(ida_dbg, "BPT_WRITE", 1): "write",
            _bpt_const(ida_dbg, "BPT_READ", 2): "read",
            _bpt_const(ida_dbg, "BPT_RDWR", 3): "rdwr",
            _bpt_const(ida_dbg, "BPT_SOFT", 4): "soft",
        }
        bps = []
        qty = ida_dbg.get_bpt_qty() if hasattr(ida_dbg, 'get_bpt_qty') else 0
        for i in range(qty):
            bp = ida_dbg.bpt_t()
            if ida_dbg.getn_bpt(i, bp):
                bpt_enabled = getattr(ida_dbg, 'BPT_ENABLED', 8)
                bpt_trace = getattr(ida_dbg, 'BPT_TRACE', 2)
                bpt_brk = getattr(ida_dbg, 'BPT_BRK', 1)
                is_hw = bool(bp.is_hwbpt()) if hasattr(bp, 'is_hwbpt') else (bp.type != _bpt_const(ida_dbg, "BPT_SOFT", 4))
                pol = _bp_policies.get(bp.ea, {})
                bps.append({
                    "ea": hex(bp.ea),
                    "module_rva": pol.get("module_rva") or _format_module_rva_inner(bp.ea),
                    "size": bp.size,
                    "type": bp.type,
                    "type_name": type_names.get(bp.type, f"type_{bp.type}"),
                    "hardware": is_hw,
                    "enabled": bool(bp.flags & bpt_enabled),
                    "pass_count": getattr(bp, 'pass_count', 0),
                    "hit_count": int(pol.get("hit_count", 0)),
                    "condition": getattr(bp, 'condition', "") or "",
                    "elang": getattr(bp, 'elang', "") or "",
                    "trace_only": bool((bp.flags & bpt_trace) and not (bp.flags & bpt_brk)),
                    "tid": pol.get("tid"),
                    "action": pol.get("action", "stop"),
                    "auto_continue": bool(pol.get("auto_continue", False)),
                    "log_regs": pol.get("log_regs", []),
                })
        return {"breakpoints": bps, "count": len(bps)}
    return safe_read(_inner)

def dbg_export_bps(output_path=None):
    """Export all current breakpoints (including module+RVA, conditions, and hit actions) to JSON."""
    out_file = _validate_trusted_file_path(output_path, write=True) if output_path else None
    res = dbg_list_bps()
    payload = {
        "version": BRIDGE_VERSION,
        "exported_at": round(_time.time(), 3),
        "count": res.get("count", 0),
        "breakpoints": res.get("breakpoints", []),
    }
    if out_file:
        out_dir = os.path.dirname(out_file)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(out_file, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        payload["saved_to"] = out_file
    return payload

def dbg_import_bps(breakpoints=None, input_path=None, clear_existing=False):
    """Restore a set of breakpoints from a list or JSON file, resolving module+RVA across ASLR."""
    clear_existing = _req_bool(clear_existing, "clear_existing")
    if input_path is not None:
        if not isinstance(input_path, str):
            raise ValueError("input_path must be a string")
        if input_path.strip():
            in_file = _validate_trusted_file_path(input_path, write=False)
            if not os.path.isfile(in_file):
                return {"error": "Breakpoint file not found"}
            with open(in_file, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                breakpoints = loaded.get("breakpoints", [])
            elif isinstance(loaded, list):
                breakpoints = loaded
            else:
                raise ValueError("Breakpoint import file must contain a JSON object or array")
    if not isinstance(breakpoints, list) or len(breakpoints) > 1024:
        raise ValueError("breakpoints must be a list of at most 1024 items")

    validated_items = []
    for idx, item in enumerate(breakpoints):
        if not isinstance(item, dict):
            raise ValueError(f"breakpoints[{idx}] must be an object")
        raw_mod_rva = item.get("module_rva")
        if raw_mod_rva is not None:
            if not isinstance(raw_mod_rva, str) or len(raw_mod_rva) > 1024 or "\x00" in raw_mod_rva or "\x00" in unquote(raw_mod_rva):
                raise ValueError("module_rva must be a string without NUL bytes")
            raw_mod_rva = raw_mod_rva.strip() or None
        raw_ea = item.get("ea")
        if raw_ea is not None:
            if isinstance(raw_ea, bool) or not isinstance(raw_ea, (str, int)):
                raise ValueError("ea must be a hexadecimal string, symbol, or integer")
            if isinstance(raw_ea, str):
                if len(raw_ea) > 1024 or "\x00" in raw_ea or "\x00" in unquote(raw_ea):
                    raise ValueError("ea must not contain NUL bytes")
                raw_ea = raw_ea.strip() or None
        if raw_mod_rva is None and raw_ea is None:
            raise ValueError(f"breakpoints[{idx}] requires 'ea' or 'module_rva'")

        hw = _field_bool(item, "hardware", False)
        if "type_name" in item and item["type_name"] is not None:
            if not isinstance(item["type_name"], str) or len(item["type_name"]) > 64 or "\x00" in item["type_name"]:
                raise ValueError("type_name must be a string without NUL bytes")
        if "mode" in item and item["mode"] is not None:
            if not isinstance(item["mode"], str) or len(item["mode"]) > 64 or "\x00" in item["mode"]:
                raise ValueError("mode must be a string without NUL bytes")
        eff_mode = item.get("type_name") or item.get("mode") or "exec"
        _resolve_bpt_type(None, eff_mode, hw)
        sz = bounded_int(1 if "size" not in item else item["size"], "breakpoint size", 0, 64)
        cond = _require_condition_exec_allowed("" if item.get("condition") is None else item["condition"])
        if "elang" in item and item["elang"] is not None:
            validated_elang = _validate_bp_elang_arg(item["elang"])
            eff_elang = validated_elang or "Python"
        else:
            eff_elang = "Python"
        pc = bounded_int(0 if "pass_count" not in item else item["pass_count"], "pass_count", 0, 2 ** 31 - 1)
        tr = _field_bool(item, "trace_only", False)
        en = _field_bool(item, "enabled", True)
        tid_val = bounded_int(item["tid"], "tid", 0, 2 ** 31 - 1) if item.get("tid") is not None else None
        act = _validate_bp_action_arg(item.get("action", "stop")) or "stop"
        ac = _field_bool(item, "auto_continue", False)
        lr = _parse_log_regs_arg(item.get("log_regs", []))
        validated_items.append((raw_mod_rva, raw_ea, hw, eff_mode, sz, cond, eff_elang, pc, tr, en, tid_val, act, ac, lr))

    if clear_existing:
        existing = dbg_list_bps().get("breakpoints", [])
        for item in existing:
            try:
                dbg_del_bp(parse_ea(item["ea"]))
            except Exception:
                pass

    restored = []
    errors = []
    for raw_mod_rva, raw_ea, hw, eff_mode, sz, cond, eff_elang, pc, tr, en, tid_val, act, ac, lr in validated_items:
        label = str(raw_mod_rva if raw_mod_rva is not None else raw_ea)
        try:
            if raw_mod_rva is not None:
                try:
                    target_ea = parse_ea(raw_mod_rva)
                except ValueError:
                    if raw_ea is None:
                        raise
                    target_ea = parse_ea(raw_ea)
            else:
                target_ea = parse_ea(raw_ea)
            bp_res = dbg_set_bp(
                target_ea,
                hardware=hw,
                mode=eff_mode,
                size=sz,
                condition=cond,
                elang=eff_elang,
                pass_count=pc,
                trace_only=tr,
                enabled=en,
                tid=tid_val,
                action=act,
                auto_continue=ac,
                log_regs=lr,
            )
            if bp_res.get("success", False):
                restored.append(bp_res)
            else:
                errors.append({"target": label, "error": bp_res.get("error") or f"IDA refused breakpoint at {hex(target_ea)}"})
        except Exception as exc:
            errors.append({"target": label, "error": str(exc)})
    return {
        "success": len(errors) == 0,
        "restored": restored,
        "restored_count": len(restored),
        "errors": errors,
    }

def dbg_step_into_api(wait=False, timeout=5):
    wait = _req_bool(wait, "wait")
    timeout = bounded_int(timeout, "timeout", 0, 300)
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        _last_dbg_stop_reason = "paused"
        return {"success": bool(ida_dbg.step_into())}
    res = safe_write(_inner)
    if res.get("success") and wait:
        res.update(_dbg_wait_sliced(timeout_sec=timeout, for_helper=True))
    return res

def dbg_step_over_api(wait=False, timeout=5):
    wait = _req_bool(wait, "wait")
    timeout = bounded_int(timeout, "timeout", 0, 300)
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        _last_dbg_stop_reason = "paused"
        return {"success": bool(ida_dbg.step_over())}
    res = safe_write(_inner)
    if res.get("success") and wait:
        res.update(_dbg_wait_sliced(timeout_sec=timeout, for_helper=True))
    return res

def dbg_step_out_api(wait=False, timeout=5):
    """Step until current function returns (step_until_ret)."""
    wait = _req_bool(wait, "wait")
    timeout = bounded_int(timeout, "timeout", 0, 300)
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        _last_dbg_stop_reason = "paused"
        ok = bool(ida_dbg.step_until_ret()) if hasattr(ida_dbg, 'step_until_ret') else False
        return {"success": ok}
    res = safe_write(_inner)
    if res.get("success") and wait:
        res.update(_dbg_wait_sliced(timeout_sec=timeout, for_helper=True))
    return res

def dbg_run_to_api(ea, pid=-1, tid=0, wait=False, timeout=10):
    """Run execution until address ea."""
    pid = bounded_int(pid, "pid", -1, 2 ** 31 - 1)
    tid = bounded_int(tid, "tid", 0, 2 ** 31 - 1)
    wait = _req_bool(wait, "wait")
    timeout = bounded_int(timeout, "timeout", 0, 300)
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        dbg_on = bool(ida_dbg.is_debugger_on()) if hasattr(ida_dbg, 'is_debugger_on') else False
        if not dbg_on:
            _require_dbg_control_allowed()
            _auto_select_debugger(ida_dbg)
        _last_dbg_stop_reason = "paused"
        ok = bool(ida_dbg.run_to(ea)) if hasattr(ida_dbg, 'run_to') else False
        return {"success": ok, "target_ea": hex(ea), "target_module_rva": _format_module_rva_inner(ea)}
    res = safe_write(_inner)
    if res.get("success") and wait:
        res.update(_dbg_wait_sliced(timeout_sec=timeout, for_helper=True))
    return res

def dbg_continue_api(wait=False, timeout=10):
    wait = _req_bool(wait, "wait")
    timeout = bounded_int(timeout, "timeout", 0, 300)
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        _last_dbg_stop_reason = None
        return {"success": bool(ida_dbg.continue_process())}
    res = safe_write(_inner)
    if res.get("success") and wait:
        res.update(_dbg_wait_sliced(timeout_sec=timeout, for_helper=True))
    return res

def dbg_pause_api():
    def _inner():
        global _last_dbg_stop_reason
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        _last_dbg_stop_reason = "paused"
        ok = bool(ida_dbg.suspend_process())
        return {"success": ok, "status": "paused" if ok else _explicit_dbg_status(ida_dbg)}
    return safe_write(_inner)

def dbg_wait_event(timeout=5, resume=False, wait_for_suspend=True, silent=True, wfne=None):
    """Wait synchronously for the next debugger event using non-blocking main-thread slices."""
    return _dbg_wait_sliced(
        timeout_sec=timeout,
        resume=resume,
        wait_for_suspend=wait_for_suspend,
        silent=silent,
        wfne=wfne,
        for_helper=False,
    )

def _telescope_pointer_inner(val):
    """Annotate an integer candidate pointer with symbol/function/string/module_rva metadata."""
    if not isinstance(val, int) or val < 0x1000 or val >= ida_idaapi.BADADDR:
        return None
    info = {}
    try:
        func = ida_funcs.get_func(val) if hasattr(ida_funcs, 'get_func') else None
        if func is not None:
            fname = ida_funcs.get_func_name(func.start_ea)
            if fname:
                off = val - func.start_ea
                info["symbol"] = f"{fname}+{hex(off)}" if off > 0 else fname
    except Exception:
        pass
    if "symbol" not in info and hasattr(ida_name, 'get_name'):
        try:
            nm = ida_name.get_name(val)
            if nm:
                info["symbol"] = nm
        except Exception:
            pass
    try:
        rva = _format_module_rva_inner(val)
        if rva and rva != hex(val):
            info["module_rva"] = rva
    except Exception:
        pass
    try:
        if hasattr(ida_bytes, 'get_strlit_contents'):
            s = ida_bytes.get_strlit_contents(val, -1, 0)
            if isinstance(s, (bytes, bytearray)) and len(s) >= 2:
                txt = s[:64].decode("utf-8", errors="ignore")
                if txt and all(32 <= ord(c) < 127 for c in txt):
                    info["string"] = txt
    except Exception:
        pass
    return info or None


def dbg_get_regs(tid=None, include_all=False):
    def _inner():
        import ida_dbg
        state = ida_dbg.get_process_state() if hasattr(ida_dbg, 'get_process_state') else 0
        status = _explicit_dbg_status(ida_dbg, state)
        if status == "not_attached":
            return {"status": "not_attached", "registers": {}, "message": "No active debugger"}
        if status == "running":
            return {"status": "running", "registers": {}, "message": "Process is currently running (not suspended)"}
        prev_tid = ida_dbg.get_current_thread() if hasattr(ida_dbg, 'get_current_thread') else None
        need_switch = tid is not None and (prev_tid is None or int(tid) != int(prev_tid))
        switched = False
        if need_switch and hasattr(ida_dbg, 'select_thread'):
            try:
                switched = bool(ida_dbg.select_thread(int(tid)))
            except Exception:
                switched = False
        try:
            regs = _read_regs_inner(ida_dbg, tid=tid, include_all=include_all)
            if need_switch and not switched:
                ip_val, sp_val = None, None
                for rn in ("rip", "eip", "pc"):
                    if rn in regs and isinstance(regs[rn], str) and regs[rn].startswith("0x"):
                        ip_val = int(regs[rn], 16)
                        break
                for rn in ("rsp", "esp", "sp"):
                    if rn in regs and isinstance(regs[rn], str) and regs[rn].startswith("0x"):
                        sp_val = int(regs[rn], 16)
                        break
            else:
                ip_val, sp_val = _dbg_read_ip_sp(ida_dbg)
            eff_tid = int(tid) if tid is not None else prev_tid
        finally:
            if switched and prev_tid is not None:
                try:
                    ida_dbg.select_thread(int(prev_tid))
                except Exception:
                    pass
        if need_switch and not switched and not regs:
            return {"status": status, "error": f"Cannot select thread {int(tid)}", "registers": {}}
        telescoped = {}
        for rname, rhex in regs.items():
            if isinstance(rhex, str) and rhex.startswith("0x"):
                try:
                    ann = _telescope_pointer_inner(int(rhex, 16))
                    if ann:
                        telescoped[rname] = ann
                except Exception:
                    continue
        res = {
            "status": status,
            "current_tid": eff_tid,
            "registers": regs,
            "telescoped": telescoped,
        }
        if ip_val is not None:
            res["ip"] = hex(ip_val)
            res["ip_module_rva"] = _format_module_rva_inner(ip_val)
        if sp_val is not None:
            res["sp"] = hex(sp_val)
        return res
    return safe_read(_inner)

def dbg_set_reg(name, value, tid=None):
    """Set CPU register value in the active debugger, restoring the previously selected thread."""
    if not isinstance(name, str) or not name.strip() or len(name) > 64 or "\x00" in name:
        raise ValueError("Register name must be a non-empty string without NUL bytes")
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError("Register value must be an int or hex string")
    if isinstance(value, str) and "\x00" in value:
        raise ValueError("Register value must not contain NUL bytes")
    int_val = int(value.strip(), 0) if isinstance(value, str) else int(value)
    if not 0 <= int_val < (1 << 64):
        raise ValueError("Register value must be between 0 and 0xffffffffffffffff")
    if tid is not None:
        tid = bounded_int(tid, 'tid', 0, 2 ** 31 - 1)
    def _inner():
        import ida_dbg
        if not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        if hasattr(ida_dbg, 'get_process_state') and ida_dbg.get_process_state() != -1:
            return {"success": False, "error": "Process is not suspended"}
        prev_tid = ida_dbg.get_current_thread() if hasattr(ida_dbg, 'get_current_thread') else None
        need_switch = tid is not None and (prev_tid is None or int(tid) != int(prev_tid))
        switched = False
        if need_switch:
            if not hasattr(ida_dbg, 'select_thread'):
                return {"success": False, "error": f"Cannot select thread {int(tid)}"}
            try:
                switched = bool(ida_dbg.select_thread(int(tid)))
            except Exception:
                switched = False
            if not switched:
                return {"success": False, "error": f"Cannot select thread {int(tid)}"}
        try:
            ok = bool(ida_dbg.set_reg_val(name.strip(), int_val))
            readback = None
            try:
                rb = ida_dbg.get_reg_val(name.strip())
                if isinstance(rb, int):
                    readback = hex(rb)
            except Exception:
                pass
        finally:
            if switched and prev_tid is not None:
                try:
                    ida_dbg.select_thread(int(prev_tid))
                except Exception:
                    pass
        return {"success": ok, "register": name.strip(), "value": hex(int_val), "readback": readback}
    return safe_write(_inner)

def dbg_read_mem(ea, size):
    size = bounded_int(size, 'memory read size', 1, MAX_TRANSFER)
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        data = ida_idd.dbg_read_memory(ea, size)
        if not data:
            return {"error": f"Cannot read {size} bytes at {hex(ea)}"}
        ascii_preview = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:256])
        try:
            import ida_ida
            is_64 = ida_ida.inf_is_64bit() if hasattr(ida_ida, 'inf_is_64bit') else True
            is_be = ida_ida.inf_is_be() if hasattr(ida_ida, 'inf_is_be') else False
        except Exception:
            is_64, is_be = True, False
        ptr_sz = 8 if is_64 else 4
        endian = "big" if is_be else "little"
        pointers = []
        for off in range(0, min(len(data), 256) - ptr_sz + 1, ptr_sz):
            pval = int.from_bytes(data[off:off + ptr_sz], endian)
            ann = _telescope_pointer_inner(pval)
            if ann:
                pointers.append({"offset": hex(off), "ea": hex(ea + off), "target": hex(pval), **ann})
        return {
            "ea": hex(ea),
            "size": len(data),
            "hex": ' '.join(f'{b:02X}' for b in data),
            "ascii": ascii_preview,
            "pointers": pointers,
        }
    return safe_read(_inner)

def dbg_write_mem(ea, hex_bytes):
    if not isinstance(hex_bytes, str):
        raise ValueError("bytes must be a hex string")
    data = bytes.fromhex(hex_bytes)
    bounded_int(len(data), 'memory write size', 1, MAX_TRANSFER)
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        ok = ida_idd.dbg_write_memory(ea, data)
        if type(ok) is bool:
            written = len(data) if ok else 0
            success = ok
        else:
            written = int(ok) if isinstance(ok, int) else 0
            success = (ok == len(data))
        return {"success": success, "ea": hex(ea), "size": len(data), "written": written}
    return safe_write(_inner)

def dbg_get_modules():
    """List loaded modules/DLLs/shared libraries in the debugged process."""
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        modules = []
        if hasattr(ida_idd, 'modinfo_t') and hasattr(ida_dbg, 'get_first_module'):
            mod = ida_idd.modinfo_t()
            ok = ida_dbg.get_first_module(mod)
            while ok:
                modules.append({
                    "name": mod.name,
                    "base": hex(mod.base) if mod.base != ida_idaapi.BADADDR else None,
                    "size": int(mod.size),
                    "end": hex(mod.base + mod.size) if mod.base != ida_idaapi.BADADDR and mod.size else None,
                    "rebase_to": hex(mod.rebase_to) if getattr(mod, 'rebase_to', ida_idaapi.BADADDR) != ida_idaapi.BADADDR else None,
                })
                ok = ida_dbg.get_next_module(mod)
        return {"modules": modules, "count": len(modules)}
    return safe_read(_inner)

def dbg_get_memory_map(refresh=False):
    """Retrieve live process virtual memory regions and permissions."""
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        if refresh and hasattr(ida_dbg, 'refresh_debugger_memory'):
            try:
                ida_dbg.refresh_debugger_memory()
            except Exception:
                pass
        regions = []
        if hasattr(ida_idd, 'meminfo_vec_t') and hasattr(ida_dbg, 'get_dbg_memory_info'):
            ranges = ida_idd.meminfo_vec_t()
            if ida_dbg.get_dbg_memory_info(ranges) > 0:
                for m in ranges:
                    perm_str = (
                        f"{'r' if m.perm & ida_segment.SEGPERM_READ else '-'}"
                        f"{'w' if m.perm & ida_segment.SEGPERM_WRITE else '-'}"
                        f"{'x' if m.perm & ida_segment.SEGPERM_EXEC else '-'}"
                    )
                    regions.append({
                        "start": hex(m.start_ea),
                        "end": hex(m.end_ea),
                        "size": int(m.end_ea - m.start_ea),
                        "name": m.name or "",
                        "sclass": m.sclass or "",
                        "perm": perm_str,
                        "bitness": {0: 16, 1: 32, 2: 64}.get(getattr(m, 'bitness', 2), 64),
                    })
        elif hasattr(ida_idd, 'dbg_get_memory_info'):
            raw = ida_idd.dbg_get_memory_info() or []
            for item in raw:
                start_ea, end_ea, mname, sclass, _sbase, bitness, perm = item
                perm_str = f"{'r' if perm & 4 else '-'}{'w' if perm & 2 else '-'}{'x' if perm & 1 else '-'}"
                regions.append({
                    "start": hex(start_ea),
                    "end": hex(end_ea),
                    "size": int(end_ea - start_ea),
                    "name": mname or "",
                    "sclass": sclass or "",
                    "perm": perm_str,
                    "bitness": {0: 16, 1: 32, 2: 64}.get(bitness, 64),
                })
        return {"regions": regions, "count": len(regions)}
    return safe_read(_inner)

def dbg_refresh_memory_api():
    """Force IDA to refresh debugger memory layout and contents."""
    def _inner():
        import ida_dbg
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        if hasattr(ida_dbg, 'invalidate_dbgmem_config'):
            ida_dbg.invalidate_dbgmem_config()
        if hasattr(ida_dbg, 'invalidate_dbgmem_contents'):
            ida_dbg.invalidate_dbgmem_contents(0, ida_idaapi.BADADDR)
        if hasattr(ida_dbg, 'refresh_debugger_memory'):
            ida_dbg.refresh_debugger_memory()
        return {"success": True}
    return safe_write(_inner)

def _compile_wildcard_bytes(pattern_str):
    tokens = pattern_str.strip().split()
    # If not valid hex/wildcard tokens, treat as UTF-8 string bytes
    if not tokens or not all(t in ('?', '??') or re.fullmatch(r'[0-9a-fA-F]{2}', t) for t in tokens):
        raw = pattern_str.encode('utf-8')
        return re.compile(re.escape(raw), re.DOTALL)
    regex_parts = []
    for t in tokens:
        if t in ('?', '??'):
            regex_parts.append(b'.')
        else:
            regex_parts.append(re.escape(bytes([int(t, 16)])))
    return re.compile(b''.join(regex_parts), re.DOTALL)

def dbg_search_memory_api(pattern, start_ea=None, end_ea=None, max_results=50):
    """Search live process memory for hex pattern (with ?? wildcards) or string."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError("pattern must be a non-empty string")
    max_results = bounded_int(max_results, 'max_results', 1, 500)
    compiled = _compile_wildcard_bytes(pattern)
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        scan_ranges = []
        if start_ea is not None and end_ea is not None and end_ea > start_ea:
            scan_ranges.append((start_ea, min(end_ea, start_ea + 64 * 1024 * 1024)))
        else:
            mmap = dbg_get_memory_map().get("regions", [])
            for reg in mmap:
                if 'r' not in reg.get("perm", ""):
                    continue
                s = int(reg["start"], 16)
                e = int(reg["end"], 16)
                if start_ea is not None and e <= start_ea:
                    continue
                if end_ea is not None and s >= end_ea:
                    continue
                s = max(s, start_ea) if start_ea is not None else s
                e = min(e, end_ea) if end_ea is not None else e
                if e > s:
                    scan_ranges.append((s, min(e, s + 64 * 1024 * 1024)))
        matches = []
        seen_hits = set()
        chunk_size = 256 * 1024
        max_scan_budget = 128 * 1024 * 1024
        scanned_bytes = 0
        tokens = pattern.strip().split()
        if tokens and all(t in ('?', '??') or re.fullmatch(r'[0-9a-fA-F]{2}', t) for t in tokens):
            pat_len = len(tokens)
        else:
            pat_len = len(pattern.encode('utf-8'))
        overlap = min(max(64, pat_len), chunk_size // 2)
        for r_start, r_end in scan_ranges:
            cur = r_start
            while cur < r_end and len(matches) < max_results and scanned_bytes < max_scan_budget:
                read_len = min(chunk_size, r_end - cur)
                scanned_bytes += read_len
                buf = ida_idd.dbg_read_memory(cur, read_len)
                if buf:
                    for m in compiled.finditer(buf):
                        hit_ea = cur + m.start()
                        if hit_ea in seen_hits:
                            continue
                        seen_hits.add(hit_ea)
                        func = ida_funcs.get_func(hit_ea)
                        matches.append({
                            "ea": hex(hit_ea),
                            "bytes": buf[m.start():m.end()].hex().upper(),
                            "func": ida_funcs.get_func_name(func.start_ea) if func else None,
                        })
                        if len(matches) >= max_results:
                            break
                if cur + read_len >= r_end:
                    break
                cur += max(1, read_len - overlap)
        return {"pattern": pattern, "results": matches, "count": len(matches)}
    return safe_read(_inner)

def dbg_get_threads():
    def _inner():
        import ida_dbg
        threads = []
        cur_tid = ida_dbg.get_current_thread() if hasattr(ida_dbg, 'get_current_thread') else None
        for i in range(ida_dbg.get_thread_qty()):
            tid = ida_dbg.getn_thread(i)
            # IDA 9.5 uses getn_thread_name(i) instead of removed get_thread_name(tid)
            if hasattr(ida_dbg, 'getn_thread_name'):
                name = ida_dbg.getn_thread_name(i)
            elif hasattr(ida_dbg, 'get_thread_name'):
                name = ida_dbg.get_thread_name(tid)
            else:
                name = ""
            threads.append({"tid": tid, "name": name or "", "is_current": tid == cur_tid})
        return {"threads": threads, "current_tid": cur_tid, "count": len(threads)}
    return safe_read(_inner)

def dbg_thread_control(tid, action="select"):
    """Select, suspend, or resume a thread by TID."""
    tid = bounded_int(tid, 'tid', 0, 2 ** 31 - 1)
    if action is not None and not isinstance(action, str):
        raise ValueError("action must be a string")
    act = (action or "").strip().lower()
    if act not in ("select", "suspend", "resume"):
        raise ValueError("action must be 'select', 'suspend', or 'resume'")
    def _inner():
        import ida_dbg
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        if act == "select":
            ok = bool(ida_dbg.select_thread(tid))
        elif act == "suspend":
            ok = ida_dbg.suspend_thread(tid) >= 0
        else:
            ok = ida_dbg.resume_thread(tid) >= 0
        return {"success": ok, "tid": tid, "action": act}
    return safe_write(_inner)

def dbg_get_stack():
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        trace = ida_idd.call_stack_t()
        ok = ida_dbg.collect_stack_trace(ida_dbg.get_current_thread(), trace)
        if not ok:
            return {"error": "Cannot get call stack"}
        frames = []
        for i in range(len(trace)):
            f = trace[i]
            func = ida_funcs.get_func(f.funcea) if f.funcea != ida_idaapi.BADADDR else None
            func_name = ida_funcs.get_func_name(func.start_ea) if func else (ida_name.get_name(f.callea) or None)
            mod_name = None
            if hasattr(ida_idd, 'modinfo_t') and hasattr(ida_dbg, 'get_module_info'):
                mi = ida_idd.modinfo_t()
                if ida_dbg.get_module_info(f.callea, mi):
                    mod_name = _any_path_basename(mi.name) if mi.name else None
            frames.append({
                "index": i,
                "caller": hex(f.callea),
                "func": hex(f.funcea),
                "func_name": func_name,
                "module": mod_name,
                "fp": hex(f.fp),
            })
        return {"stack": frames, "count": len(frames)}
    return safe_read(_inner)

def dbg_configure_trace_api(mode=None, enabled=True, trace_size=None, options=None, insn=None, func=None, bblk=None, step=None, buf_size=None):
    """Enable/disable execution tracing (insn, func, bblk, step)."""
    if all(v is None for v in (mode, trace_size, options, insn, func, bblk, step, buf_size)):
        raise ValueError("Provide at least one trace configuration option (insn, func, bblk, step, mode, or buf_size)")
    enabled = _req_bool(enabled, "enabled")
    insn = _opt_bool(insn, "insn")
    func = _opt_bool(func, "func")
    bblk = _opt_bool(bblk, "bblk")
    step = _opt_bool(step, "step")
    if buf_size is not None and trace_size is None:
        trace_size = buf_size
    if trace_size is not None:
        trace_size = bounded_int(trace_size, 'trace_size', 0, 1000000)
    if mode is not None and (not isinstance(mode, str) or "\x00" in mode):
        raise ValueError("mode must be a string")
    if options is not None:
        options = bounded_int(options, 'options', 0, 0xFFFFFFFF)
    if mode is not None and mode.strip().lower() not in ("insn", "func", "bblk", "step"):
        raise ValueError("mode must be 'insn', 'func', 'bblk', or 'step'")
    def _inner():
        import ida_dbg
        if trace_size is not None and hasattr(ida_dbg, 'set_trace_size'):
            ida_dbg.set_trace_size(trace_size)
        # Support multi-flag dict-style calls (insn=..., func=..., bblk=..., step=...)
        if any(v is not None for v in (insn, func, bblk, step)):
            if insn is not None:
                if insn and hasattr(ida_dbg, 'enable_insn_trace'):
                    ida_dbg.enable_insn_trace(True)
                elif not insn and hasattr(ida_dbg, 'disable_insn_trace'):
                    ida_dbg.disable_insn_trace()
            if func is not None:
                if func and hasattr(ida_dbg, 'enable_func_trace'):
                    ida_dbg.enable_func_trace(True)
                elif not func and hasattr(ida_dbg, 'disable_func_trace'):
                    ida_dbg.disable_func_trace()
            if bblk is not None:
                if bblk and hasattr(ida_dbg, 'enable_bblk_trace'):
                    ida_dbg.enable_bblk_trace(True)
                elif not bblk and hasattr(ida_dbg, 'disable_bblk_trace'):
                    ida_dbg.disable_bblk_trace()
            if step is not None:
                if step and hasattr(ida_dbg, 'enable_step_trace'):
                    ida_dbg.enable_step_trace(1)
                elif not step and hasattr(ida_dbg, 'disable_step_trace'):
                    ida_dbg.disable_step_trace()
            return {
                "success": True,
                "insn_trace": bool(ida_dbg.is_insn_trace_enabled()) if hasattr(ida_dbg, 'is_insn_trace_enabled') else bool(insn),
                "func_trace": bool(ida_dbg.is_func_trace_enabled()) if hasattr(ida_dbg, 'is_func_trace_enabled') else bool(func),
                "bblk_trace": bool(ida_dbg.is_bblk_trace_enabled()) if hasattr(ida_dbg, 'is_bblk_trace_enabled') else bool(bblk),
                "step_trace": bool(ida_dbg.is_step_trace_enabled()) if hasattr(ida_dbg, 'is_step_trace_enabled') else bool(step),
                "trace_size": trace_size,
            }
        if mode is None:
            return {"success": True, "trace_size": trace_size}
        mode_norm = mode.strip().lower()
        if mode_norm not in ("insn", "func", "bblk", "step"):
            raise ValueError("mode must be 'insn', 'func', 'bblk', or 'step'")
        ok = False
        if mode_norm == "insn":
            if enabled and hasattr(ida_dbg, 'enable_insn_trace'):
                ok = bool(ida_dbg.enable_insn_trace(True))
            elif not enabled and hasattr(ida_dbg, 'disable_insn_trace'):
                ok = bool(ida_dbg.disable_insn_trace())
            if options is not None and hasattr(ida_dbg, 'set_insn_trace_options'):
                ida_dbg.set_insn_trace_options(int(options))
        elif mode_norm == "func":
            if enabled and hasattr(ida_dbg, 'enable_func_trace'):
                ok = bool(ida_dbg.enable_func_trace(True))
            elif not enabled and hasattr(ida_dbg, 'disable_func_trace'):
                ok = bool(ida_dbg.disable_func_trace())
            if options is not None and hasattr(ida_dbg, 'set_func_trace_options'):
                ida_dbg.set_func_trace_options(int(options))
        elif mode_norm == "bblk":
            if enabled and hasattr(ida_dbg, 'enable_bblk_trace'):
                ok = bool(ida_dbg.enable_bblk_trace(True))
            elif not enabled and hasattr(ida_dbg, 'disable_bblk_trace'):
                ok = bool(ida_dbg.disable_bblk_trace())
            if options is not None and hasattr(ida_dbg, 'set_bblk_trace_options'):
                ida_dbg.set_bblk_trace_options(int(options))
        elif mode_norm == "step":
            if enabled and hasattr(ida_dbg, 'enable_step_trace'):
                ok = bool(ida_dbg.enable_step_trace(1))
            elif not enabled and hasattr(ida_dbg, 'disable_step_trace'):
                ok = bool(ida_dbg.disable_step_trace())
            if options is not None and hasattr(ida_dbg, 'set_step_trace_options'):
                ida_dbg.set_step_trace_options(int(options))
        return {"success": ok, "mode": mode_norm, "enabled": bool(enabled), "trace_size": trace_size}
    return safe_write(_inner)

def dbg_get_trace_events(offset=0, limit=200, count=None):
    """Retrieve recorded trace events from IDA's trace buffer."""
    if count is not None:
        limit = count
    offset = bounded_int(offset, 'offset', 0, 2 ** 31 - 1)
    limit = bounded_int(limit, 'limit', 1, 2000)
    def _inner():
        import ida_dbg
        qty = int(ida_dbg.get_tev_qty()) if hasattr(ida_dbg, 'get_tev_qty') else 0
        tev_names = {
            getattr(ida_dbg, 'tev_none', 0): "none",
            getattr(ida_dbg, 'tev_insn', 1): "insn",
            getattr(ida_dbg, 'tev_call', 2): "call",
            getattr(ida_dbg, 'tev_ret', 3): "ret",
            getattr(ida_dbg, 'tev_bpt', 4): "bpt",
            getattr(ida_dbg, 'tev_mem', 5): "mem",
            getattr(ida_dbg, 'tev_event', 6): "event",
        }
        events = []
        for idx in range(offset, min(qty, offset + limit)):
            ti = ida_dbg.tev_info_t()
            if ida_dbg.get_tev_info(idx, ti):
                tname = tev_names.get(ti.type, f"tev_{ti.type}")
                func = ida_funcs.get_func(ti.ea) if ti.ea != ida_idaapi.BADADDR else None
                item = {
                    "index": idx,
                    "type": tname,
                    "tid": int(ti.tid),
                    "ea": hex(ti.ea) if ti.ea != ida_idaapi.BADADDR else None,
                    "func": ida_funcs.get_func_name(func.start_ea) if func else None,
                    "disasm": idc.generate_disasm_line(ti.ea, 0) if ti.ea != ida_idaapi.BADADDR else None,
                }
                if tname == "call" and hasattr(ida_dbg, 'get_call_tev_callee'):
                    callee = ida_dbg.get_call_tev_callee(idx)
                    if callee != ida_idaapi.BADADDR:
                        item["callee"] = hex(callee)
                        item["callee_name"] = ida_funcs.get_func_name(callee) or ida_name.get_name(callee)
                elif tname == "ret" and hasattr(ida_dbg, 'get_ret_tev_return'):
                    ret_ea = ida_dbg.get_ret_tev_return(idx)
                    if ret_ea != ida_idaapi.BADADDR:
                        item["return_ea"] = hex(ret_ea)
                elif tname == "bpt" and hasattr(ida_dbg, 'get_bpt_tev_ea'):
                    bpt_ea = ida_dbg.get_bpt_tev_ea(idx)
                    if bpt_ea != ida_idaapi.BADADDR:
                        item["bpt_ea"] = hex(bpt_ea)
                events.append(item)
        return {"events": events, "offset": offset, "limit": limit, "returned": len(events), "total": qty}
    return safe_read(_inner)

def dbg_clear_trace_api():
    def _inner():
        import ida_dbg
        if hasattr(ida_dbg, 'clear_trace'):
            ida_dbg.clear_trace()
        return {"success": True}
    return safe_write(_inner)

def dbg_get_exceptions_api():
    """Retrieve debugger exception handling table."""
    def _inner():
        import ida_dbg
        if not hasattr(ida_dbg, 'retrieve_exceptions'):
            return {"exceptions": [], "count": 0}
        vec = ida_dbg.retrieve_exceptions()
        if not vec:
            return {"exceptions": [], "count": 0}
        excs = []
        for e in vec:
            excs.append({
                "code": hex(e.code),
                "code_int": int(e.code),
                "name": e.name or "",
                "desc": e.desc or "",
                "flags": int(e.flags),
                "break_on": bool(e.break_on()) if hasattr(e, 'break_on') else False,
                "handle": bool(e.handle()) if hasattr(e, 'handle') else False,
            })
        return {"exceptions": excs, "count": len(excs)}
    return safe_read(_inner)

def dbg_configure_exception_api(code, name=None, desc=None, break_on=None, handle=None, msg=None, silent=None, Break=None, save_to_idb=True):
    """Define or update how the debugger handles a specific exception code, preserving unspecified existing fields."""
    if Break is not None:
        break_on = _req_bool(Break, "break")
    else:
        break_on = _opt_bool(break_on, "break_on")
    handle = _opt_bool(handle, "handle")
    msg = _opt_bool(msg, "msg")
    silent = _opt_bool(silent, "silent")
    save_to_idb = _req_bool(save_to_idb, "save")
    if isinstance(code, bool) or not isinstance(code, (int, str)):
        raise ValueError("Exception code must be an int or hex string")
    if isinstance(code, str) and "\x00" in code:
        raise ValueError("Exception code must not contain NUL bytes")
    exc_code = int(code.strip(), 0) if isinstance(code, str) else int(code)
    if not 0 <= exc_code <= 0xFFFFFFFF:
        raise ValueError("Exception code must be between 0 and 0xffffffff")
    if name is not None and (not isinstance(name, str) or len(name) > 256 or "\x00" in name):
        raise ValueError("name must be a string of at most 256 characters without NUL bytes")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 1024 or "\x00" in desc):
        raise ValueError("desc must be a string of at most 1024 characters without NUL bytes")
    def _inner():
        import ida_dbg, ida_idd
        if not hasattr(ida_dbg, 'define_exception'):
            return {"error": "define_exception is not available"}
        existing = None
        if hasattr(ida_dbg, 'retrieve_exceptions'):
            try:
                for item in (ida_dbg.retrieve_exceptions() or []):
                    if int(getattr(item, 'code', -1)) == exc_code:
                        existing = item
                        break
            except Exception:
                existing = None
        exc_break = getattr(ida_idd, 'EXC_BREAK', 1)
        exc_handle = getattr(ida_idd, 'EXC_HANDLE', 2)
        exc_msg = getattr(ida_idd, 'EXC_MSG', 4)
        exc_silent = getattr(ida_idd, 'EXC_SILENT', 8)
        prev_flags = int(getattr(existing, 'flags', exc_break | exc_msg)) if existing is not None else (exc_break | exc_msg)
        eff_name = str(name) if (name is not None and str(name) != "") else (
            (getattr(existing, 'name', None) if existing is not None else None) or f"EXC_{exc_code:X}"
        )
        eff_desc = str(desc) if desc is not None else ((getattr(existing, 'desc', None) if existing is not None else None) or "")
        b_flag = bool(prev_flags & exc_break) if break_on is None else bool(break_on)
        h_flag = bool(prev_flags & exc_handle) if handle is None else bool(handle)
        m_flag = bool(prev_flags & exc_msg) if msg is None else bool(msg)
        s_flag = bool(prev_flags & exc_silent) if silent is None else bool(silent)
        flags = (prev_flags & ~(exc_break | exc_handle | exc_msg | exc_silent))
        if b_flag:
            flags |= exc_break
        if h_flag:
            flags |= exc_handle
        if m_flag:
            flags |= exc_msg
        if s_flag:
            flags |= exc_silent
        err = ida_dbg.define_exception(exc_code, eff_name, eff_desc, flags)
        if save_to_idb and hasattr(ida_dbg, 'store_exceptions'):
            ida_dbg.store_exceptions()
        return {"success": not err, "error": err or None, "code": hex(exc_code), "name": eff_name, "flags": flags}
    return safe_write(_inner)

def dbg_get_event_log(limit=100, event_type=None):
    """Read captured asynchronous debugger events from DBG_Hooks."""
    limit = bounded_int(limit, 'limit', 1, 500)
    with _dbg_events_lock:
        items = list(_dbg_events)
    if event_type:
        items = [e for e in items if e.get("event") == event_type]
    items = items[-limit:]
    return {"events": items, "count": len(items)}

def dbg_clear_event_log():
    with _dbg_events_lock:
        _dbg_events.clear()
    return {"success": True}

def dbg_send_cmd_api(command):
    """Send raw command to underlying debugger backend (WinDbg, GDB, Bochs)."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string")
    def _inner():
        import ida_dbg
        if not ida_dbg.is_debugger_on():
            return {"error": "No active debugger"}
        if not hasattr(ida_dbg, 'send_dbg_command'):
            return {"error": "send_dbg_command is not supported"}
        try:
            out = ida_dbg.send_dbg_command(command)
            return {"success": True, "command": command, "output": str(out) if out is not None else ""}
        except Exception as exc:
            return {"success": False, "error": str(exc), "command": command}
    return safe_write(_inner)

def dbg_appcall_api(func_target, args=None, proto=None, tid=None):
    """Execute an IDA Appcall in the suspended process."""
    if func_target is None or (isinstance(func_target, str) and not func_target.strip()):
        raise ValueError("func_target is required")
    if args is not None and not isinstance(args, list):
        raise ValueError("args must be a list")
    if proto is not None and (not isinstance(proto, str) or len(proto) > 2048 or "\x00" in proto):
        raise ValueError("proto must be a string without NUL bytes")
    if tid is not None:
        tid = bounded_int(tid, 'tid', 0, 2 ** 31 - 1)
    def _inner():
        import ida_dbg, ida_idd
        if not ida_dbg.is_debugger_on():
            return {"success": False, "error": "No active debugger"}
        if not hasattr(ida_idd, 'Appcall'):
            return {"success": False, "error": "Appcall is not available"}
        prev_tid = ida_dbg.get_current_thread() if hasattr(ida_dbg, 'get_current_thread') else None
        need_switch = tid is not None and (prev_tid is None or int(tid) != int(prev_tid))
        switched = False
        try:
            if need_switch:
                if not hasattr(ida_dbg, 'select_thread') or not bool(ida_dbg.select_thread(int(tid))):
                    return {"success": False, "error": f"Cannot select thread {int(tid)}", "target": str(func_target)}
                switched = True
            if isinstance(func_target, int) or (isinstance(func_target, str) and re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+', func_target.strip())):
                ea = parse_ea(func_target)
                if proto and hasattr(ida_idd.Appcall, 'proto'):
                    target = ida_idd.Appcall.proto(ea, str(proto))
                else:
                    fn_name = ida_funcs.get_func_name(ea) or ida_name.get_name(ea)
                    target = getattr(ida_idd.Appcall, fn_name) if fn_name else ida_idd.Appcall[ea]
            else:
                if proto and hasattr(ida_idd.Appcall, 'proto'):
                    target = ida_idd.Appcall.proto(str(func_target), str(proto))
                else:
                    target = ida_idd.Appcall[str(func_target)]
            ret = target(*(args or []))
            if isinstance(ret, int):
                ret_val = hex(ret)
            else:
                ret_val = str(ret)
            return {"success": True, "target": str(func_target), "return_value": ret_val}
        except Exception as exc:
            return {"success": False, "error": str(exc), "target": str(func_target)}
        finally:
            if switched and prev_tid is not None:
                try:
                    ida_dbg.select_thread(int(prev_tid))
                except Exception:
                    pass
    return safe_write(_inner)

# ─── Utility API ─────────────────────────────────────────────────────────────

def get_callers(ea):
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f: return {"error":f"No function at {hex(ea)}"}
        callers = []
        seen = set()
        for xref in idautils.XrefsTo(f.start_ea):
            if xref.type in (16,17):
                cf = ida_funcs.get_func(xref.frm)
                if cf and cf.start_ea not in seen:
                    seen.add(cf.start_ea)
                    callers.append({"ea":hex(cf.start_ea),"name":ida_funcs.get_func_name(cf.start_ea),"call_site":hex(xref.frm)})
        return {"ea":hex(ea),"name":ida_funcs.get_func_name(ea),"callers":callers,"count":len(callers)}
    return safe_read(_inner)

def get_callees(ea):
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f: return {"error":f"No function at {hex(ea)}"}
        callees = []
        seen = set()
        for cur in _iter_func_items(f):
            for xref in idautils.XrefsFrom(cur):
                if xref.type in (16,17):
                    tf = ida_funcs.get_func(xref.to)
                    if tf and tf.start_ea not in seen:
                        seen.add(tf.start_ea)
                        callees.append({"ea":hex(tf.start_ea),"name":ida_funcs.get_func_name(tf.start_ea),"call_site":hex(cur)})
        return {"ea":hex(ea),"name":ida_funcs.get_func_name(ea),"callees":callees,"count":len(callees)}
    return safe_read(_inner)

def get_strings_used(ea):
    def _inner():
        f = ida_funcs.get_func(ea)
        if not f:
            return {"error": f"No function at {hex(ea)}"}
        strings = []
        seen = set()
        has_flags_api = hasattr(ida_bytes, 'get_flags')
        for cur in _iter_func_items(f):
            for xref in idautils.XrefsFrom(cur):
                target = xref.to
                if (target, cur) in seen:
                    continue
                is_str = False
                if has_flags_api:
                    flags = ida_bytes.get_flags(target)
                    if hasattr(ida_bytes, 'is_code') and ida_bytes.is_code(flags):
                        continue
                    is_str = bool(hasattr(ida_bytes, 'is_strlit') and ida_bytes.is_strlit(flags))
                    if not is_str:
                        if getattr(xref, 'type', 0) in (16, 17, 18, 19, 20, 21):
                            continue
                        if ida_funcs.get_func(target) is not None:
                            continue
                        seg = ida_segment.getseg(target) if hasattr(ida_segment, 'getseg') else None
                        if seg is not None and (getattr(seg, 'perm', 0) & getattr(ida_segment, 'SEGPERM_EXEC', 1)):
                            continue
                s = ida_bytes.get_strlit_contents(target, -1, 0)
                if s:
                    try:
                        text = s.decode("utf-8", errors="replace")
                    except Exception:
                        text = str(s)
                    if has_flags_api and not is_str:
                        if len(text.strip()) < 2 or "\ufffd" in text:
                            continue
                        if not all((32 <= ord(ch) < 127) or ch in "\t\r\n" for ch in text):
                            continue
                    seen.add((target, cur))
                    strings.append({
                        "ea": hex(target),
                        "module_rva": _format_module_rva_inner(target),
                        "ref_from": hex(cur),
                        "value": text,
                    })
        return {
            "ea": hex(ea),
            "module_rva": _format_module_rva_inner(ea),
            "name": ida_funcs.get_func_name(ea),
            "strings": strings,
            "count": len(strings),
        }
    return safe_read(_inner)

def _undo_or_redo(kernel_fn_name, ui_action_name):
    def _inner():
        ok = False
        try:
            import ida_undo
            fn = getattr(ida_undo, kernel_fn_name, None)
            if callable(fn):
                ok = bool(fn())
        except Exception:
            ok = False
        if not ok and hasattr(ida_kernwin, "process_ui_action"):
            ok = bool(ida_kernwin.process_ui_action(ui_action_name))
        if ok and HAS_HEXRAYS and hasattr(ida_hexrays, "clear_cached_cfuncs"):
            try:
                ida_hexrays.clear_cached_cfuncs()
            except Exception:
                pass
        return {"success": ok}
    return safe_write(_inner)

def undo_action():
    return _undo_or_redo("perform_undo", "Undo")

def redo_action():
    return _undo_or_redo("perform_redo", "Redo")

def get_cursor_pos():
    def _inner():
        ea = idc.get_screen_ea()
        func = ida_funcs.get_func(ea)
        return {"ea":hex(ea),"func":ida_funcs.get_func_name(func.start_ea) if func else None,
                "func_ea":hex(func.start_ea) if func else None}
    return safe_read(_inner)

def navigate_to(ea):
    def _inner():
        ok = ida_kernwin.jumpto(ea)
        return {"success":ok,"ea":hex(ea)}
    return safe_write(_inner)

def get_selection_range():
    def _inner():
        ok, s, e = ida_kernwin.read_range_selection(None)
        if not ok: return {"selected":False}
        return {"selected":True,"start":hex(s),"end":hex(e),"size":e-s}
    return safe_read(_inner)

def get_functions_paginated(offset=0, limit=500, filter_str=None, start_ea=None, end_ea=None):
    offset = bounded_int(offset, 'offset', 0, 2 ** 31 - 1)
    limit = bounded_int(limit, 'limit', 1, 10000)
    matcher = _compile_text_matcher(filter_str)
    def _inner():
        funcs = []
        total = 0
        snapshot, cached = _functions_snapshot_inner()
        for ea, name, size in snapshot:
            if start_ea is not None and ea < start_ea:
                continue
            if end_ea is not None and ea >= end_ea:
                continue
            if matcher and not matcher(name):
                continue
            if total >= offset and len(funcs) < limit:
                funcs.append({
                    "ea": hex(ea),
                    "module_rva": _format_module_rva_inner(ea),
                    "name": name,
                    "size": size,
                })
            total += 1
        return {
            "functions": funcs,
            "offset": offset,
            "limit": limit,
            "returned": len(funcs),
            "total": total,
            "has_more": (offset + len(funcs)) < total,
            "cached": cached,
        }
    return safe_read(_inner)

# ─── HTTP Request Handler ────────────────────────────────────────────────────

_MODULE_EXT_RE = re.compile(r'\.(?:dll|exe|so|dylib|sys|drv|ocx|bin|elf|axf|out|rom|ko)(?:\.\d+)*$', re.IGNORECASE)


def _strip_module_ext(name):
    """Strip common binary/library extensions without truncating '+0x...' expressions."""
    return _MODULE_EXT_RE.sub('', name)


def _lookup_named_base_ea_inner(base_str):
    """Look up module base, segment start, or symbol address for `base_str` (returns int or None)."""
    base_lower = base_str.lower()
    base_no_ext = _strip_module_ext(base_lower)
    base_ea = None

    # 1. Active debugger modules first (handles runtime ASLR bases)
    try:
        import ida_dbg
        if hasattr(ida_dbg, 'is_debugger_on') and ida_dbg.is_debugger_on():
            if hasattr(ida_dbg, 'get_modules'):
                for mod in ida_dbg.get_modules():
                    mname = _any_path_basename(getattr(mod, 'name', '') or "").lower()
                    mfull = (getattr(mod, 'name', '') or "").lower()
                    mnoext = _strip_module_ext(mname)
                    if base_lower in (mname, mfull, mnoext) or (base_no_ext and base_no_ext == mnoext):
                        if getattr(mod, 'base', ida_idaapi.BADADDR) != ida_idaapi.BADADDR:
                            base_ea = int(mod.base)
                            break
            if base_ea is None:
                import ida_idd
                if hasattr(ida_idd, 'modinfo_t') and hasattr(ida_dbg, 'get_first_module'):
                    mod = ida_idd.modinfo_t()
                    ok = ida_dbg.get_first_module(mod)
                    while ok:
                        mname = _any_path_basename(mod.name or "").lower()
                        mfull = (mod.name or "").lower()
                        mnoext = _strip_module_ext(mname)
                        if base_lower in (mname, mfull, mnoext) or (base_no_ext and base_no_ext == mnoext):
                            if mod.base != ida_idaapi.BADADDR:
                                base_ea = int(mod.base)
                                break
                        ok = ida_dbg.get_next_module(mod)
    except Exception:
        pass

    # 2. Loaded root binary filename in IDB
    if base_ea is None:
        try:
            root_fn = (ida_nalt.get_root_filename() or "").lower() if hasattr(ida_nalt, 'get_root_filename') else ""
            root_no_ext = _strip_module_ext(root_fn)
            if root_fn and (base_lower in (root_fn, root_no_ext) or (base_no_ext and base_no_ext == root_no_ext)):
                img_base = ida_nalt.get_imagebase() if hasattr(ida_nalt, 'get_imagebase') else ida_idaapi.BADADDR
                if not isinstance(img_base, int) or img_base == ida_idaapi.BADADDR or img_base == 0:
                    try:
                        import ida_ida
                    except Exception:
                        ida_ida = None
                    img_base = ida_ida.inf_get_min_ea() if hasattr(ida_ida, 'inf_get_min_ea') else 0
                base_ea = int(img_base)
        except Exception:
            pass

    # 3. Segment name
    if base_ea is None and hasattr(ida_segment, 'get_segm_by_name'):
        try:
            seg = ida_segment.get_segm_by_name(base_str)
            if seg is not None and seg.start_ea != ida_idaapi.BADADDR:
                base_ea = int(seg.start_ea)
        except Exception:
            pass

    # 4. Symbol / function name
    if base_ea is None and hasattr(ida_name, 'get_name_ea'):
        try:
            sym_ea = ida_name.get_name_ea(ida_idaapi.BADADDR, base_str)
            if isinstance(sym_ea, int) and sym_ea != ida_idaapi.BADADDR:
                base_ea = sym_ea
        except Exception:
            pass

    return base_ea


def _resolve_symbolic_ea_inner(expr):
    """Resolve 'module.dll+0xC3EA7', 'libfoo-1.so+0x20', 'symbol+0x10', or 'symbol_name' inside IDA main thread."""
    s = expr.strip()
    # Try exact match on the full string first (handles hyphenated symbols/modules without offset)
    exact = _lookup_named_base_ea_inner(s)
    if exact is not None:
        return exact

    # Greedy base match splits on the LAST +/- so hyphenated module names like 'libfoo-1.so+0x20' work
    m = re.match(r'^(.+)\s*([+-])\s*(0[xX][0-9a-fA-F]+|[0-9a-fA-F]+)$', s)
    if m:
        base_str = m.group(1).strip()
        sign = -1 if m.group(2) == '-' else 1
        off_raw = m.group(3).strip()
        offset = int(off_raw, 16)
        base_ea = _lookup_named_base_ea_inner(base_str)
        if base_ea is not None:
            return base_ea + sign * offset

    raise ValueError(f"Cannot resolve address or module+RVA expression: '{expr}'")


def parse_ea(ea_str):
    """Parse hex address ('0x140001000'), integer, or 'module.dll+0xC3EA7' / 'symbol+0x10'."""
    if isinstance(ea_str, bool) or not isinstance(ea_str, (str, int)):
        raise ValueError('Address must be a hexadecimal string, module+RVA expression, or an integer')
    if isinstance(ea_str, int):
        value = ea_str
    else:
        if '\x00' in ea_str or len(ea_str) > 1024:
            raise ValueError('Address must not contain NUL bytes or exceed 1024 characters')
        s = unquote(ea_str).strip()
        if not s or '\x00' in s or len(s) > 512:
            raise ValueError('Address must not be empty or contain NUL bytes')
        if re.fullmatch(r'0[xX][0-9a-fA-F]+', s):
            value = int(s, 16)
        elif re.fullmatch(r'[0-9a-fA-F]+', s):
            # Unprefixed hex strings containing letters (e.g. 'add', 'dead', 'cafe') may be real symbol names
            sym_val = None
            if any(ch.isalpha() for ch in s):
                sym_val = safe_read(lambda: _lookup_named_base_ea_inner(s))
            value = sym_val if sym_val is not None else int(s, 16)
        else:
            value = safe_read(lambda: _resolve_symbolic_ea_inner(s))
    if not 0 <= value < ida_idaapi.BADADDR:
        raise ValueError('Address is outside the IDA address range')
    return value


def bounded_int(value, name, minimum, maximum):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f'{name} must be an integer')
    result = int(value)
    if not minimum <= result <= maximum:
        raise ValueError(f'{name} must be between {minimum} and {maximum}')
    return result


def _req_bool(value, name):
    if type(value) is not bool:
        raise ValueError(f'{name} must be a boolean')
    return value


def _opt_bool(value, name):
    if value is None:
        return None
    if type(value) is not bool:
        raise ValueError(f'{name} must be a boolean')
    return value


def _field_bool(data, key, default):
    if key not in data:
        return default
    return _req_bool(data[key], key)


def _require_ea(data, key='ea'):
    if key not in data or data[key] is None or (isinstance(data[key], str) and not data[key].strip()):
        raise ValueError(f'{key} is required')
    return parse_ea(data[key])


def _require_field(data, key):
    if key not in data or data[key] is None or (isinstance(data[key], str) and not data[key].strip()):
        raise ValueError(f'{key} is required')
    return data[key]


def capture_evidence_api(
    ea=None,
    memory_ranges=None,
    output_path=None,
    stack_bytes=128,
    notes=None,
    include_stack=True,
    include_modules=True,
    include_breakpoints=True,
    save_path=None,
):
    """Capture a complete forensic/debugging JSON evidence bundle (module, hashes, addresses, registers, stack, memory)."""
    include_stack = _req_bool(include_stack, "include_stack")
    include_modules = _req_bool(include_modules, "include_modules")
    include_breakpoints = _req_bool(include_breakpoints, "include_breakpoints")
    if notes is not None and (not isinstance(notes, str) or len(notes) > 65536 or "\x00" in notes):
        raise ValueError("notes must be a string without NUL bytes")
    eff_output = output_path if output_path is not None else save_path
    if eff_output is not None and not isinstance(eff_output, str):
        raise ValueError("output_path must be a string")
    out_file = _validate_trusted_file_path(eff_output, write=True) if (eff_output and eff_output.strip()) else None
    stack_bytes = bounded_int(stack_bytes, 'stack_bytes', 0, 16384)
    target_ea = parse_ea(ea) if (ea is not None and not (isinstance(ea, str) and not ea.strip())) else None
    parsed_ranges = []
    if memory_ranges is not None:
        if not isinstance(memory_ranges, list) or len(memory_ranges) > 32:
            raise ValueError("memory_ranges must be a list of at most 32 {ea, size, label} objects")
        for item in memory_ranges:
            if not isinstance(item, dict) or item.get("ea") in (None, ""):
                raise ValueError("Each memory_ranges item must be an object with 'ea'")
            r_ea = parse_ea(item["ea"])
            r_sz = bounded_int(64 if "size" not in item else item["size"], "range size", 1, 65536)
            lbl = item.get("label")
            if lbl is not None and (not isinstance(lbl, str) or len(lbl) > 256 or "\x00" in lbl):
                raise ValueError("label must be a string without NUL bytes")
            parsed_ranges.append((r_ea, r_sz, lbl or str(item["ea"])))

    def _inner():
        info = get_info()
        dbg_stat = dbg_get_status()
        status = dbg_stat.get("status", "not_attached")
        regs_data = dbg_get_regs(include_all=False) if status in ("paused", "breakpoint_hit") else {"status": status, "registers": {}}
        stack_data = dbg_get_stack() if (include_stack and status in ("paused", "breakpoint_hit")) else {"stack": [], "count": 0}
        mods_data = dbg_get_modules() if (include_modules and status != "not_attached") else {"modules": [], "count": 0}
        bps_data = dbg_list_bps() if include_breakpoints else {"breakpoints": [], "count": 0}

        focus_ea = target_ea
        if focus_ea is None and dbg_stat.get("ip"):
            try:
                focus_ea = int(dbg_stat["ip"], 16)
            except Exception:
                focus_ea = None
        if focus_ea is None:
            try:
                focus_ea = idc.get_screen_ea()
            except Exception:
                focus_ea = None

        target_ctx = None
        if focus_ea is not None and focus_ea != ida_idaapi.BADADDR:
            func = ida_funcs.get_func(focus_ea) if hasattr(ida_funcs, 'get_func') else None
            func_name = ida_funcs.get_func_name(func.start_ea) if func else None
            disasm_preview = get_disasm_range(focus_ea, count=15).get("disasm", [])
            pseudo = None
            if func and HAS_HEXRAYS:
                p_res = get_pseudocode(func.start_ea)
                if not p_res.get("error"):
                    pseudo = p_res.get("pseudocode")
            target_ctx = {
                "ea": hex(focus_ea),
                "module_rva": _format_module_rva_inner(focus_ea),
                "function": func_name,
                "function_ea": hex(func.start_ea) if func else None,
                "disasm": disasm_preview,
                "pseudocode": pseudo,
            }

        raw_stack_dump = None
        if include_stack and status in ("paused", "breakpoint_hit") and stack_bytes > 0 and dbg_stat.get("sp"):
            try:
                sp_ea = int(dbg_stat["sp"], 16)
                mem_res = dbg_read_mem(sp_ea, stack_bytes)
                if not mem_res.get("error"):
                    raw_stack_dump = mem_res
            except Exception:
                pass

        mem_dumps = []
        for r_ea, r_sz, r_label in parsed_ranges:
            dump_item = {
                "label": r_label,
                "ea": hex(r_ea),
                "module_rva": _format_module_rva_inner(r_ea),
                "size": r_sz,
            }
            if status in ("paused", "breakpoint_hit"):
                m_res = dbg_read_mem(r_ea, r_sz)
                if not m_res.get("error"):
                    dump_item["source"] = "debugger_memory"
                    dump_item["hex"] = m_res.get("hex")
                    dump_item["ascii"] = m_res.get("ascii")
                else:
                    b_res = read_bytes(r_ea, r_sz)
                    dump_item["source"] = "idb_bytes"
                    dump_item["hex"] = b_res.get("hex")
                    dump_item["ascii"] = b_res.get("ascii")
            else:
                b_res = read_bytes(r_ea, r_sz)
                dump_item["source"] = "idb_bytes"
                dump_item["hex"] = b_res.get("hex")
                dump_item["ascii"] = b_res.get("ascii")
            mem_dumps.append(dump_item)

        evidence = {
            "timestamp": round(_time.time(), 3),
            "bridge_version": BRIDGE_VERSION,
            "ida_version": IDA_VERSION,
            "notes": str(notes) if notes is not None else None,
            "binary": info,
            "target": target_ctx,
            "debugger": {
                "status": status,
                "current_tid": dbg_stat.get("current_tid"),
                "ip": dbg_stat.get("ip"),
                "ip_module_rva": dbg_stat.get("ip_module_rva"),
                "sp": dbg_stat.get("sp"),
                "registers": regs_data.get("registers", {}),
                "telescoped_registers": regs_data.get("telescoped", {}),
                "stack_frames": stack_data.get("stack", []),
                "stack_memory": raw_stack_dump,
                "modules": mods_data.get("modules", []),
                "breakpoints": bps_data.get("breakpoints", []),
                "recent_events": dbg_get_event_log(limit=25).get("events", []),
            },
            "memory_ranges": mem_dumps,
        }
        return evidence

    bundle = safe_read(_inner)
    if out_file:
        out_dir = os.path.dirname(out_file)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(out_file, "w", encoding="utf-8") as fh:
            json.dump(bundle, fh, indent=2, ensure_ascii=False)
        bundle["saved_to"] = out_file
    return bundle


def get_analyze_context(ea):
    def _inner():
        ctx, errors = {"ea": hex(ea)}, {}
        for name, function, field in [
            ('pseudocode', get_pseudocode, 'pseudocode'), ('lvars', get_lvar_map, 'lvars'),
            ('callers', get_callers, 'callers'), ('callees', get_callees, 'callees'),
            ('strings_used', get_strings_used, 'strings'), ('xrefs_to', get_xrefs_to, 'xrefs_to'),
            ('basic_blocks', get_basic_blocks, 'blocks'),
        ]:
            ctx[name] = None if name == 'pseudocode' else []
            try:
                result = function(ea)
                if result.get('error'):
                    errors[name] = result['error']
                else:
                    ctx[name] = result[field]
            except Exception as exc:
                errors[name] = str(exc)
        ctx['partial'] = bool(errors)
        if errors:
            ctx['errors'] = errors
        return ctx
    return safe_read(_inner)


# ─── v7.0.0: Scan Cache, Managed Sessions & Surgical RE Primitives ───────────

def _env_int(name, default, minimum, maximum):
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


# Sessions launched by core/headless.py (idalib worker, background idat, or a
# supervised GUI) export these variables. User-started IDA sessions are never
# "managed": they cannot be closed over HTTP and never expire. The values are
# captured once, cached per process PID on `sys` so both IDAPython's two-pass
# GUI plugin loader (__plugins__*) and session_worker's second load
# (ph4ntom_ida_bridge_session) preserve them within the same process, and
# removed from os.environ so child processes never inherit them.
_cached_proc_env = getattr(sys, "_ph4ntom_managed_process_env", None)

if "IDA_BRIDGE_MANAGED_SESSION" in os.environ:
    MANAGED_SESSION = _env_flag("IDA_BRIDGE_MANAGED_SESSION", False)
    SESSION_MODE = ((os.environ.get("IDA_BRIDGE_SESSION_MODE") or "").strip().lower() or None) if MANAGED_SESSION else None
    if SESSION_MODE not in (None, "idalib", "idat", "gui"):
        SESSION_MODE = "gui"
    HEADLESS_SESSION = bool(MANAGED_SESSION and SESSION_MODE in ("idalib", "idat"))
    IDLE_TIMEOUT_SEC = _env_int("IDA_BRIDGE_IDLE_TIMEOUT", 0, 0, 7 * 86400) if MANAGED_SESSION else 0
    SESSION_NONCE = (os.environ.get("IDA_BRIDGE_SESSION_NONCE") or "").strip()[:64] if MANAGED_SESSION else ""
    if MANAGED_SESSION:
        _vars_to_pop = ["IDA_BRIDGE_MANAGED_SESSION", "IDA_BRIDGE_SESSION_MODE",
                        "IDA_BRIDGE_IDLE_TIMEOUT", "IDA_BRIDGE_SESSION_NONCE"]
        # In idat mode an auto-loaded __plugins__ copy imports before -S"session_worker.py"
        # reads IDA_BRIDGE_PLUGIN_PATH; keep that path until session_worker consumes it.
        if not __name__.startswith("__plugins__"):
            _vars_to_pop.append("IDA_BRIDGE_PLUGIN_PATH")
        for _managed_var in _vars_to_pop:
            os.environ.pop(_managed_var, None)
    setattr(sys, "_ph4ntom_managed_process_env",
            (os.getpid(), (MANAGED_SESSION, SESSION_MODE, HEADLESS_SESSION, IDLE_TIMEOUT_SEC, SESSION_NONCE)))
elif (isinstance(_cached_proc_env, tuple) and len(_cached_proc_env) == 2
      and _cached_proc_env[0] == os.getpid() and not __name__.startswith("ph4ntom_test_")):
    MANAGED_SESSION, SESSION_MODE, HEADLESS_SESSION, IDLE_TIMEOUT_SEC, SESSION_NONCE = _cached_proc_env[1]
    if MANAGED_SESSION and not __name__.startswith("__plugins__"):
        os.environ.pop("IDA_BRIDGE_PLUGIN_PATH", None)
else:
    MANAGED_SESSION = False
    SESSION_MODE = None
    HEADLESS_SESSION = False
    IDLE_TIMEOUT_SEC = 0
    SESSION_NONCE = ""
IDLE_SAVE = _env_flag("IDA_BRIDGE_IDLE_SAVE", True)

_activity_lock = threading.Lock()
_last_activity = _time.monotonic()
_inflight_requests = 0
_session_exit_started = threading.Event()
_session_exit_lock = threading.Lock()
_idle_thread = None


def _note_request_begin():
    global _last_activity, _inflight_requests
    with _activity_lock:
        _inflight_requests += 1
        _last_activity = _time.monotonic()


def _note_request_end():
    global _last_activity, _inflight_requests
    with _activity_lock:
        _inflight_requests = max(0, _inflight_requests - 1)
        _last_activity = _time.monotonic()


def _idle_snapshot():
    with _activity_lock:
        return _time.monotonic() - _last_activity, _inflight_requests


def _touch_activity():
    global _last_activity
    with _activity_lock:
        _last_activity = _time.monotonic()


def _request_session_exit(save, reason):
    """Close a managed session asynchronously so the HTTP reply can be flushed first.

    The database is written exactly once, by the exit path: idalib closes it
    with close_database(save), the idat worker saves before qexit, and a
    supervised GUI is left to IDA's normal save-on-exit (DBFL_KILL discards).
    """
    if not MANAGED_SESSION:
        return False
    with _session_exit_lock:
        if _session_exit_started.is_set():
            return False
        _session_exit_started.set()
    effective_save = bool(save) and not READ_ONLY

    def _worker():
        _time.sleep(0.3)
        hook = _SESSION_EXIT_HOOK
        if hook is not None:
            try:
                hook(save=effective_save)
            except Exception:
                pass
            return

        def _quit():
            try:
                if not effective_save:
                    import ida_loader
                    # Discard unpacked changes; a previously packed IDB stays intact.
                    ida_loader.set_database_flag(ida_loader.DBFL_KILL)
            except Exception:
                pass
            idc.qexit(0)
            return 0

        try:
            ida_kernwin.execute_sync(_quit, ida_kernwin.MFF_WRITE | getattr(ida_kernwin, 'MFF_NOWAIT', 0))
        except Exception:
            pass

    try:
        ida_kernwin.msg(f"[ph4ntom] Managed session closing ({reason}, save={effective_save}).\n")
    except Exception:
        pass
    threading.Thread(target=_worker, name="ph4ntom-session-exit", daemon=True).start()
    return True


def _idle_watchdog_loop():
    interval = max(1.0, min(5.0, IDLE_TIMEOUT_SEC / 10.0))
    while not _session_exit_started.is_set():
        _time.sleep(interval)
        if _server is None:
            # Server toggled off (Ctrl+Shift+A): never expire a session nobody can reach.
            _touch_activity()
            continue
        idle_for, inflight = _idle_snapshot()
        if inflight == 0 and idle_for >= IDLE_TIMEOUT_SEC:
            _request_session_exit(IDLE_SAVE, "idle_timeout")
            return


def _start_idle_watchdog():
    global _idle_thread
    if not MANAGED_SESSION or IDLE_TIMEOUT_SEC <= 0 or _idle_thread is not None:
        return
    _idle_thread = threading.Thread(target=_idle_watchdog_loop, name="ph4ntom-idle-ttl", daemon=True)
    _idle_thread.start()


def session_info_api():
    idle_for, inflight = _idle_snapshot()
    return {
        "managed": MANAGED_SESSION,
        "headless": HEADLESS_SESSION,
        "mode": SESSION_MODE,
        "idle_timeout_sec": IDLE_TIMEOUT_SEC,
        "idle_save": IDLE_SAVE,
        "idle_for_sec": round(idle_for, 1),
        "inflight_requests": inflight,
        "closing": _session_exit_started.is_set(),
        "pid": os.getpid(),
        "nonce": SESSION_NONCE or None,
    }


def close_session_api(save=True):
    if type(save) is not bool:
        raise ValueError("save must be a boolean")
    if not MANAGED_SESSION:
        raise PermissionError(
            "Only sessions launched by open_headless_session / 'ph4ntom-ida headless' can be closed over HTTP. "
            "Close interactive IDA sessions from the IDA user interface."
        )
    if save and READ_ONLY:
        raise PermissionError("Bridge is configured read-only; close with save=false")
    if _session_exit_started.is_set():
        return {"success": True, "closing": True, "already_closing": True}
    started = _request_session_exit(save, "close_request")
    return {"success": True, "closing": True, "already_closing": not started,
            "saved": "on_exit" if save else False, "mode": SESSION_MODE, "pid": os.getpid()}


# ── In-memory scan cache with generation-based invalidation ──────────────────

_db_generation = 0
_CACHE_DISABLED = False  # set when IDB hooks cannot be installed (no invalidation source)
_scan_cache = {}
_scan_cache_lock = threading.Lock()
_scan_cache_stats = {"hits": 0, "misses": 0, "invalidations": 0, "last_invalidation": None}


def _bump_db_generation(reason=None):
    """Invalidate every cached scan. Called from bridge writes and IDB hooks."""
    global _db_generation
    with _scan_cache_lock:
        _db_generation += 1
        _scan_cache.clear()
        _scan_cache_stats["invalidations"] += 1
        _scan_cache_stats["last_invalidation"] = reason


def _cache_lookup(key):
    with _scan_cache_lock:
        if _CACHE_DISABLED:
            _scan_cache_stats["misses"] += 1
            return None, _db_generation
        entry = _scan_cache.get(key)
        if entry is not None and entry[0] == _db_generation:
            _scan_cache_stats["hits"] += 1
            return entry[1], _db_generation
        _scan_cache_stats["misses"] += 1
        return None, _db_generation


def _cache_store(key, value, generation):
    with _scan_cache_lock:
        # A hook may have fired while the snapshot was being built.
        if generation == _db_generation:
            _scan_cache[key] = (generation, value)


def _functions_snapshot_inner():
    """Return ((ea, name, size), ...) for all functions; must run on the IDA thread."""
    cached, generation = _cache_lookup("functions")
    if cached is not None:
        return cached, True
    items = []
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        items.append((ea, ida_funcs.get_func_name(ea) or "", f.size() if f else 0))
    snapshot = tuple(items)
    _cache_store("functions", snapshot, generation)
    return snapshot, False


def _debugger_active_inner():
    """Live process memory changes without IDB events; never serve cached string text then."""
    try:
        import ida_dbg
        return bool(ida_dbg.is_debugger_on()) if hasattr(ida_dbg, "is_debugger_on") else False
    except Exception:
        return False


def _strings_snapshot_inner(refresh=False):
    """Return ((ea, length, text), ...) for IDA's string list; must run on the IDA thread."""
    import ida_strlist
    if refresh:
        _bump_db_generation("strings_refresh")
    else:
        cached, _ = _cache_lookup("strings")
        if cached is not None and not _debugger_active_inner():
            return cached, True
    with _scan_cache_lock:
        generation = _db_generation
    qty = ida_strlist.get_strlist_qty() if hasattr(ida_strlist, 'get_strlist_qty') else 0
    if refresh or qty == 0:
        ida_strlist.build_strlist()
        qty = ida_strlist.get_strlist_qty()
    sl = ida_strlist.string_info_t()
    items = []
    for i in range(qty):
        if not ida_strlist.get_strlist_item(sl, i):
            continue
        raw = ida_bytes.get_strlit_contents(sl.ea, sl.length, getattr(sl, 'strtype', getattr(sl, 'type', 0)))
        if raw is None:
            continue
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            text = str(raw)
        items.append((sl.ea, sl.length, text))
    snapshot = tuple(items)
    _cache_store("strings", snapshot, generation)
    return snapshot, False


def get_cache_stats():
    with _scan_cache_lock:
        return {
            "generation": _db_generation,
            "entries": {key: len(value[1]) for key, value in _scan_cache.items()},
            "hits": _scan_cache_stats["hits"],
            "misses": _scan_cache_stats["misses"],
            "invalidations": _scan_cache_stats["invalidations"],
            "last_invalidation": _scan_cache_stats["last_invalidation"],
        }


def clear_cache_api():
    _bump_db_generation("manual_clear")
    return {"success": True, **get_cache_stats()}


try:
    import ida_idp as _ida_idp_mod
    _IDBHooksBase = getattr(_ida_idp_mod, "IDB_Hooks", None)
except Exception:
    _IDBHooksBase = None

if _IDBHooksBase is not None:
    class Ph4ntomIDBHooks(_IDBHooksBase):
        """Invalidate cached function/string scans on GUI, script or analysis edits."""

        def _bump(self, reason):
            try:
                _bump_db_generation(reason)
            except Exception:
                pass
            return 0

        def renamed(self, *args):
            return self._bump("renamed")

        def func_added(self, *args):
            return self._bump("func_added")

        def deleting_func(self, *args):
            return self._bump("func_deleted")

        def func_deleted(self, *args):
            return self._bump("func_deleted")

        def set_func_start(self, *args):
            return self._bump("func_bounds")

        def set_func_end(self, *args):
            return self._bump("func_bounds")

        def segm_added(self, *args):
            return self._bump("segm_added")

        def deleting_segm(self, *args):
            return self._bump("segm_deleted")

        def segm_deleted(self, *args):
            return self._bump("segm_deleted")

        def segm_start_changed(self, *args):
            return self._bump("segm_bounds")

        def segm_end_changed(self, *args):
            return self._bump("segm_bounds")

        def segm_moved(self, *args):
            return self._bump("segm_moved")

        def byte_patched(self, *args):
            return self._bump("byte_patched")

        def closebase(self, *args):
            if _server is not None:
                _unregister_instance(_server.server_port)
            return self._bump("closebase")

        def allsegs_moved(self, *args):
            return self._bump("rebased")

        def func_tail_appended(self, *args):
            return self._bump("func_tail")

        def func_tail_deleted(self, *args):
            return self._bump("func_tail")

        def func_updated(self, *args):
            return self._bump("func_updated")

    try:
        idb_hooks = Ph4ntomIDBHooks()
    except Exception:
        idb_hooks = None
else:
    idb_hooks = None


# ── Struct field cross-references (IDA 9.x member tids) ──────────────────────

def _xref_access_kind(xtype):
    return {1: "offset", 2: "write", 3: "read", 0: "unknown"}.get(xtype, "code" if xtype >= 16 else "data")


def _text_arg(value, name, max_len=1024):
    if not isinstance(value, str) or not value.strip() or len(value) > max_len or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty string of at most {max_len} characters")
    return value.strip()


def get_struct_field_xrefs(struct_name, field_name, limit=200, offset=0):
    """List xrefs to one struct/union member via its IDA 9.x type id (udm tid)."""
    struct_name = _text_arg(struct_name, "struct_name")
    field_name = _text_arg(field_name, "field_name")
    limit = bounded_int(limit, "limit", 1, 1000)
    offset = bounded_int(offset, "offset", 0, 2 ** 31 - 1)
    max_scan = 200000

    def _inner():
        til = ida_typeinf.get_idati()
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(til, struct_name) or not (tif.is_struct() or tif.is_union()):
            return {"error": f"Structure not found: {struct_name}"}
        udm = ida_typeinf.udm_t()
        if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}|\d{1,10}", field_name):
            byte_offset = int(field_name, 16) if field_name.lower().startswith("0x") else int(field_name, 10)
            if byte_offset >= 2 ** 32:
                return {"error": "Field offset is out of range"}
            udm.offset = byte_offset * 8
            idx = tif.find_udm(udm, ida_typeinf.STRMEM_OFFSET)
        else:
            udm.name = field_name
            idx = tif.find_udm(udm, ida_typeinf.STRMEM_NAME)
        if idx is None or idx < 0:
            names = []
            details = ida_typeinf.udt_type_data_t()
            if tif.get_udt_details(details):
                names = [member.name for member in details][:64]
            return {"error": f"Field '{field_name}' not found in {struct_name}", "fields": names}
        tid = tif.get_udm_tid(idx)
        if tid is None or tid == ida_idaapi.BADADDR:
            return {"error": "IDA did not assign a type id to this member; re-create the type in Local Types"}
        refs, total, scanned, scan_truncated = [], 0, 0, False

        def _emit(frm, xtype, pending=False):
            func = ida_funcs.get_func(frm)
            flags = ida_bytes.get_flags(frm)
            entry = {
                "ea": hex(frm),
                "module_rva": _format_module_rva_inner(frm),
                "func": ida_funcs.get_func_name(func.start_ea) if func else None,
                "func_ea": hex(func.start_ea) if func else None,
                "type": _xref_type_str(xtype),
                "access": _xref_access_kind(xtype),
                "is_code": bool(ida_bytes.is_code(flags)),
                "disasm": ida_lines.tag_remove(idc.generate_disasm_line(frm, 0) or ""),
            }
            if pending:
                entry["pending_reanalysis"] = True
            return entry

        for xref in idautils.XrefsTo(tid):
            scanned += 1
            if scanned > max_scan:
                scan_truncated = True
                break
            if total >= offset and len(refs) < limit:
                refs.append(_emit(xref.frm, xref.type))
            total += 1
        pending = 0
        if total == 0 and not scan_truncated:
            # A struct offset applied moments ago references the struct id until
            # auto-analysis re-creates the operand xref against the member tid.
            try:
                import ida_ua
                member_offset = udm.offset // 8
                for xref in idautils.XrefsTo(tif.get_tid()):
                    scanned += 1
                    if scanned > max_scan:
                        scan_truncated = True
                        break
                    insn = ida_ua.insn_t()
                    if not ida_ua.decode_insn(insn, xref.frm):
                        continue
                    if any(op.type in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem) and op.addr == member_offset
                           for op in list(insn.ops)[:8] if op.type):
                        if total >= offset and len(refs) < limit:
                            refs.append(_emit(xref.frm, xref.type, pending=True))
                        total += 1
                        pending += 1
            except Exception:
                pass
        if total == 0 and not scan_truncated and HAS_HEXRAYS and hasattr(ida_hexrays, "ctree_visitor_t"):
            try:
                member_offset = udm.offset // 8
                target_name = tif.get_type_name() or struct_name
                asg_ops = {
                    getattr(ida_hexrays, name, -1)
                    for name in (
                        "cot_asg", "cot_asgbor", "cot_asgxor", "cot_asgband",
                        "cot_asgadd", "cot_asgsub", "cot_asgmul", "cot_asgsshr",
                        "cot_asgushr", "cot_asgshl", "cot_asgsdiv", "cot_asgudiv",
                        "cot_asgsmod", "cot_asgumod", "cot_preinc", "cot_predec",
                        "cot_postinc", "cot_postdec",
                    )
                } - {-1}
                qty = int(ida_funcs.get_func_qty()) if hasattr(ida_funcs, "get_func_qty") else 0
                typed_funcs, other_funcs = [], []
                for f_idx in range(min(qty, 5000)):
                    fn = ida_funcs.getn_func(f_idx)
                    if fn is None:
                        continue
                    ftif = ida_typeinf.tinfo_t()
                    if hasattr(ida_nalt, "get_tinfo") and ida_nalt.get_tinfo(ftif, fn.start_ea) and target_name in str(ftif):
                        typed_funcs.append(fn.start_ea)
                    elif qty <= 200:
                        other_funcs.append(fn.start_ea)
                ctree_deadline = _time.monotonic() + 0.45
                seen_sites = set()

                class _FieldVisitor(ida_hexrays.ctree_visitor_t):
                    def __init__(self, entry_ea):
                        super().__init__(getattr(ida_hexrays, "CV_PARENTS", 1))
                        self.entry_ea = entry_ea

                    def visit_expr(self, expr):
                        if expr.op not in (getattr(ida_hexrays, "cot_memptr", -1), getattr(ida_hexrays, "cot_memref", -1)):
                            return 0
                        if getattr(expr, "m", None) != member_offset:
                            return 0
                        base_t = expr.x.type.get_pointed_object() if expr.op == getattr(ida_hexrays, "cot_memptr", -1) else expr.x.type
                        bname = (base_t.get_type_name() if hasattr(base_t, "get_type_name") else None) or str(base_t)
                        if bname not in (target_name, f"struct {target_name}", f"union {target_name}", f"const {target_name}"):
                            return 0
                        site_ea = expr.ea if getattr(expr, "ea", ida_idaapi.BADADDR) != ida_idaapi.BADADDR else self.entry_ea
                        parent = self.parent_expr() if hasattr(self, "parent_expr") else None
                        is_write = bool(parent is not None and getattr(parent, "op", None) in asg_ops and getattr(parent, "x", None) == expr)
                        key = (site_ea, is_write)
                        if key in seen_sites:
                            return 0
                        seen_sites.add(key)
                        nonlocal total
                        if total >= offset and len(refs) < limit:
                            refs.append(_emit(site_ea, 2 if is_write else 3))
                        total += 1
                        return 0

                for fea in typed_funcs + other_funcs:
                    if _time.monotonic() >= ctree_deadline:
                        break
                    try:
                        cfunc = ida_hexrays.decompile(fea)
                    except Exception:
                        cfunc = None
                    if cfunc is not None and getattr(cfunc, "body", None) is not None:
                        _FieldVisitor(cfunc.entry_ea).apply_to(cfunc.body, None)
            except Exception:
                pass
        return {
            "struct": tif.get_type_name() or struct_name,
            "field": udm.name,
            "field_offset": hex(udm.offset // 8),
            "field_size": _safe_udm_byte_size(udm.size, None),
            "field_type": str(udm.type),
            "tid": hex(tid),
            "xrefs": refs,
            "offset": offset,
            "limit": limit,
            "returned": len(refs),
            "total": total,
            "pending_reanalysis": pending,
            "has_more": (offset + len(refs)) < total or scan_truncated,
            "scan_truncated": scan_truncated,
        }
    return safe_read(_inner)


# ── Assembler-backed patching ────────────────────────────────────────────────

_MAX_ASM_LINES = 64


def _split_asm_lines(assembly):
    if isinstance(assembly, list):
        raw_lines = assembly
    elif isinstance(assembly, str):
        raw_lines = re.split(r"[;\n]", assembly)
    else:
        raise ValueError("assembly must be a string or a list of strings")
    lines = []
    for line in raw_lines:
        if not isinstance(line, str) or "\x00" in line or len(line) > 256:
            raise ValueError("Each assembly line must be a string of at most 256 characters")
        if line.strip():
            lines.append(" ".join(line.split()))
    if not 1 <= len(lines) <= _MAX_ASM_LINES:
        raise ValueError(f"Provide 1 to {_MAX_ASM_LINES} assembly instructions")
    return lines


def _ida_hex_literals(line):
    """Rewrite C-style 0x literals into IDA assembler syntax (0x10 -> 10h, 0xAB -> 0ABh)."""
    def _fix(match):
        digits = match.group(1)
        return ("0" + digits if digits[0].isalpha() else digits) + "h"
    return re.sub(r"(?<![\w$])0[xX]([0-9a-fA-F]+)\b", _fix, line)


def _keystone_assemble_inner(ea, line):
    """Optional fallback when IDA's processor module has no assembler or rejects the syntax."""
    try:
        import keystone
    except ImportError:
        return None
    try:
        import ida_ida
        proc = (ida_ida.inf_get_procname() or "").lower()
        is_64 = bool(ida_ida.inf_is_64bit())
        big_endian = bool(ida_ida.inf_is_be()) if hasattr(ida_ida, "inf_is_be") else False
        endian = keystone.KS_MODE_BIG_ENDIAN if big_endian else keystone.KS_MODE_LITTLE_ENDIAN
        if proc in ("metapc", "pc", "8086", "80386p", "80386r", "80486p", "80586p", "80686p", "p2", "p3", "p4"):
            seg = ida_segment.getseg(ea)
            bitness = getattr(seg, "bitness", 2 if is_64 else 1) if seg is not None else (2 if is_64 else 1)
            arch, mode = keystone.KS_ARCH_X86, {0: keystone.KS_MODE_16, 1: keystone.KS_MODE_32}.get(bitness, keystone.KS_MODE_64)
        elif proc.startswith("arm"):
            if is_64:
                arch, mode = keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN
            else:
                thumb = idc.get_sreg(ea, "T") == 1 if hasattr(idc, "get_sreg") else False
                arch, mode = keystone.KS_ARCH_ARM, (keystone.KS_MODE_THUMB if thumb else keystone.KS_MODE_ARM) | endian
        elif proc.startswith("mips"):
            arch, mode = keystone.KS_ARCH_MIPS, (keystone.KS_MODE_MIPS64 if is_64 else keystone.KS_MODE_MIPS32) | endian
        elif proc.startswith("ppc"):
            arch, mode = keystone.KS_ARCH_PPC, (keystone.KS_MODE_PPC64 if is_64 else keystone.KS_MODE_PPC32) | keystone.KS_MODE_BIG_ENDIAN
        else:
            return None
        encoding, _ = keystone.Ks(arch, mode).asm(line, ea)
        return bytes(encoding) if encoding else None
    except Exception:
        return None


def _assemble_inner(ea, lines):
    """Assemble sequential instructions starting at ea; returns (bytes, engines)."""
    out = bytearray()
    engines = []
    cursor = ea
    for line in lines:
        buf, error = None, None
        try:
            ok, res = idautils.Assemble(cursor, _ida_hex_literals(line))
            if ok and isinstance(res, (bytes, bytearray)) and res:
                buf = bytes(res)
                engines.append("ida")
            else:
                error = res
        except Exception as exc:
            error = str(exc)
        if buf is None:
            buf = _keystone_assemble_inner(cursor, line)
            if buf:
                engines.append("keystone")
        if not buf:
            hint = "" if _keystone_available() else " (install keystone-engine for extended syntax and non-x86 targets)"
            raise ValueError(f"Cannot assemble '{line}' at {hex(cursor)}: {error or 'assembler rejected the line'}{hint}")
        out += buf
        cursor += len(buf)
    return bytes(out), engines


def _keystone_available():
    try:
        import keystone  # noqa: F401
        return True
    except ImportError:
        return False


def _covered_span_inner(ea, length):
    """Smallest span of whole items starting at ea that covers `length` bytes."""
    cursor, end, steps = ea, ea + length, 0
    while cursor < end:
        size = ida_bytes.get_item_size(cursor) if hasattr(ida_bytes, "get_item_size") else 1
        cursor += max(1, size or 1)
        steps += 1
        if steps > 4096:
            raise ValueError("Patch span is too large")
    return cursor - ea


def _nop_fill_inner(ea, length):
    nop, _ = _assemble_inner(ea, ["nop"])
    if not nop or length % len(nop):
        raise ValueError(f"Cannot pad {length} byte(s) with {len(nop or b'')}-byte NOP instructions")
    return nop * (length // len(nop))


def _disasm_span_inner(ea, length, limit=64):
    lines, cursor, end = [], ea, ea + length
    while cursor < end and len(lines) < limit:
        lines.append({"ea": hex(cursor), "text": ida_lines.tag_remove(idc.generate_disasm_line(cursor, 0) or "")})
        cursor += max(1, ida_bytes.get_item_size(cursor) or 1)
    return lines


_BATCH_UNDO_SEQ = 0


def _create_undo_point_inner(action, ea, *, label=None):
    try:
        import ida_undo
        lbl = label if label is not None else f"ph4ntom: {action} @ {hex(ea)}"
        res = ida_undo.create_undo_point(f"ph4ntom.{action}", lbl)
        return res is not False and res != 0
    except Exception:
        return False


def _unwind_batch_undo_point_inner(batch_undo_created, batch_label, did_mutate):
    if not batch_undo_created:
        return
    try:
        import ida_undo
        perform = getattr(ida_undo, "perform_undo", None)
        if not callable(perform):
            return
        get_lbl = getattr(ida_undo, "get_undo_action_label", None)
        if callable(get_lbl):
            if get_lbl() != batch_label:
                return
        elif not did_mutate:
            return
        if perform() and HAS_HEXRAYS and hasattr(ida_hexrays, "clear_cached_cfuncs"):
            try:
                ida_hexrays.clear_cached_cfuncs()
            except Exception:
                pass
    except Exception:
        pass


def _mark_func_cfunc_dirty_inner(ea):
    if not (HAS_HEXRAYS and hasattr(ida_funcs, "get_func") and hasattr(ida_hexrays, "mark_cfunc_dirty")):
        return
    try:
        func = ida_funcs.get_func(ea)
        if func is not None:
            ida_hexrays.mark_cfunc_dirty(func.start_ea)
    except Exception:
        pass


def _snapshot_inline_comments_inner(ea, length):
    saved = {}
    if not (callable(getattr(idc, "get_cmt", None)) and callable(getattr(idc, "set_cmt", None))):
        return saved
    get_head = getattr(ida_bytes, "get_item_head", None)
    for addr in range(ea, ea + min(length, 4096)):
        if callable(get_head):
            try:
                if get_head(addr) != addr:
                    continue
            except Exception:
                pass
        reg = idc.get_cmt(addr, False) or ""
        rep = idc.get_cmt(addr, True) or ""
        if reg or rep:
            saved[addr] = (reg, rep)
    return saved


def _snapshot_func_metadata_inner(func):
    if func is None:
        return None
    func_start = func.start_ea
    fcmt_reg = ""
    fcmt_rep = ""
    if callable(getattr(idc, "get_func_cmt", None)):
        try:
            fcmt_reg = idc.get_func_cmt(func_start, False) or ""
            fcmt_rep = idc.get_func_cmt(func_start, True) or ""
        except Exception:
            pass
    regvars = []
    try:
        for i in range(int(getattr(func, "regvarqty", 0) or 0)):
            rv = func.regvars[i]
            regvars.append((rv.start_ea, rv.end_ea, rv.canon, rv.user, rv.cmt))
    except Exception:
        pass
    tif = None
    if callable(getattr(ida_typeinf, "tinfo_t", None)) and callable(getattr(ida_nalt, "get_tinfo", None)):
        try:
            cand_tif = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(cand_tif, func_start):
                tif = cand_tif
        except Exception:
            tif = None
    lvinf = None
    if (HAS_HEXRAYS and callable(getattr(ida_hexrays, "lvar_uservec_t", None))
            and callable(getattr(ida_hexrays, "restore_user_lvar_settings", None))):
        try:
            cand_lv = ida_hexrays.lvar_uservec_t()
            if ida_hexrays.restore_user_lvar_settings(cand_lv, func_start):
                lvinf = cand_lv
        except Exception:
            lvinf = None
    return {
        "start_ea": func_start,
        "end_ea": getattr(func, "end_ea", None),
        "color": getattr(func, "color", None),
        "fcmt_reg": fcmt_reg,
        "fcmt_rep": fcmt_rep,
        "regvars": regvars,
        "tif": tif,
        "lvinf": lvinf,
    }


def _restore_func_metadata_inner(current, snap):
    if current is None or snap is None:
        return
    func_start = snap["start_ea"]
    func_end = snap["end_ea"]
    if isinstance(func_end, int) and callable(getattr(ida_funcs, "set_func_end", None)):
        cur_end = getattr(current, "end_ea", None)
        if isinstance(cur_end, int) and cur_end < func_end:
            try:
                ida_funcs.set_func_end(func_start, func_end)
            except Exception:
                pass
    if snap["color"] is not None and getattr(current, "color", None) != snap["color"]:
        try:
            current.color = snap["color"]
            if callable(getattr(ida_funcs, "update_func", None)):
                ida_funcs.update_func(current)
        except Exception:
            pass
    if callable(getattr(idc, "set_func_cmt", None)):
        try:
            if snap["fcmt_reg"]:
                idc.set_func_cmt(func_start, snap["fcmt_reg"], False)
            if snap["fcmt_rep"]:
                idc.set_func_cmt(func_start, snap["fcmt_rep"], True)
        except Exception:
            pass
    if snap["regvars"]:
        try:
            import ida_frame
            if callable(getattr(ida_frame, "add_func_regvar", None)):
                for s_ea, e_ea, canon, user, cmt in snap["regvars"]:
                    ida_frame.add_func_regvar(func_start, s_ea, e_ea, canon, user, cmt)
            elif callable(getattr(ida_frame, "add_regvar", None)):
                for s_ea, e_ea, canon, user, cmt in snap["regvars"]:
                    ida_frame.add_regvar(current, s_ea, e_ea, canon, user, cmt)
        except Exception:
            pass
    if snap["tif"] is not None and callable(getattr(ida_typeinf, "apply_tinfo", None)):
        try:
            ida_typeinf.apply_tinfo(func_start, snap["tif"], getattr(ida_typeinf, "TINFO_DEFINITE", 1))
        except Exception:
            pass
    if (snap["lvinf"] is not None and HAS_HEXRAYS
            and callable(getattr(ida_hexrays, "save_user_lvar_settings", None))):
        try:
            ida_hexrays.save_user_lvar_settings(func_start, snap["lvinf"])
        except Exception:
            pass


def _redecode_patch_inner(ea, length, extra_cmts=None, func_snap=None):
    """Re-create instructions over a patched code range without dropping function metadata or comments."""
    func = ida_funcs.get_func(ea) if callable(getattr(ida_funcs, "get_func", None)) else None
    snap = func_snap if func_snap is not None else _snapshot_func_metadata_inner(func)
    func_start = snap["start_ea"] if snap is not None else None
    saved_cmts = _snapshot_inline_comments_inner(ea, length)
    if extra_cmts:
        merged = dict(extra_cmts)
        merged.update(saved_cmts)
        saved_cmts = merged

    flags = getattr(ida_bytes, "DELIT_NOTRUNC", 0x4)
    ida_bytes.del_items(ea, flags, length)
    cursor = ea
    heads = set()
    while cursor < ea + length:
        size = idc.create_insn(cursor)
        if not size:
            break
        heads.add(cursor)
        cursor += size

    preserved = True
    if func_start is not None:
        current = ida_funcs.get_func(func_start)
        dropped = current is None
        if dropped:
            preserved = bool(ida_funcs.add_func(func_start))
            current = ida_funcs.get_func(func_start) if preserved else None
        if current is not None:
            if dropped or func_snap is not None:
                _restore_func_metadata_inner(current, snap)
            if hasattr(ida_funcs, "reanalyze_function"):
                ida_funcs.reanalyze_function(current)
            after_re = ida_funcs.get_func(func_start) if callable(getattr(ida_funcs, "get_func", None)) else current
            if after_re is None:
                readded = bool(ida_funcs.add_func(func_start))
                if not readded and snap is not None and isinstance(snap.get("end_ea"), int):
                    try:
                        readded = bool(ida_funcs.add_func(func_start, snap["end_ea"]))
                    except TypeError:
                        pass
                preserved = readded
                current = ida_funcs.get_func(func_start) if readded else None
                if current is not None:
                    _restore_func_metadata_inner(current, snap)
            else:
                current = after_re
            if current is not None and snap is not None and isinstance(snap.get("end_ea"), int) and callable(getattr(ida_funcs, "set_func_end", None)):
                cur_end = getattr(current, "end_ea", None)
                if isinstance(cur_end, int) and cur_end < snap["end_ea"]:
                    try:
                        ida_funcs.set_func_end(func_start, snap["end_ea"])
                    except Exception:
                        pass

    # Restore inline comments AFTER add_func/reanalyze_function so IDA's add_func
    # cannot consume or erase the item repeatable comment at func_start.
    if saved_cmts and callable(getattr(idc, "set_cmt", None)):
        for addr, (reg, rep) in saved_cmts.items():
            if addr == ea or addr in heads:
                try:
                    if reg:
                        idc.set_cmt(addr, reg, False)
                    if rep:
                        idc.set_cmt(addr, rep, True)
                except Exception:
                    pass

    if func_start is not None and HAS_HEXRAYS and hasattr(ida_hexrays, "mark_cfunc_dirty"):
        try:
            ida_hexrays.mark_cfunc_dirty(func_start)
        except Exception:
            pass
    ida_auto.plan_range(ea, ea + length)
    return preserved


def _plan_byte_redecode_inner(ea, length):
    """If patching initialized code bytes, return (head_ea, span) to re-decode after writing; else None."""
    if not (hasattr(ida_bytes, "is_code") and hasattr(ida_bytes, "get_flags") and hasattr(ida_bytes, "del_items")):
        return None
    head = ea
    if hasattr(ida_bytes, "get_item_head"):
        cand = ida_bytes.get_item_head(ea)
        if isinstance(cand, int) and cand != getattr(ida_idaapi, "BADADDR", -1) and cand <= ea:
            head = cand
    if not ida_bytes.is_code(ida_bytes.get_flags(head)):
        return None
    need = (ea - head) + length
    span = max(_covered_span_inner(head, need), need)
    if callable(getattr(ida_segment, "getseg", None)):
        seg = ida_segment.getseg(head)
        seg_end = getattr(seg, "end_ea", None) if seg is not None else None
        if isinstance(seg_end, int) and head < seg_end:
            span = min(span, seg_end - head)
    return (head, span)


def _plan_patch_inner(ea, lines, nop_pad):
    if ea == ida_idaapi.BADADDR or not ida_bytes.is_mapped(ea):
        raise ValueError("Address is not mapped")
    if hasattr(ida_bytes, "get_item_head") and ida_bytes.get_item_head(ea) != ea:
        raise ValueError(f"{hex(ea)} is inside an existing item; patch at an instruction/item start")
    assembled, engines = _assemble_inner(ea, lines)
    span = _covered_span_inner(ea, len(assembled))
    pad = _nop_fill_inner(ea + len(assembled), span - len(assembled)) if nop_pad and span > len(assembled) else b""
    final = assembled + pad
    seg = ida_segment.getseg(ea)
    if seg is None or ea + len(final) > seg.end_ea:
        raise ValueError("Patch would cross the end of the segment")
    fchunk = None
    if hasattr(ida_funcs, "get_fchunk"):
        fchunk = ida_funcs.get_fchunk(ea)
    elif hasattr(ida_funcs, "get_func"):
        fchunk = ida_funcs.get_func(ea)
    if fchunk is not None:
        chunk_end = getattr(fchunk, "end_ea", None)
        if isinstance(chunk_end, int) and ea + len(final) > chunk_end:
            raise ValueError(
                f"Patch ({len(final)} byte(s) at {hex(ea)}) would cross the end of the current function ({hex(chunk_end)})"
            )
    elif hasattr(ida_funcs, "get_next_fchunk"):
        nxt = ida_funcs.get_next_fchunk(ea)
        nxt_start = getattr(nxt, "start_ea", None) if nxt is not None else None
        if isinstance(nxt_start, int) and ea < nxt_start < ea + len(final):
            raise ValueError(
                f"Patch ({len(final)} byte(s) at {hex(ea)}) would overwrite adjacent function at {hex(nxt_start)}"
            )
    old = ida_bytes.get_bytes(ea, max(span, len(final)))
    if old is None:
        raise ValueError("Patch range must contain initialized bytes")
    return assembled, engines, span, pad, final, old


def patch_asm_api(ea, assembly, nop_pad=False, dry_run=False):
    """Assemble instructions at ea and patch them in, with length checks and optional NOP padding."""
    if type(nop_pad) is not bool or type(dry_run) is not bool:
        raise ValueError("nop_pad and dry_run must be booleans")
    lines = _split_asm_lines(assembly)

    def _inner():
        assembled, engines, span, pad, final, old = _plan_patch_inner(ea, lines, nop_pad)
        was_code = bool(ida_bytes.is_code(ida_bytes.get_flags(ea)))
        leftover = span - len(final)
        result = {
            "ea": hex(ea),
            "module_rva": _format_module_rva_inner(ea),
            "assembly": lines,
            "engine": sorted(set(engines)),
            "assembled_size": len(assembled),
            "size": len(final),
            "overwritten_span": span,
            "nop_padding": len(pad),
            "leftover_partial_bytes": leftover,
            "old_bytes": old[:len(final)].hex(),
            "new_bytes": final.hex(),
            "old_disasm": _disasm_span_inner(ea, span),
            "dry_run": dry_run,
        }
        if leftover > 0:
            result["warning"] = (f"The patch ends inside an existing instruction; {leftover} trailing byte(s) "
                                 "of it remain. Pass nop_pad=true to fill them with NOPs.")
        if dry_run:
            result["success"] = True
            return result
        _create_undo_point_inner("patch_asm", ea)
        ida_bytes.patch_bytes(ea, final)
        verified = ida_bytes.get_bytes(ea, len(final)) == final
        if was_code:
            result["function_preserved"] = _redecode_patch_inner(ea, max(span, len(final)))
        result["new_disasm"] = _disasm_span_inner(ea, len(final))
        result["success"] = bool(verified)
        if not verified:
            result["error"] = "Readback differs from the assembled bytes"
        return result
    return (safe_read if dry_run else safe_write)(_inner)


def _prepare_batch_patch_inner(item):
    """Validate a batch patch op on the IDA thread; returns the exact bytes to write (hex)."""
    ea = item["ea"]
    if item["op"] == "patch-bytes":
        try:
            data = bytes.fromhex(item["bytes"])
        except ValueError as exc:
            raise ValueError("bytes must be hexadecimal") from exc
        bounded_int(len(data), "patch size", 1, MAX_TRANSFER)
        _ensure_within_single_segment_inner(ea, len(data))
        if ida_bytes.get_bytes(ea, len(data)) is None:
            raise ValueError("Patch range must contain initialized bytes")
        return data.hex()
    nop_pad = item.get("nop_pad", False)
    if type(nop_pad) is not bool:
        raise ValueError("nop_pad must be boolean")
    _, _, _, _, final, _ = _plan_patch_inner(ea, _split_asm_lines(item["assembly"]), nop_pad)
    return final.hex()


def _apply_batch_patch_inner(item):
    data = bytes.fromhex(item["new_bytes"])
    redecode_plan = _plan_byte_redecode_inner(item["ea"], len(data))
    item["redecode_span"] = redecode_plan
    if redecode_plan is not None:
        item["saved_cmts"] = _snapshot_inline_comments_inner(*redecode_plan)
        func = ida_funcs.get_func(redecode_plan[0]) if callable(getattr(ida_funcs, "get_func", None)) else None
        item["saved_func_meta"] = _snapshot_func_metadata_inner(func)
    ida_bytes.patch_bytes(item["ea"], data)
    ok = ida_bytes.get_bytes(item["ea"], len(data)) == data
    if ok:
        if redecode_plan is not None:
            _redecode_patch_inner(*redecode_plan)
        else:
            _mark_func_cfunc_dirty_inner(item["ea"])
    return {"success": ok, "op": item["op"], "ea": hex(item["ea"]), "size": len(data), "new_bytes": data.hex()}


# ── Instruction sequence search ──────────────────────────────────────────────

def _normalize_insn_text(text):
    text = " ".join(str(text).split()).lower()
    return re.sub(r"\s*,\s*", ", ", text)


_MAX_GLOB_ELEMENT = 256
_MAX_GLOB_STARS = 8
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[*+}](?:[^()\\]|\\.)*\)\s*(?:[*+?]|\{\d)")
_MAX_INSN_TEXT = 512


def _glob_fullmatch(pattern, text):
    """Linear-time '*' / '?' wildcard match (no regex backtracking)."""
    p = t = 0
    star = -1
    mark = 0
    plen, tlen = len(pattern), len(text)
    while t < tlen:
        if p < plen and (pattern[p] == "?" or pattern[p] == text[t]):
            p += 1
            t += 1
        elif p < plen and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            t = mark
        else:
            return False
    while p < plen and pattern[p] == "*":
        p += 1
    return p == plen


def _compile_insn_matchers(pattern, regex):
    if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > 2048 or "\x00" in pattern:
        raise ValueError("pattern must be a non-empty string of at most 2048 characters")
    elements = [part.strip() for part in re.split(r"[;\n]", pattern) if part.strip()]
    if not 1 <= len(elements) <= 16:
        raise ValueError("pattern must contain 1 to 16 instruction elements separated by ';'")
    matchers = []
    for element in elements:
        if len(element) > _MAX_GLOB_ELEMENT:
            raise ValueError(f"Each pattern element must be at most {_MAX_GLOB_ELEMENT} characters")
        if regex:
            if _NESTED_QUANTIFIER.search(element):
                raise ValueError(f"Nested quantifiers are not allowed in '{element}' (catastrophic backtracking)")
            try:
                compiled = re.compile(element, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Invalid regular expression '{element}': {exc}") from exc
            matchers.append(lambda text, c=compiled: bool(c.search(text)))
        else:
            norm = re.sub(r"\*+", "*", _normalize_insn_text(element))
            if norm.count("*") > _MAX_GLOB_STARS:
                raise ValueError(f"At most {_MAX_GLOB_STARS} '*' wildcards per element")
            matchers.append(lambda text, g=norm: _glob_fullmatch(g, text))
    return elements, matchers


def _insn_text_inner(ea):
    mnem = (idc.print_insn_mnem(ea) or "").strip()
    ops = []
    for n in range(8):
        operand = idc.print_operand(ea, n)
        if not operand:
            break
        ops.append(ida_lines.tag_remove(operand))
    return _normalize_insn_text(mnem + (" " + ", ".join(ops) if ops else ""))[:_MAX_INSN_TEXT]


def _insn_candidates(text):
    # x86 IDA prints near returns as "retn"; let "ret" patterns match them.
    if text.startswith("retn"):
        return (text, "ret" + text[4:])
    return (text,)


def search_instructions(pattern, start_ea=None, end_ea=None, limit=200, offset=0, regex=False, time_budget=10.0):
    """Paginated scan of code heads for a ';'-separated sequence of instruction globs or regexes.

    The IDA thread only collects (ea, text) pairs in 150 ms slices; matching runs on
    the HTTP thread so a slow user pattern can never stall IDA's main thread.
    """
    if type(regex) is not bool:
        raise ValueError("regex must be a boolean")
    elements, matchers = _compile_insn_matchers(pattern, regex)
    limit = bounded_int(limit, "limit", 1, 1000)
    offset = bounded_int(offset, "offset", 0, 1000000)
    try:
        budget = float(time_budget)
    except (TypeError, ValueError) as exc:
        raise ValueError("time_budget must be a number") from exc
    if not 0.5 <= budget <= 60.0:
        raise ValueError("time_budget must be between 0.5 and 60 seconds")
    window_size = len(matchers)
    state = {"ranges": None, "range_index": 0, "cursor": None, "scanned": 0, "done": False}
    window = collections.deque()
    raw_matches = []
    total = 0
    has_more = False
    slice_seconds = 0.15

    def _build_ranges():
        ranges = []
        seg = ida_segment.get_first_seg()
        while seg is not None:
            is_code = bool(seg.perm & ida_segment.SEGPERM_EXEC) or seg.type == getattr(ida_segment, "SEG_CODE", 2)
            if is_code:
                lo = max(seg.start_ea, start_ea) if start_ea is not None else seg.start_ea
                hi = min(seg.end_ea, end_ea) if end_ea is not None else seg.end_ea
                if lo < hi:
                    ranges.append((lo, hi))
            seg = ida_segment.get_next_seg(seg.start_ea)
        return ranges

    def _chunk():
        """Collect up to one slice of heads: [(ea, text|None, size)] with None marking a break."""
        out = []
        if state["ranges"] is None:
            state["ranges"] = _build_ranges()
        slice_end = _time.monotonic() + slice_seconds
        while state["range_index"] < len(state["ranges"]):
            lo, hi = state["ranges"][state["range_index"]]
            cur = state["cursor"]
            if cur is None or cur < lo:
                cur = lo
                if not ida_bytes.is_head(ida_bytes.get_flags(cur)):
                    cur = idc.next_head(cur, hi)
            while cur != ida_idaapi.BADADDR and cur < hi:
                state["scanned"] += 1
                if ida_bytes.is_code(ida_bytes.get_flags(cur)):
                    out.append((cur, _insn_text_inner(cur), max(1, ida_bytes.get_item_size(cur))))
                else:
                    out.append((cur, None, 0))
                cur = idc.next_head(cur, hi)
                if _time.monotonic() >= slice_end:
                    state["cursor"] = cur if cur != ida_idaapi.BADADDR else hi
                    return out
            out.append((hi, None, 0))  # segment boundary breaks sequences
            state["range_index"] += 1
            state["cursor"] = None
        state["done"] = True
        return out

    deadline = _time.monotonic() + budget
    stop = False
    timed_out = False
    next_unprocessed_ea = None
    while not stop and not state["done"]:
        if _time.monotonic() >= deadline:
            timed_out = True
            next_unprocessed_ea = state["cursor"]
            break
        chunk = safe_read(_chunk)
        for idx, (ea, text, size) in enumerate(chunk):
            if text is None:
                window.clear()
                continue
            window.append((ea, text, size))
            if len(window) == window_size:
                if all(
                    any(matcher(cand) for cand in _insn_candidates(entry[1]))
                    for matcher, entry in zip(matchers, window)
                ):
                    if total >= offset:
                        if len(raw_matches) >= limit:
                            has_more = True
                            stop = True
                            break
                        raw_matches.append(list(window))
                    total += 1
                window.popleft()
            if _time.monotonic() >= deadline:
                rem = chunk[idx + 1:]
                has_rem_code = any(t is not None for _, t, _ in rem)
                if has_rem_code or not state["done"]:
                    timed_out = True
                    if any(t is None for _, t, _ in rem) and not has_rem_code:
                        window.clear()
                    next_head_in_rem = next((r_ea for r_ea, r_t, _ in rem if r_t is not None), None)
                    if next_head_in_rem is not None:
                        # If a segment boundary occurred before next_head_in_rem, window cannot straddle it.
                        first_rem_idx = next(i for i, (_, r_t, _) in enumerate(rem) if r_t is not None)
                        if any(r_t is None for _, r_t, _ in rem[:first_rem_idx]):
                            window.clear()
                        next_unprocessed_ea = next_head_in_rem
                    else:
                        next_unprocessed_ea = state["cursor"]
                    break
        if stop or timed_out:
            break
    if not stop and not state["done"] and not timed_out:
        timed_out = True
        next_unprocessed_ea = state["cursor"]
    resume = None
    if timed_out:
        if window:
            resume = window[0][0]
        elif next_unprocessed_ea is not None:
            resume = next_unprocessed_ea
        elif state["ranges"] is not None and state["range_index"] < len(state["ranges"]):
            resume = state["ranges"][state["range_index"]][0]

    def _enrich():
        result = []
        for entries in raw_matches:
            first, last = entries[0], entries[-1]
            func = ida_funcs.get_func(first[0])
            result.append({
                "ea": hex(first[0]),
                "module_rva": _format_module_rva_inner(first[0]),
                "end_ea": hex(last[0] + last[2]),
                "func": ida_funcs.get_func_name(func.start_ea) if func else None,
                "func_ea": hex(func.start_ea) if func else None,
                "instructions": [{"ea": hex(e), "text": t} for e, t, _ in entries],
            })
        return result

    matches = safe_read(_enrich) if raw_matches else []
    return {
        "pattern": elements,
        "regex": regex,
        "matches": matches,
        "offset": offset,
        "limit": limit,
        "returned": len(matches),
        "matched_so_far": total,
        "has_more": has_more or timed_out,
        "scanned_heads": state["scanned"],
        "timed_out": timed_out,
        "resume_start_ea": hex(resume) if resume not in (None, ida_idaapi.BADADDR) else None,
        "resume_note": "Pass resume_start_ea as start_ea with offset=0 to continue." if timed_out else None,
    }


# ── Batch-first read queries ─────────────────────────────────────────────────

def _bq_bool(op, key, default=False):
    value = op.get(key, default)
    if type(value) is not bool:
        raise ValueError(f"{key} must be a boolean")
    return value


def _bq_opt_ea(op, key):
    raw = op.get(key)
    return parse_ea(raw) if raw not in (None, "") else None


def _bq_opt_str(op, key):
    raw = op.get(key)
    if raw is None:
        return None
    if not isinstance(raw, str) or len(raw) > 1024:
        raise ValueError(f"{key} must be a string")
    return raw


_BATCH_QUERY_OPS = {
    "decompile": (("ea",), lambda ea, op: get_pseudocode(ea)),
    "get_disassembly": (("ea", "end_ea", "count"), lambda ea, op: get_disasm(
        ea, end_ea=_bq_opt_ea(op, "end_ea"),
        count=bounded_int(op["count"], "count", 1, 5000) if op.get("count") is not None else None)),
    "get_xrefs_to": (("ea", "exact", "filter", "xref_type"), lambda ea, op: get_xrefs_to(
        ea, exact=_bq_bool(op, "exact"), filter_str=_bq_opt_str(op, "filter"), xref_type=_bq_opt_str(op, "xref_type"))),
    "get_xrefs_from": (("ea", "filter", "xref_type"), lambda ea, op: get_xrefs_from(
        ea, filter_str=_bq_opt_str(op, "filter"), xref_type=_bq_opt_str(op, "xref_type"))),
    "get_callers": (("ea",), lambda ea, op: get_callers(ea)),
    "get_callees": (("ea",), lambda ea, op: get_callees(ea)),
    "get_basic_blocks": (("ea",), lambda ea, op: get_basic_blocks(ea)),
    "analyze_function_context": (("ea",), lambda ea, op: get_analyze_context(ea)),
    "get_function_details": (("ea",), lambda ea, op: get_func_details(ea)),
    "get_strings_used": (("ea",), lambda ea, op: get_strings_used(ea)),
    "get_instruction": (("ea",), lambda ea, op: get_instruction(ea)),
    "read_bytes": (("ea", "size"), lambda ea, op: read_bytes(ea, bounded_int(op.get("size", 16), "size", 1, 4096))),
}
_BATCH_QUERY_ALIASES = {
    "pseudocode": "decompile", "disasm": "get_disassembly", "disassembly": "get_disassembly",
    "xrefs_to": "get_xrefs_to", "xrefs-to": "get_xrefs_to", "xrefs_from": "get_xrefs_from",
    "xrefs-from": "get_xrefs_from", "callers": "get_callers", "callees": "get_callees",
    "basic_blocks": "get_basic_blocks", "basic-blocks": "get_basic_blocks", "context": "analyze_function_context",
    "analyze_context": "analyze_function_context", "details": "get_function_details",
    "strings_used": "get_strings_used", "insn": "get_instruction", "bytes": "read_bytes",
}
MAX_BATCH_QUERY_OPS = 64


def _utf8_json_len(value):
    return len(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"))


def batch_query(operations, max_response_bytes=262144):
    """Run up to 64 read operations in one request with a hard response-size budget."""
    if not isinstance(operations, list) or not 1 <= len(operations) <= MAX_BATCH_QUERY_OPS:
        raise ValueError(f"operations must be a list of 1 to {MAX_BATCH_QUERY_OPS} objects")
    budget = bounded_int(max_response_bytes, "max_response_bytes", 4096, 4 * 1024 * 1024)
    envelope_overhead = 160
    skip_stub_bytes = 75
    hard_ceiling = budget + 480
    used, truncated, skipped_omitted, results = envelope_overhead, False, 0, []
    total_ops = len(operations)
    for index, op in enumerate(operations):
        remaining_after = total_ops - index - 1
        reserve = max(0, min(remaining_after, 14) * skip_stub_bytes - 420)
        if truncated or used + reserve >= budget:
            skip_entry = {"index": index, "ok": False, "skipped": True, "error": "budget exhausted"}
            stub_len = _utf8_json_len(skip_entry) + 2
            truncated = True
            if used + stub_len <= hard_ceiling:
                used += stub_len
                results.append(skip_entry)
            else:
                skipped_omitted += 1
            continue
        name = op.get("op") if isinstance(op, dict) else None
        canonical = _BATCH_QUERY_ALIASES.get(name, name) if isinstance(name, str) else None
        entry = {"index": index, "op": canonical or name, "ea": op.get("ea") if isinstance(op, dict) else None,
                 "ok": False, "data": None, "error": None}
        try:
            if not isinstance(op, dict):
                raise ValueError("Each operation must be an object")
            if canonical not in _BATCH_QUERY_OPS:
                raise ValueError(f"Unsupported op '{name}'. Supported: {', '.join(sorted(_BATCH_QUERY_OPS))}")
            allowed, handler = _BATCH_QUERY_OPS[canonical]
            unexpected = set(op) - set(allowed) - {"op"}
            if unexpected:
                raise ValueError(f"Unexpected fields for {canonical}: {', '.join(sorted(unexpected))}")
            if op.get("ea") in (None, ""):
                raise ValueError("ea is required")
            data = handler(parse_ea(op["ea"]), op)
            if isinstance(data, dict) and data.get("error"):
                entry["error"] = str(data["error"])
            else:
                entry["ok"], entry["data"] = True, data
        except (ValueError, TypeError, KeyError, OverflowError, PermissionError) as exc:
            entry["error"] = str(exc)
        except Exception as exc:
            entry["error"] = f"Internal error ({type(exc).__name__})"
        size = _utf8_json_len(entry) + 2
        if used + size + reserve > budget:
            entry.update(ok=False, data=None, truncated=True,
                         error=f"response budget exceeded ({size} bytes); query this op alone or raise max_response_bytes")
            truncated = True
            size = _utf8_json_len(entry) + 2
        used += size
        results.append(entry)
    ok_count = sum(1 for entry in results if entry["ok"])
    response = {
        "results": results,
        "count": len(results),
        "ok_count": ok_count,
        "error_count": total_ops - ok_count,
        "truncated": truncated,
        **({"omitted_skipped_count": skipped_omitted} if skipped_omitted else {}),
        "response_bytes": 0,
        "max_response_bytes": budget,
    }
    for _ in range(2):
        response["response_bytes"] = _utf8_json_len(response)
    return response


# --- Micro Router ---
import queue
_event_subscribers = set()
_event_lock = threading.Lock()


def _publish_event(event):
    """Publish an event without allowing UI hooks to block IDA."""
    with _event_lock:
        subscribers = tuple(_event_subscribers)
        for subscriber in subscribers:
            try:
                subscriber.put_nowait(event)
            except queue.Full:
                # A slow consumer gets an explicit gap instead of silently losing events.
                try:
                    while True:
                        subscriber.get_nowait()
                except queue.Empty:
                    pass
                subscriber.put_nowait({'event': 'resync_required'})


def _subscribe_events():
    with _event_lock:
        if len(_event_subscribers) >= 4:
            raise ValueError('At most four event subscribers are supported')
        subscriber = queue.Queue(maxsize=256)
        _event_subscribers.add(subscriber)
        return subscriber


def _unsubscribe_events(subscriber):
    with _event_lock:
        _event_subscribers.discard(subscriber)

GET_ROUTES = []
POST_ROUTES = []

def get_route(pattern):
    def decorator(func):
        GET_ROUTES.append((re.compile('^' + pattern + '$'), func))
        return func
    return decorator

def post_route(pattern):
    def decorator(func):
        POST_ROUTES.append((re.compile('^' + pattern + '$'), func))
        return func
    return decorator

@get_route(r'/api/macro/analyze_context')
def route_macro_analyze_context(self, match, params):
    ea_raw = params.get("ea", [None])[0]
    if ea_raw is None or not ea_raw.strip():
        raise ValueError("ea is required")
    ea = parse_ea(ea_raw)
    self.send_json(get_analyze_context(ea))

class Ph4ntomUIHooks(ida_kernwin.UI_Hooks):
    def screen_ea_changed(self, ea, prev_ea):
        _touch_activity()  # a human working in a supervised GUI keeps it alive
        _publish_event({"event": "cursor_changed", "ea": hex(ea), "prev_ea": hex(prev_ea)})
        return 0

    def postprocess_action(self, name):
        # GUI undo/redo may restore names or bytes without IDB events.
        if name in ("Undo", "Redo"):
            _bump_db_generation("undo_redo")
        return 0

    def database_inited(self, is_new_database, idc_script):
        if _server is not None:
            _register_instance(HOST, _server.server_port, _token_path)
        return 0

try:
    import ida_dbg
    _DbgHooksBase = getattr(ida_dbg, 'DBG_Hooks', getattr(ida_dbg, 'DbgHooks', object))
    class Ph4ntomDbgHooks(_DbgHooksBase):
        def dbg_bpt(self, tid, ea):
            global _last_dbg_stop_reason
            _last_dbg_stop_reason = "breakpoint_hit"
            pol = _bp_policies.get(ea)
            mod_rva = None
            try:
                mod_rva = (pol.get("module_rva") if pol else None) or _format_module_rva_inner(ea)
            except Exception:
                pass
            if pol is not None:
                filter_tid = pol.get("tid")
                if filter_tid is not None and int(filter_tid) != int(tid):
                    _record_dbg_event({
                        "event": "breakpoint_filtered",
                        "tid": tid,
                        "expected_tid": filter_tid,
                        "ea": hex(ea),
                        "module_rva": mod_rva,
                    })
                    try:
                        _last_dbg_stop_reason = None
                        if hasattr(ida_dbg, 'request_continue_process') and hasattr(ida_dbg, 'run_requests'):
                            ida_dbg.request_continue_process()
                            ida_dbg.run_requests()
                        elif hasattr(ida_dbg, 'continue_process'):
                            ida_dbg.continue_process()
                    except Exception:
                        pass
                    return 0
                pol["hit_count"] = int(pol.get("hit_count", 0)) + 1
                hit_count = pol["hit_count"]
                log_reg_names = pol.get("log_regs") or None
                auto_cont = bool(pol.get("auto_continue") or pol.get("action") == "log_and_continue")
            else:
                hit_count = 1
                log_reg_names = None
                auto_cont = False

            regs_snap = {}
            try:
                regs_snap = _read_regs_inner(ida_dbg, tid=tid, reg_names=log_reg_names)
            except Exception:
                pass
            ev_payload = {
                "event": "breakpoint_hit",
                "status": "breakpoint_hit",
                "tid": tid,
                "ea": hex(ea),
                "module_rva": mod_rva,
                "hit_count": hit_count,
                "registers": regs_snap,
                "auto_continued": auto_cont,
            }
            _record_dbg_event(ev_payload)
            if auto_cont:
                try:
                    _last_dbg_stop_reason = None
                    if hasattr(ida_dbg, 'request_continue_process') and hasattr(ida_dbg, 'run_requests'):
                        ida_dbg.request_continue_process()
                        ida_dbg.run_requests()
                    elif hasattr(ida_dbg, 'continue_process'):
                        ida_dbg.continue_process()
                except Exception:
                    pass
            return 0

        def dbg_exception(self, pid, tid, ea, exc_code, exc_can_cont, exc_ea, exc_info):
            _record_dbg_event({
                "event": "exception",
                "pid": pid,
                "tid": tid,
                "ea": hex(ea),
                "code": hex(exc_code),
                "can_continue": bool(exc_can_cont),
                "exc_ea": hex(exc_ea),
                "info": str(exc_info),
            })
            return 0

        def dbg_process_start(self, pid, tid, ea, modinfo_name, modinfo_base, modinfo_size):
            _record_dbg_event({
                "event": "process_start",
                "pid": pid,
                "tid": tid,
                "ea": hex(ea),
                "module": str(modinfo_name),
                "base": hex(modinfo_base),
                "size": modinfo_size,
            })
            return 0

        def dbg_process_exit(self, pid, tid, ea, exit_code):
            _record_dbg_event({"event": "process_exit", "pid": pid, "tid": tid, "ea": hex(ea), "exit_code": exit_code})
            return 0

        def dbg_process_attach(self, pid, tid, ea, modinfo_name, modinfo_base, modinfo_size):
            _record_dbg_event({
                "event": "process_attach",
                "pid": pid,
                "tid": tid,
                "ea": hex(ea),
                "module": str(modinfo_name),
                "base": hex(modinfo_base),
                "size": modinfo_size,
            })
            return 0

        def dbg_process_detach(self, pid, tid, ea):
            _record_dbg_event({"event": "process_detach", "pid": pid, "tid": tid, "ea": hex(ea)})
            return 0

        def dbg_suspend_process(self):
            _record_dbg_event({"event": "process_suspended"})
            return 0

        def dbg_thread_start(self, pid, tid, ea):
            _record_dbg_event({"event": "thread_start", "pid": pid, "tid": tid, "ea": hex(ea)})
            return 0

        def dbg_thread_exit(self, pid, tid, ea, exit_code):
            _record_dbg_event({"event": "thread_exit", "pid": pid, "tid": tid, "ea": hex(ea), "exit_code": exit_code})
            return 0

        def dbg_library_load(self, pid, tid, ea, modinfo_name, modinfo_base, modinfo_size):
            _record_dbg_event({
                "event": "library_load",
                "pid": pid,
                "tid": tid,
                "ea": hex(ea),
                "module": str(modinfo_name),
                "base": hex(modinfo_base),
                "size": modinfo_size,
            })
            return 0

        def dbg_library_unload(self, pid, tid, ea, info):
            _record_dbg_event({"event": "library_unload", "pid": pid, "tid": tid, "ea": hex(ea), "module": str(info)})
            return 0

        def dbg_step_into(self):
            _record_dbg_event({"event": "step_into"})
            return 0

        def dbg_step_over(self):
            _record_dbg_event({"event": "step_over"})
            return 0

        def dbg_step_until_ret(self):
            _record_dbg_event({"event": "step_until_ret"})
            return 0

        def dbg_run_to(self, pid, tid, ea):
            _record_dbg_event({"event": "run_to", "pid": pid, "tid": tid, "ea": hex(ea)})
            return 0

    dbg_hooks = Ph4ntomDbgHooks()
except Exception:
    dbg_hooks = None

ui_hooks = Ph4ntomUIHooks()

@get_route(r'/api/info')
def route_do_get_0(self, match, params):
    self.send_json(get_info())

@get_route(r'/api/functions')
def route_do_get_1(self, match, params):
    filt = params.get('filter', [None])[0]
    start_raw = params.get('start', [None])[0]
    end_raw = params.get('end', [None])[0]
    start_ea = parse_ea(start_raw) if start_raw is not None else None
    end_ea = parse_ea(end_raw) if end_raw is not None else None
    self.send_json(get_functions(filter_str=filt, start_ea=start_ea, end_ea=end_ea))

@get_route(r'/api/strings')
def route_do_get_2(self, match, params):
    filt = params.get('filter', [None])[0]
    off_raw = params.get('offset', [None])[0]
    lim_raw = params.get('limit', [None])[0]
    start_raw = params.get('start', [None])[0]
    end_raw = params.get('end', [None])[0]
    refresh = _param_bool(params, 'refresh', False)
    offset = int(off_raw) if off_raw is not None else 0
    limit = int(lim_raw) if lim_raw is not None else None
    start_ea = parse_ea(start_raw) if start_raw is not None else None
    end_ea = parse_ea(end_raw) if end_raw is not None else None
    self.send_json(get_strings(filt, offset=offset, limit=limit, start_ea=start_ea, end_ea=end_ea, refresh=refresh))

@get_route(r'/api/imports')
def route_do_get_3(self, match, params):
    self.send_json(get_imports())

@get_route(r'/api/exports')
def route_do_get_4(self, match, params):
    self.send_json(get_exports())

@get_route(r'/api/segments')
def route_do_get_5(self, match, params):
    self.send_json(get_segments())

@get_route(r'/api/structs')
def route_do_get_6(self, match, params):
    self.send_json(get_structs())

@get_route(r'/api/enums')
def route_do_get_7(self, match, params):
    self.send_json(get_enums())

@get_route(r'/api/names')
def route_do_get_8(self, match, params):
    filt = params.get('filter', [None])[0]
    off_raw = params.get('offset', [None])[0]
    lim_raw = params.get('limit', [None])[0]
    start_raw = params.get('start', [None])[0]
    end_raw = params.get('end', [None])[0]
    offset = int(off_raw) if off_raw is not None else 0
    limit = int(lim_raw) if lim_raw is not None else None
    start_ea = parse_ea(start_raw) if start_raw is not None else None
    end_ea = parse_ea(end_raw) if end_raw is not None else None
    self.send_json(get_names(filt, offset=offset, limit=limit, start_ea=start_ea, end_ea=end_ea))

@get_route(r'/api/wait-analysis')
def route_do_get_9(self, match, params):
    self.send_json(wait_for_analysis())

@get_route(r'/api/global-vars')
def route_do_get_10(self, match, params):
    self.send_json(get_global_vars())

@get_route(r'/api/bookmarks')
def route_do_get_11(self, match, params):
    self.send_json(get_bookmarks())

@get_route(r'/api/patches')
def route_do_get_12(self, match, params):
    self.send_json(get_patches())

@get_route(r'/api/gaps')
def route_do_get_13(self, match, params):
    self.send_json(get_function_gaps())

@get_route(r'/api/ping')
def route_do_get_14(self, match, params):
    self.send_json({
        'status': 'ok',
        'server': 'ph4ntom-ida-bridge',
        'version': BRIDGE_VERSION,
        'ida_version': IDA_VERSION,
        'auth_enabled': AUTH_ENABLED,
        'dynamic_exec_enabled': ALLOW_SCRIPT_EXECUTION,
        'dbg_start_enabled': bool(ALLOW_SCRIPT_EXECUTION or ALLOW_DBG_START),
        'header_import_enabled': bool(ALLOWED_IMPORT_ROOTS),
        'export_roots_enabled': bool(ALLOWED_EXPORT_ROOTS),
        'read_only': READ_ONLY,
        'managed_session': MANAGED_SESSION,
        'headless': HEADLESS_SESSION,
        'session_mode': SESSION_MODE,
    })

@get_route(r'/api/struct/.*')
def route_do_get_15(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        self.send_json(get_struct_details(unquote(parts[3])))
    else:
        self.send_error_json('Use /api/struct/<name>')

@get_route(r'/api/enum/.*')
def route_do_get_16(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        self.send_json(get_enum_details(unquote(parts[3])))
    else:
        self.send_error_json('Use /api/enum/<name>')

@get_route(r'/api/vtable/.*')
def route_do_get_17(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        max_ent = int(params.get('max', [64])[0])
        self.send_json(get_vtable(parse_ea(parts[3]), max_entries=max_ent))
    else:
        self.send_error_json('Use /api/vtable/<ea>')

@get_route(r'/api/bytes/.*')
def route_do_get_18(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 5:
        self.send_json(read_bytes(parse_ea(parts[3]), int(parts[4])))
    else:
        self.send_error_json('Use /api/bytes/<ea>/<size>')

@get_route(r'/api/search-func/.*')
def route_do_get_19(self, match, params):
    parts = match.string.split('/', 4)
    if len(parts) == 4:
        self.send_json(find_func_by_name(unquote(parts[3])))
    else:
        self.send_error_json('Use /api/search-func/<name>')

@get_route(r'/api/search-bytes/.*')
def route_do_get_20(self, match, params):
    parts = match.string.split('/', 4)
    if len(parts) == 4:
        self.send_json(search_bytes(unquote(parts[3])))
    else:
        self.send_error_json('Use /api/search-bytes/<pattern>')

@get_route(r'/api/function/.*')
def route_do_get_21(self, match, params):
    parts = match.string.split('/')
    if len(parts) != 5:
        self.send_error_json('Invalid path. Use /api/function/<ea>/<action>')
        return
    ea = parse_ea(parts[3])
    action = parts[4]
    if action == 'pseudocode':
        self.send_json(get_pseudocode(ea))
    elif action == 'disasm':
        end_raw = params.get('end', [None])[0]
        cnt_raw = params.get('count', [None])[0]
        end_ea = parse_ea(end_raw) if end_raw is not None else None
        cnt = int(cnt_raw) if cnt_raw is not None else None
        self.send_json(get_disasm(ea, end_ea=end_ea, count=cnt))
    elif action == 'xrefs-to':
        exact = _param_bool(params, 'exact', False)
        filt = params.get('filter', [None])[0]
        start_raw = params.get('start', [None])[0]
        end_raw = params.get('end', [None])[0]
        xtype = params.get('type', [None])[0]
        start_ea = parse_ea(start_raw) if start_raw is not None else None
        end_ea = parse_ea(end_raw) if end_raw is not None else None
        self.send_json(get_xrefs_to(ea, exact=exact, filter_str=filt, start_ea=start_ea, end_ea=end_ea, xref_type=xtype))
    elif action == 'xrefs-from':
        filt = params.get('filter', [None])[0]
        start_raw = params.get('start', [None])[0]
        end_raw = params.get('end', [None])[0]
        xtype = params.get('type', [None])[0]
        start_ea = parse_ea(start_raw) if start_raw is not None else None
        end_ea = parse_ea(end_raw) if end_raw is not None else None
        self.send_json(get_xrefs_from(ea, filter_str=filt, start_ea=start_ea, end_ea=end_ea, xref_type=xtype))
    elif action == 'details':
        self.send_json(get_func_details(ea))
    elif action == 'call-graph':
        depth = int(params.get('depth', [3])[0])
        self.send_json(get_call_graph(ea, depth))
    elif action == 'basic-blocks':
        self.send_json(get_basic_blocks(ea))
    elif action == 'stack-vars':
        self.send_json(get_stack_vars(ea))
    elif action == 'args':
        self.send_json(get_func_args(ea))
    elif action == 'switch':
        self.send_json(get_switch_info(ea))
    elif action == 'comment':
        self.send_json(get_comment_at(ea))
    elif action == 'ctree':
        self.send_json(get_ctree_json(ea))
    elif action == 'lvar-map':
        self.send_json(get_lvar_map(ea))
    elif action == 'microcode':
        maturity = int(params.get('maturity', [7])[0])
        self.send_json(get_microcode(ea, maturity))
    elif action == 'callers':
        self.send_json(get_callers(ea))
    elif action == 'callees':
        self.send_json(get_callees(ea))
    elif action == 'strings-used':
        self.send_json(get_strings_used(ea))
    else:
        self.send_error_json(f'Unknown action: {action}')

@get_route(r'/api/search-text/.*')
def route_do_get_22(self, match, params):
    parts = match.string.split('/', 4)
    if len(parts) == 4:
        self.send_json(search_text_in_disasm(unquote(parts[3])))
    else:
        self.send_error_json('Use /api/search-text/<text>')

@get_route(r'/api/types')
def route_do_get_23(self, match, params):
    self.send_json(get_local_types())

@get_route(r'/api/type-libraries')
def route_do_get_24(self, match, params):
    self.send_json(get_type_libraries())

@get_route(r'/api/cursor')
def route_do_get_25(self, match, params):
    self.send_json(get_cursor_pos())

@get_route(r'/api/selection')
def route_do_get_26(self, match, params):
    self.send_json(get_selection_range())

@get_route(r'/api/functions-page')
def route_do_get_27(self, match, params):
    off = int(params.get('offset', [0])[0])
    lim = int(params.get('limit', [500])[0])
    filt = params.get('filter', [None])[0]
    start_raw = params.get('start', [None])[0]
    end_raw = params.get('end', [None])[0]
    start_ea = parse_ea(start_raw) if start_raw is not None else None
    end_ea = parse_ea(end_raw) if end_raw is not None else None
    self.send_json(get_functions_paginated(off, lim, filter_str=filt, start_ea=start_ea, end_ea=end_ea))

@get_route(r'/api/disasm-range')
def route_do_get_disasm_range(self, match, params):
    start_raw = params.get('start', params.get('ea', [None]))[0]
    if start_raw is None or not start_raw.strip():
        raise ValueError("start or ea is required")
    end_raw = params.get('end', [None])[0]
    cnt_raw = params.get('count', [100])[0]
    start_ea = parse_ea(start_raw)
    end_ea = parse_ea(end_raw) if end_raw is not None else None
    self.send_json(get_disasm_range(start_ea, end_ea=end_ea, count=int(cnt_raw)))

@get_route(r'/api/dbg/breakpoints')
def route_do_get_28(self, match, params):
    self.send_json(dbg_list_bps())

@get_route(r'/api/dbg/regs')
def route_do_get_29(self, match, params):
    tid_raw = params.get('tid', [None])[0]
    tid = bounded_int(tid_raw, 'tid', 0, 2 ** 31 - 1) if tid_raw is not None else None
    inc_all = _param_bool(params, 'all', False)
    self.send_json(dbg_get_regs(tid=tid, include_all=inc_all))

@get_route(r'/api/dbg/threads')
def route_do_get_30(self, match, params):
    self.send_json(dbg_get_threads())

@get_route(r'/api/dbg/stack')
def route_do_get_31(self, match, params):
    self.send_json(dbg_get_stack())

@get_route(r'/api/dbg/memory/.*')
def route_do_get_32(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 6:
        self.send_json(dbg_read_mem(parse_ea(parts[4]), int(parts[5])))
    else:
        self.send_error_json('Use /api/dbg/memory/<ea>/<size>')

@get_route(r'/api/type/.*')
def route_do_get_33(self, match, params):
    parts = match.string.split('/', 4)
    if len(parts) == 4:
        self.send_json(get_type_by_name(unquote(parts[3])))
    else:
        self.send_error_json('Use /api/type/<name>')

@get_route(r'/api/insn/.*')
def route_do_get_34(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        self.send_json(get_instruction(parse_ea(parts[3])))
    else:
        self.send_error_json('Use /api/insn/<ea>')

@get_route(r'/api/operands/.*')
def route_do_get_35(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        self.send_json(get_operands(parse_ea(parts[3])))
    else:
        self.send_error_json('Use /api/operands/<ea>')

@get_route(r'/api/data-xrefs/.*')
def route_do_get_36(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        self.send_json(get_data_xrefs(parse_ea(parts[3])))
    else:
        self.send_error_json('Use /api/data-xrefs/<ea>')

@get_route(r'/api/code-xrefs/.*')
def route_do_get_37(self, match, params):
    parts = match.string.split('/')
    if len(parts) == 4:
        self.send_json(get_code_xrefs(parse_ea(parts[3])))
    else:
        self.send_error_json('Use /api/code-xrefs/<ea>')

@get_route(r'/api/classes')
def route_do_get_classes(self, match, params):
    filt = params.get('filter', [None])[0]
    toplevel = _param_bool(params, 'toplevel', False)
    hidden = _param_bool(params, 'hidden', False)
    self.send_json(get_classes_api(filter_pattern=filt, toplevel_only=toplevel, include_hidden=hidden))

@get_route(r'/api/class/.*')
def route_do_get_class_details(self, match, params):
    parts = match.string.split('/', 4)
    if len(parts) == 4:
        ea_raw = params.get('ea', [None])[0]
        ea_val = parse_ea(ea_raw) if ea_raw is not None else None
        render = _param_bool(params, 'render', True)
        no_bodies = _param_bool(params, 'no_bodies', False)
        self.send_json(get_class_details_api(unquote(parts[3]), ea=ea_val, render=render, no_bodies=no_bodies))
    else:
        self.send_error_json('Use /api/class/<name>')

@get_route(r'/api/decompiler/timeout')
def route_do_get_decomp_timeout(self, match, params):
    self.send_json(get_decompiler_timeout_api())

@get_route(r'/api/dbg/status')
def route_do_get_dbg_status(self, match, params):
    self.send_json(dbg_get_status())

@get_route(r'/api/dbg/processes')
def route_do_get_dbg_processes(self, match, params):
    self.send_json(dbg_list_processes())

@get_route(r'/api/dbg/modules')
def route_do_get_dbg_modules(self, match, params):
    self.send_json(dbg_get_modules())

@get_route(r'/api/dbg/memory-map')
def route_do_get_dbg_memory_map(self, match, params):
    self.send_json(dbg_get_memory_map())

@get_route(r'/api/dbg/trace')
def route_do_get_dbg_trace(self, match, params):
    count = int(params.get('count', [50])[0])
    offset = int(params.get('offset', [0])[0])
    self.send_json(dbg_get_trace_events(count=count, offset=offset))

@get_route(r'/api/dbg/exceptions')
def route_do_get_dbg_exceptions(self, match, params):
    self.send_json(dbg_get_exceptions_api())

@get_route(r'/api/dbg/events')
def route_do_get_dbg_events(self, match, params):
    limit = int(params.get('limit', [50])[0])
    etype = params.get('type', [None])[0]
    self.send_json(dbg_get_event_log(limit=limit, event_type=etype))

@get_route(r'/api/dbg/breakpoints/export')
def route_do_get_dbg_bps_export(self, match, params):
    for key in ('output', 'output_path', 'save_path'):
        if (params.get(key, [None])[0] or '').strip():
            raise ValueError('Writing files via HTTP GET is forbidden; omit output parameter or save client-side.')
    self.send_json(dbg_export_bps(output_path=None))

@get_route(r'/api/dbg/evidence')
def route_do_get_dbg_evidence(self, match, params):
    for key in ('output', 'output_path', 'save_path'):
        if (params.get(key, [None])[0] or '').strip():
            raise ValueError('Writing files via HTTP GET is forbidden; omit output parameter or save client-side.')
    ea_raw = params.get('ea', [None])[0]
    self.send_json(capture_evidence_api(ea=ea_raw, output_path=None))

@get_route(r'/api/instances')
def route_do_get_instances(self, match, params):
    self.send_json(list_instances_api())

@get_route(r'/api/schema')
def route_do_get_39(self, match, params):
    try:
        global _cached_schema
        if _cached_schema is None:
            schema_path = next(
                (path for path in _schema_candidates() if os.path.isfile(path)),
                None,
            )
            if schema_path is None:
                self.send_error_json('api_schema.json not found', 404)
                return
            with open(schema_path, 'r', encoding='utf-8') as schema_file:
                _cached_schema = json.load(schema_file)
        self.send_json(_cached_schema)
    except Exception:
        try:
            ida_kernwin.msg(f"[ph4ntom] Schema load error:\n{traceback.format_exc()}")
        except Exception:
            pass
        self.send_error_json('Failed to load API schema', 500)

# ─── v7.0.0 Routes ───────────────────────────────────────────────────────────

def _param(params, key, default=None):
    return params.get(key, [default])[0]


def _param_bool(params, key, default=False):
    raw = params.get(key, [None])[0]
    if raw is None:
        return default
    norm = raw.strip().lower()
    if norm in ('1', 'true', 'yes', 'on'):
        return True
    if norm in ('0', 'false', 'no', 'off'):
        return False
    raise ValueError(f"{key} must be a boolean query flag ('0', '1', 'false', or 'true')")


@get_route(r'/api/struct-field-xrefs')
def route_do_get_struct_field_xrefs(self, match, params):
    self.send_json(get_struct_field_xrefs(
        _param(params, 'struct', ''), _param(params, 'field', ''),
        limit=_param(params, 'limit', '200'), offset=_param(params, 'offset', '0'),
    ))


@get_route(r'/api/search-insn')
def route_do_get_search_insn(self, match, params):
    start_raw = _param(params, 'start')
    end_raw = _param(params, 'end')
    self.send_json(search_instructions(
        _param(params, 'pattern', ''),
        start_ea=parse_ea(start_raw) if start_raw else None,
        end_ea=parse_ea(end_raw) if end_raw else None,
        limit=_param(params, 'limit', '200'),
        offset=_param(params, 'offset', '0'),
        regex=_param_bool(params, 'regex'),
        time_budget=_param(params, 'budget', '10'),
    ))


@get_route(r'/api/cache')
def route_do_get_cache(self, match, params):
    self.send_json(get_cache_stats())


@get_route(r'/api/session')
def route_do_get_session(self, match, params):
    self.send_json(session_info_api())


@post_route(r'/api/patch-asm')
def route_do_post_patch_asm(self, match, data):
    self.send_json(patch_asm_api(
        _require_ea(data), data.get('assembly', ''),
        nop_pad=_field_bool(data, 'nop_pad', False), dry_run=_field_bool(data, 'dry_run', False),
    ))


@post_route(r'/api/batch-query')
def route_do_post_batch_query(self, match, data):
    self.send_json(batch_query(data.get('operations'), max_response_bytes=data.get('max_response_bytes', 262144)))


@post_route(r'/api/cache/clear')
def route_do_post_cache_clear(self, match, data):
    self.send_json(clear_cache_api())


@post_route(r'/api/session/close')
def route_do_post_session_close(self, match, data):
    self.send_json(close_session_api(save=_field_bool(data, 'save', True)))


@post_route(r'/api/batch')
def route_do_post_0(self, match, data):
    mutations = data.get('mutations', [])
    if not mutations:
        self.send_error_json('No mutations provided')
        return
    self.send_json(execute_batch(mutations, dry_run=data.get("dry_run", False), mode=data.get("mode", "rollback")))

@post_route(r'/api/function/.*')
def route_do_post_1(self, match, data):
    parts = match.string.split('/')
    if len(parts) != 5:
        self.send_error_json('Invalid path')
        return
    ea = parse_ea(parts[3])
    action = parts[4]
    if action == 'rename':
        name = data.get('name')
        if not name:
            self.send_error_json("Missing 'name' field")
            return
        self.send_json(rename_function(ea, name))
    elif action == 'comment':
        if 'comment' not in data or data['comment'] is None:
            raise ValueError("comment is required")
        self.send_json(set_function_comment(ea, data['comment'], repeatable=_field_bool(data, 'repeatable', True)))
    elif action == 'lvar-rename':
        old = data.get('old')
        new = data.get('new')
        if not old or not new:
            self.send_error_json("Missing 'old' and/or 'new' fields")
            return
        self.send_json(rename_local_var(ea, old, new))
    elif action == 'set-type':
        type_str = data.get('type')
        if not type_str:
            self.send_error_json("Missing 'type' field")
            return
        self.send_json(set_func_type(ea, type_str))
    elif action == 'lvar-set-type':
        self.send_json(set_lvar_type_api(ea, data.get('var', ''), data.get('type', '')))
    elif action == 'lvar-comment':
        if 'comment' not in data or data['comment'] is None:
            raise ValueError("comment is required")
        self.send_json(set_lvar_comment_api(ea, data.get('var', ''), data['comment']))
    else:
        self.send_error_json(f'Unknown POST action: {action}')

@post_route(r'/api/struct/create')
def route_do_post_2(self, match, data):
    definition = data.get('definition')
    if not definition:
        self.send_error_json("Missing 'definition' field")
        return
    self.send_json(create_struct(definition, replace=_field_bool(data, 'replace', False)))

@post_route(r'/api/struct/add-member')
def route_do_post_3(self, match, data):
    sn = data.get('struct')
    mn = data.get('member')
    off = data.get('offset', -1)
    sz = data.get('size', 4)
    tp = data.get('type')
    self.send_json(add_struct_member_api(sn, mn, off, sz, tp))

@post_route(r'/api/enum/create')
def route_do_post_4(self, match, data):
    name = data.get('name')
    if not name:
        self.send_error_json("Missing 'name' field")
        return
    self.send_json(create_enum_api(name, data.get('width', 4)))

@post_route(r'/api/enum/add-member')
def route_do_post_5(self, match, data):
    en = data.get('enum')
    mn = data.get('member')
    if 'value' not in data or data['value'] is None:
        raise ValueError("value is required")
    self.send_json(add_enum_member_api(en, mn, data['value']))

@post_route(r'/api/save')
def route_do_post_6(self, match, data):
    self.send_json(save_database())

@post_route(r'/api/make-func')
def route_do_post_7(self, match, data):
    self.send_json(make_function(_require_ea(data)))

@post_route(r'/api/delete-func')
def route_do_post_8(self, match, data):
    self.send_json(delete_function(_require_ea(data)))

@post_route(r'/api/set-color')
def route_do_post_9(self, match, data):
    ea = _require_ea(data)
    raw_color = _require_field(data, 'color')
    if isinstance(raw_color, str):
        if '\x00' in raw_color:
            raise ValueError("color must not contain NUL bytes")
        s_col = raw_color.strip()
        color = int(s_col, 0) if s_col.lower().startswith('0x') else int(s_col, 16)
    else:
        color = raw_color
    self.send_json(set_color(ea, color))

@post_route(r'/api/decompile-batch')
def route_do_post_10(self, match, data):
    raw_addresses = data.get('addresses', [])
    if not isinstance(raw_addresses, list) or len(raw_addresses) > 256:
        raise ValueError("addresses must be a JSON array of at most 256 items")
    ea_list = [parse_ea(e) for e in raw_addresses]
    out_path = data['output_path'] if 'output_path' in data else data.get('output')
    fmt = data.get('format', 'json')
    self.send_json(decompile_batch(ea_list, output_path=out_path, fmt=fmt))

@post_route(r'/api/vtable/create-struct')
def route_do_post_vtable_create_struct(self, match, data):
    ea = _require_ea(data)
    self.send_json(create_vtable_struct_api(ea, name=data.get('name'), max_entries=data.get('max_entries', 64)))

@post_route(r'/api/patch-bytes')
def route_do_post_11(self, match, data):
    ea = _require_ea(data)
    self.send_json(patch_bytes_at(ea, data.get('bytes', '')))

@post_route(r'/api/make-code')
def route_do_post_12(self, match, data):
    ea = _require_ea(data)
    self.send_json(make_code_at(ea, data.get('size', 0)))

@post_route(r'/api/make-data')
def route_do_post_13(self, match, data):
    ea = _require_ea(data)
    self.send_json(make_data_at(ea, data.get('size', 4)))

@post_route(r'/api/undefine')
def route_do_post_14(self, match, data):
    ea = _require_ea(data)
    self.send_json(undefine_range(ea, data.get('size', 1)))

@post_route(r'/api/set-name')
def route_do_post_15(self, match, data):
    ea = _require_ea(data)
    if 'name' not in data:
        raise ValueError("name is required")
    self.send_json(set_name_at(ea, data['name']))

@post_route(r'/api/apply-struct')
def route_do_post_16(self, match, data):
    ea = _require_ea(data)
    self.send_json(apply_struct_at(ea, data.get('struct', '')))

@post_route(r'/api/delete-struct')
def route_do_post_17(self, match, data):
    self.send_json(delete_struct_api(data.get('name', '')))

@post_route(r'/api/delete-enum')
def route_do_post_18(self, match, data):
    self.send_json(delete_enum_api(data.get('name', '')))

@post_route(r'/api/add-bookmark')
def route_do_post_19(self, match, data):
    ea = _require_ea(data)
    self.send_json(add_bookmark_api(ea, data.get('description', ''), data.get('slot', -1)))

@post_route(r'/api/delete-bookmark')
def route_do_post_20(self, match, data):
    self.send_json(delete_bookmark_api(_require_field(data, 'slot')))

@post_route(r'/api/import-header')
def route_do_post_21(self, match, data):
    self.send_json(import_c_header(data.get('path', '')))

@post_route(r'/api/reanalyze')
def route_do_post_22(self, match, data):
    s_raw = data.get('start') if 'start' in data else data.get('start_ea')
    e_raw = data.get('end') if 'end' in data else data.get('end_ea')
    if s_raw in (None, '') or e_raw in (None, ''):
        raise ValueError("Both 'start' and 'end' addresses are required")
    s = parse_ea(s_raw)
    e = parse_ea(e_raw)
    self.send_json(reanalyze_range(s, e))

@post_route(r'/api/exec')
def route_do_post_23(self, match, data):
    if not ALLOW_SCRIPT_EXECUTION:
        self.send_error_json(
            "Dynamic IDAPython execution is disabled. Set IDA_BRIDGE_ALLOW_EXEC=1 before starting IDA to enable it.",
            403,
        )
        return
    script = data.get('script', '')
    if not isinstance(script, str) or not script.strip():
        self.send_error_json("Missing non-empty 'script' field")
        return
    self.send_json(execute_dynamic_python(script))

@post_route(r'/api/address/.*')
def route_do_post_24(self, match, data):
    parts = match.string.split('/')
    if len(parts) != 5:
        self.send_error_json('Invalid path')
        return
    ea = parse_ea(parts[3])
    action = parts[4]
    if action == 'comment':
        if 'comment' not in data or data['comment'] is None:
            raise ValueError("comment is required")
        self.send_json(set_address_comment(ea, data['comment'], repeatable=_field_bool(data, 'repeatable', False)))
    else:
        self.send_error_json(f'Unknown action: {action}')

@post_route(r'/api/type/create')
def route_do_post_25(self, match, data):
    self.send_json(create_type_from_c(data.get('definition', '')))

@post_route(r'/api/type/delete')
def route_do_post_26(self, match, data):
    self.send_json(delete_local_type(data.get('name', '')))

@post_route(r'/api/type-library/load')
def route_do_post_27(self, match, data):
    self.send_json(load_til_api(data.get('name', '')))

@post_route(r'/api/segment/create')
def route_do_post_28(self, match, data):
    s_raw = data.get('start') if 'start' in data else data.get('start_ea')
    e_raw = data.get('end') if 'end' in data else data.get('end_ea')
    if s_raw in (None, '') or e_raw in (None, ''):
        raise ValueError("Both 'start' and 'end' addresses are required")
    self.send_json(create_segment_api(parse_ea(s_raw), parse_ea(e_raw), data.get('name', 'seg'), data.get('class', 'DATA'), data.get('bitness', 2)))

@post_route(r'/api/segment/delete')
def route_do_post_29(self, match, data):
    self.send_json(delete_segment_api(_require_ea(data)))

@post_route(r'/api/segment/set-attrs')
def route_do_post_30(self, match, data):
    self.send_json(set_segment_attrs_api(_require_ea(data), data))

@post_route(r'/api/undo')
def route_do_post_31(self, match, data):
    self.send_json(undo_action())

@post_route(r'/api/redo')
def route_do_post_32(self, match, data):
    self.send_json(redo_action())

@post_route(r'/api/navigate')
def route_do_post_33(self, match, data):
    self.send_json(navigate_to(_require_ea(data)))

@post_route(r'/api/dbg/start')
def route_do_post_34(self, match, data):
    self.send_json(dbg_start_process(data.get('path'), data.get('args', ''), data.get('sdir')))

@post_route(r'/api/dbg/attach')
def route_do_post_35(self, match, data):
    self.send_json(dbg_attach_process(data.get('pid')))

@post_route(r'/api/dbg/detach')
def route_do_post_36(self, match, data):
    self.send_json(dbg_detach())

@post_route(r'/api/dbg/breakpoint')
def route_do_post_37(self, match, data):
    target_ea = _require_ea(data)
    delete_flag = _field_bool(data, 'delete', False)
    raw_action = data.get('action')
    if raw_action is not None and (not isinstance(raw_action, str) or len(raw_action) > 64 or '\x00' in raw_action):
        raise ValueError("action must be a string without NUL bytes")
    raw_mode = data.get('mode', 'exec')
    if raw_mode is not None and (not isinstance(raw_mode, str) or len(raw_mode) > 64 or '\x00' in raw_mode):
        raise ValueError("mode must be a string without NUL bytes")
    act = (raw_action or '').strip().lower()
    mode_val = (raw_mode or 'exec').strip().lower()
    if delete_flag or act == 'delete' or mode_val == 'delete':
        self.send_json(dbg_del_bp(target_ea))
        return
    if act in ('disable', 'enable'):
        self.send_json(dbg_toggle_bp(target_ea, enable=(act == 'enable')))
        return
    if act and act not in _VALID_BP_ACTIONS:
        raise ValueError("action must be 'stop', 'log_and_continue', 'enable', 'disable', or 'delete'")
    self.send_json(dbg_set_bp(
        target_ea,
        hardware=_field_bool(data, 'hardware', False),
        mode=raw_mode,
        size=1 if 'size' not in data else data['size'],
        condition='' if 'condition' not in data else data['condition'],
        elang='Python' if 'elang' not in data else data['elang'],
        pass_count=0 if 'pass_count' not in data else data['pass_count'],
        trace_only=_field_bool(data, 'trace_only', False),
        enabled=_field_bool(data, 'enabled', True),
        tid=data.get('tid'),
        action=raw_action,
        auto_continue=_field_bool(data, 'auto_continue', False),
        log_regs=data.get('log_regs'),
    ))

@post_route(r'/api/dbg/del-breakpoint')
def route_do_post_38(self, match, data):
    self.send_json(dbg_del_bp(_require_ea(data)))

@post_route(r'/api/dbg/step-into')
def route_do_post_39(self, match, data):
    self.send_json(dbg_step_into_api(wait=_field_bool(data, 'wait', False), timeout=5 if 'timeout' not in data else data['timeout']))

@post_route(r'/api/dbg/step-over')
def route_do_post_40(self, match, data):
    self.send_json(dbg_step_over_api(wait=_field_bool(data, 'wait', False), timeout=5 if 'timeout' not in data else data['timeout']))

@post_route(r'/api/dbg/continue')
def route_do_post_41(self, match, data):
    self.send_json(dbg_continue_api(wait=_field_bool(data, 'wait', False), timeout=5 if 'timeout' not in data else data['timeout']))

@post_route(r'/api/dbg/pause')
def route_do_post_42(self, match, data):
    self.send_json(dbg_pause_api())

@post_route(r'/api/dbg/write-memory')
def route_do_post_43(self, match, data):
    self.send_json(dbg_write_mem(_require_ea(data), data.get('bytes', '')))

@post_route(r'/api/decompiler/timeout')
def route_do_post_decomp_timeout(self, match, data):
    has_sec = 'seconds' in data and data['seconds'] is not None
    has_ms = 'timeout_ms' in data and data['timeout_ms'] is not None
    if not has_sec and not has_ms:
        raise ValueError("seconds or timeout_ms is required")
    if has_ms and not has_sec:
        self.send_json(set_decompiler_timeout_api(timeout_ms=data.get('timeout_ms')))
    else:
        self.send_json(set_decompiler_timeout_api(seconds=data.get('seconds')))

@post_route(r'/api/dbg/load')
def route_do_post_dbg_load(self, match, data):
    self.send_json(dbg_load_backend(
        data.get('name', ''),
        use_remote=_field_bool(data, 'remote', False),
        hostname=data.get('host', ''),
        port=data.get('port', 0),
        password=data.get('password', ''),
    ))

@post_route(r'/api/dbg/exit')
def route_do_post_dbg_exit(self, match, data):
    self.send_json(dbg_exit_process())

@post_route(r'/api/dbg/step-out')
def route_do_post_dbg_step_out(self, match, data):
    self.send_json(dbg_step_out_api(wait=_field_bool(data, 'wait', False), timeout=5 if 'timeout' not in data else data['timeout']))

@post_route(r'/api/dbg/run-to')
def route_do_post_dbg_run_to(self, match, data):
    self.send_json(dbg_run_to_api(
        _require_ea(data),
        pid=-1 if 'pid' not in data else data['pid'],
        tid=0 if 'tid' not in data else data['tid'],
        wait=_field_bool(data, 'wait', False),
        timeout=5 if 'timeout' not in data else data['timeout'],
    ))

@post_route(r'/api/dbg/wait')
def route_do_post_dbg_wait(self, match, data):
    self.send_json(dbg_wait_event(
        timeout=5 if 'timeout' not in data else data['timeout'],
        resume=_field_bool(data, 'resume', False),
        wait_for_suspend=_field_bool(data, 'wait_for_suspend', True),
        silent=_field_bool(data, 'silent', True),
        wfne=data.get('wfne'),
    ))

@post_route(r'/api/dbg/set-reg')
def route_do_post_dbg_set_reg(self, match, data):
    if 'reg' in data:
        reg_name = data['reg']
    elif 'name' in data:
        reg_name = data['name']
    else:
        raise ValueError("reg is required")
    val = _require_field(data, 'value')
    self.send_json(dbg_set_reg(reg_name, val, tid=data.get('tid')))

@post_route(r'/api/dbg/watchpoint')
def route_do_post_dbg_watchpoint(self, match, data):
    wp_mode = data.get('mode', 'rw')
    if not isinstance(wp_mode, str) or wp_mode.strip().lower() not in ('write', 'w', 'read', 'r', 'rw', 'rdwr', 'readwrite'):
        raise ValueError("Watchpoint mode must be 'r', 'w', or 'rw'")
    self.send_json(dbg_set_bp(
        _require_ea(data),
        hardware=True,
        mode=wp_mode,
        size=4 if 'size' not in data else data['size'],
        condition='' if 'condition' not in data else data['condition'],
        elang='Python' if 'elang' not in data else data['elang'],
        pass_count=0 if 'pass_count' not in data else data['pass_count'],
        trace_only=_field_bool(data, 'trace_only', False),
        enabled=_field_bool(data, 'enabled', True),
        tid=data.get('tid'),
        action=data.get('action'),
        auto_continue=_field_bool(data, 'auto_continue', False),
        log_regs=data.get('log_regs'),
    ))

@post_route(r'/api/dbg/toggle-breakpoint')
def route_do_post_dbg_toggle_bp(self, match, data):
    target_ea = _require_ea(data)
    if 'enable' in data:
        en = _req_bool(data['enable'], 'enable')
    else:
        en = _field_bool(data, 'enabled', True)
    self.send_json(dbg_toggle_bp(target_ea, enable=en))

@post_route(r'/api/dbg/update-breakpoint')
def route_do_post_dbg_update_bp(self, match, data):
    self.send_json(dbg_update_bp(
        _require_ea(data),
        condition=data.get('condition'),
        elang=data.get('elang'),
        pass_count=data.get('pass_count'),
        trace_only=data.get('trace_only'),
        enabled=data.get('enabled'),
        mode=data.get('mode'),
        size=data.get('size'),
        tid=data.get('tid'),
        action=data.get('action'),
        auto_continue=data.get('auto_continue'),
        log_regs=data.get('log_regs'),
    ))

@post_route(r'/api/dbg/breakpoints/export')
def route_do_post_dbg_bps_export(self, match, data):
    out_p = data['output_path'] if 'output_path' in data else (data['save_path'] if 'save_path' in data else data.get('output'))
    if out_p is not None and not isinstance(out_p, str):
        raise ValueError("output_path must be a string")
    self.send_json(dbg_export_bps(output_path=out_p))

@post_route(r'/api/dbg/breakpoints/import')
def route_do_post_dbg_bps_import(self, match, data):
    in_p = data['input_path'] if 'input_path' in data else (data['load_path'] if 'load_path' in data else data.get('path'))
    self.send_json(dbg_import_bps(
        breakpoints=data.get('breakpoints', []),
        input_path=in_p,
        clear_existing=_field_bool(data, 'clear_existing', False),
    ))

@post_route(r'/api/dbg/evidence')
def route_do_post_dbg_evidence(self, match, data):
    out_p = data['output_path'] if 'output_path' in data else (data['save_path'] if 'save_path' in data else data.get('output'))
    self.send_json(capture_evidence_api(
        ea=data.get('ea'),
        memory_ranges=data.get('memory_ranges'),
        output_path=out_p,
        stack_bytes=128 if 'stack_bytes' not in data else data['stack_bytes'],
        notes=data.get('notes'),
        include_stack=_field_bool(data, 'include_stack', True),
        include_modules=_field_bool(data, 'include_modules', True),
        include_breakpoints=_field_bool(data, 'include_breakpoints', True),
    ))

@post_route(r'/api/dbg/refresh-memory')
def route_do_post_dbg_refresh_mem(self, match, data):
    self.send_json(dbg_refresh_memory_api())

@post_route(r'/api/dbg/search-memory')
def route_do_post_dbg_search_mem(self, match, data):
    start_raw = data.get('start')
    end_raw = data.get('end')
    self.send_json(dbg_search_memory_api(
        data.get('pattern', ''),
        start_ea=parse_ea(start_raw) if start_raw is not None else None,
        end_ea=parse_ea(end_raw) if end_raw is not None else None,
        max_results=100 if 'max_results' not in data else data['max_results'],
    ))

@post_route(r'/api/dbg/thread-action')
def route_do_post_dbg_thread_action(self, match, data):
    self.send_json(dbg_thread_control(_require_field(data, 'tid'), data.get('action', 'select')))

@post_route(r'/api/dbg/trace/configure')
def route_do_post_dbg_trace_config(self, match, data):
    self.send_json(dbg_configure_trace_api(
        mode=data.get('mode'),
        enabled=_field_bool(data, 'enabled', True),
        trace_size=data.get('trace_size'),
        options=data.get('options'),
        insn=data.get('insn'),
        func=data.get('func'),
        bblk=data.get('bblk'),
        step=data.get('step'),
        buf_size=data.get('buf_size'),
    ))

@post_route(r'/api/dbg/trace/clear')
def route_do_post_dbg_trace_clear(self, match, data):
    self.send_json(dbg_clear_trace_api())

@post_route(r'/api/dbg/exceptions')
def route_do_post_dbg_exceptions(self, match, data):
    code_val = _require_field(data, 'code')
    self.send_json(dbg_configure_exception_api(
        code_val,
        name=data.get('name'),
        desc=data.get('desc'),
        Break=data.get('break'),
        handle=data.get('handle'),
        msg=data.get('msg'),
        silent=data.get('silent'),
        save_to_idb=_field_bool(data, 'save', True),
    ))

@post_route(r'/api/dbg/events/clear')
def route_do_post_dbg_events_clear(self, match, data):
    self.send_json(dbg_clear_event_log())

@post_route(r'/api/dbg/cmd')
def route_do_post_dbg_cmd(self, match, data):
    if not ALLOW_SCRIPT_EXECUTION:
        self.send_error_json(
            "Debugger backend command execution requires IDA_BRIDGE_ALLOW_EXEC=1 before starting IDA.",
            403,
        )
        return
    self.send_json(dbg_send_cmd_api(data.get('cmd', '')))

@post_route(r'/api/dbg/appcall')
def route_do_post_dbg_appcall(self, match, data):
    if not ALLOW_SCRIPT_EXECUTION:
        self.send_error_json(
            "Appcall execution in target process requires IDA_BRIDGE_ALLOW_EXEC=1 before starting IDA.",
            403,
        )
        return
    self.send_json(dbg_appcall_api(
        _require_ea(data),
        proto=data.get('proto', ''),
        args=data.get('args', []),
        tid=data.get('tid'),
    ))

@get_route(r'/api/events')
def route_events(self, match, params):
    subscriber = _subscribe_events()
    try:
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Connection', 'keep-alive')
        origin = self.headers.get('Origin', '')
        if self._is_local_origin(origin):
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
        self.end_headers()
        self.wfile.write(b': connected\n\n')
        self.wfile.flush()
        while not self.server.stopping.is_set():
            try:
                event = subscriber.get(timeout=1.0)
                payload = f"data: {json.dumps(event)}\n\n".encode('utf-8')
            except queue.Empty:
                payload = b': ping\n\n'
            self.wfile.write(payload)
            self.wfile.flush()
    except OSError:
        pass
    finally:
        _unsubscribe_events(subscriber)


class BridgeHandler(BaseHTTPRequestHandler):
    """Bounded authenticated HTTP transport; no IDA work in request logging."""

    server_version = "ph4ntomIDABridge/" + BRIDGE_VERSION

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT)

    def log_message(self, format, *args):
        # BaseHTTPRequestHandler logs from worker threads. Calling execute_sync
        # here can deadlock discovery or shutdown while the UI thread is busy.
        pass

    def send_json(self, data, status=200):
        payload = json.dumps(data, ensure_ascii=False, allow_nan=False).encode('utf-8')
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.send_header('X-Content-Type-Options', 'nosniff')
            origin = self.headers.get('Origin', '')
            if self._is_local_origin(origin):
                self.send_header('Access-Control-Allow-Origin', origin)
                self.send_header('Vary', 'Origin')
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            pass

    def send_error_json(self, message, status=400):
        self.send_json({'success': False, 'error': message}, status)

    @staticmethod
    def _is_local_origin(origin):
        try:
            parsed = urlparse(origin)
            return (parsed.scheme in ('http', 'https') and parsed.hostname in ('127.0.0.1', 'localhost', '::1')
                    and not (parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment)
                    and (parsed.port is None or 1 <= parsed.port <= 65535))
        except ValueError:
            return False

    def _check_host(self):
        hosts = self.headers.get_all('Host', [])
        allowed = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
        if len(hosts) != 1 or hosts[0] not in allowed:
            if self.command == 'POST':
                self._drain_declared_body(max_bytes=MAX_BODY_SIZE, timeout=0.5)
            self.send_error_json('Invalid Host header', 403)
            return False
        origins = self.headers.get_all('Origin', [])
        if len(origins) > 1 or (origins and not self._is_local_origin(origins[0])):
            if self.command == 'POST':
                self._drain_declared_body(max_bytes=MAX_BODY_SIZE, timeout=0.5)
            self.send_error_json('Origin is not allowed', 403)
            return False
        if (not self.path.startswith('/api/') or self.path.startswith('//')
                or '\x00' in self.path or '\x00' in unquote(self.path)):
            if self.command == 'POST':
                self._drain_declared_body(max_bytes=MAX_BODY_SIZE, timeout=0.5)
            self.send_error_json('Invalid API request target', 400)
            return False
        return True

    def _check_auth(self):
        self._authenticated = False
        auth = self.headers.get_all('Authorization', [])
        if len(auth) > 1:
            if self.command == 'POST':
                self._drain_declared_body(max_bytes=MAX_BODY_SIZE, timeout=0.5)
            self.send_error_json('Ambiguous Authorization header', 401)
            return False
        if not AUTH_ENABLED:
            self._authenticated = True
            return True
        expected = f'Bearer {self.server.auth_token}'.encode('ascii')
        if auth and secrets.compare_digest(auth[0].encode('utf-8', 'surrogateescape'), expected):
            self._authenticated = True
            return True
        if self.command == 'GET' and urlparse(self.path).path.rstrip('/') in ('/api/ping', '/api/schema'):
            return True
        if self.command == 'POST':
            self._drain_declared_body(max_bytes=MAX_BODY_SIZE, timeout=0.5)
        self.send_error_json('Unauthorized. Supply the session bearer token.', 401)
        return False

    def do_OPTIONS(self):
        if not self._check_host():
            return
        origin = self.headers.get('Origin', '')
        if not self._is_local_origin(origin):
            self.send_error_json('Origin is required', 403)
            return
        self.send_response(204)
        self.send_header('Access-Control-Allow-Origin', origin)
        self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Vary', 'Origin')
        self.end_headers()

    def _dispatch(self, routes, path, data):
        if self.server.stopping.is_set():
            self.send_error_json('Bridge is stopping', 503)
            return
        for pattern, handler in routes:
            match = pattern.fullmatch(path)
            if match:
                try:
                    handler(self, match, data)
                except PermissionError as exc:
                    self.send_error_json(str(exc), 403)
                except (ValueError, TypeError, KeyError, OverflowError) as exc:
                    self.send_error_json(str(exc), 400)
                except Exception as exc:
                    try:
                        ida_kernwin.msg(f"[ph4ntom] Unhandled route error on {path}:\n{traceback.format_exc()}")
                    except Exception:
                        pass
                    msg = str(exc)
                    if isinstance(exc, RuntimeError) and (
                        msg == "IDA rejected main-thread execution"
                        or msg.startswith("Internal server error (")
                    ):
                        safe_msg = msg
                    else:
                        safe_msg = f"Internal server error ({type(exc).__name__})"
                    self.send_error_json(safe_msg, 500)
                return
        self.send_error_json('Unknown API endpoint: ' + path, 404)

    def do_GET(self):
        if not self._check_host() or not self._check_auth():
            return
        parsed = urlparse(self.path)
        try:
            params = parse_qs(parsed.query, max_num_fields=64)
        except ValueError:
            self.send_error_json('Too many query parameters')
            return
        if any(len(values) != 1 for values in params.values()):
            self.send_error_json('Duplicate query parameter')
            return
        clean_path = parsed.path.rstrip('/')
        # Only authenticated requests extend a managed session's idle TTL, and
        # long-lived SSE subscribers count once but never pin it open forever.
        tracked = self._authenticated and clean_path != '/api/events'
        if tracked:
            _note_request_begin()
        elif self._authenticated:
            _touch_activity()
        try:
            self._dispatch(GET_ROUTES, clean_path, params)
        finally:
            if tracked:
                _note_request_end()

    _READ_ONLY_SAFE_POST_ROUTES = frozenset({
        '/api/decompile-batch',
        '/api/dbg/search-memory',
        '/api/dbg/evidence',
        '/api/batch-query',
        '/api/cache/clear',
        '/api/session/close',
    })

    def do_POST(self):
        if not self._check_host() or not self._check_auth():
            return
        clean_path = urlparse(self.path).path.rstrip('/')
        if READ_ONLY and clean_path not in self._READ_ONLY_SAFE_POST_ROUTES:
            self._drain_declared_body()
            self.send_error_json('Bridge is configured read-only', 403)
            return
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or self.headers.get_all('Transfer-Encoding'):
            self.send_error_json('One Content-Length and no Transfer-Encoding are required')
            self._graceful_close_after_early_error()
            return
        try:
            content_length = int(lengths[0])
        except ValueError:
            self.send_error_json('Invalid Content-Length')
            self._graceful_close_after_early_error()
            return
        if not 0 <= content_length <= MAX_BODY_SIZE:
            self.send_error_json('Request body size is outside the allowed range', 413 if content_length > MAX_BODY_SIZE else 400)
            self._graceful_close_after_early_error()
            return
        content_types = self.headers.get_all('Content-Type', [])
        if len(content_types) != 1 or content_types[0].split(';', 1)[0].strip().lower() != 'application/json':
            # Consume the (already size-bounded) body so Windows does not reset
            # the connection before the client reads the 415 response.
            try:
                self.rfile.read(content_length)
            except (OSError, ValueError):
                pass
            self.send_error_json('Content-Type must be application/json', 415)
            return
        try:
            body = self.rfile.read(content_length)
            if len(body) != content_length:
                raise ValueError('Incomplete body')
            data = json.loads(body.decode('utf-8') or '{}', object_pairs_hook=_strict_object, parse_constant=_invalid_constant)
            if not isinstance(data, dict):
                raise ValueError('JSON body must be an object')
        except (ValueError, UnicodeError, RecursionError):
            self.send_error_json('Invalid JSON object body')
            return
        except (TimeoutError, socket.timeout):
            self.send_error_json('Request body timed out', 408)
            return
        _note_request_begin()
        try:
            self._dispatch(POST_ROUTES, clean_path, data)
        finally:
            _note_request_end()

    def _drain_declared_body(self, max_bytes=MAX_BODY_SIZE, timeout=0.5):
        """Read a bounded declared body before an early error so Windows does not reset the socket."""
        prev_timeout = None
        try:
            lengths = self.headers.get_all('Content-Length', [])
            if len(lengths) == 1 and not self.headers.get_all('Transfer-Encoding'):
                length = int(lengths[0])
                if 0 < length <= max_bytes:
                    deadline = _time.monotonic() + (timeout or 0.5)
                    if timeout is not None:
                        prev_timeout = self.connection.gettimeout()
                        self.connection.settimeout(min(timeout, 0.25))
                    remaining = length
                    while remaining > 0 and _time.monotonic() < deadline:
                        chunk = self.rfile.read(min(65536, remaining))
                        if not chunk:
                            break
                        remaining -= len(chunk)
        except (OSError, ValueError):
            pass
        finally:
            if prev_timeout is not None:
                try:
                    self.connection.settimeout(prev_timeout)
                except OSError:
                    pass

    def _graceful_close_after_early_error(self, max_bytes=MAX_BODY_SIZE, timeout=0.25):
        """Flush error response, half-close write side, and drain buffered stream bytes to prevent Winsock TCP RST."""
        prev_timeout = None
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            prev_timeout = self.connection.gettimeout()
            self.connection.settimeout(0.05)
            deadline = _time.monotonic() + timeout
            drained = 0
            while drained < max_bytes and _time.monotonic() < deadline:
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                drained += len(chunk)
        except OSError:
            pass
        finally:
            if prev_timeout is not None:
                try:
                    self.connection.settimeout(prev_timeout)
                except OSError:
                    pass


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON field')
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError('Non-finite JSON number')


class BridgeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, handler):
        global AUTH_TOKEN, _token_path
        if address[0] != HOST:
            raise ValueError('Bridge must bind to 127.0.0.1')
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.stopping = threading.Event()
        # Bind first. A second instance that cannot bind must not invalidate
        # the first instance's working credentials.
        super().__init__(address, handler)
        try:
            self.auth_token = secrets.token_hex(32)
            self.token_path = _write_secure_token(self.auth_token, port=self.server_port)
            AUTH_TOKEN, _token_path = self.auth_token, self.token_path
        except Exception:
            self.server_close()
            raise

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def shutdown(self):
        self.stopping.set()
        super().shutdown()


_server = None
_thread = None
_hooks_active = False


def _instances_registry_path():
    configured = os.environ.get("IDA_BRIDGE_INSTANCES_FILE")
    if configured and configured.strip():
        return os.path.abspath(os.path.expanduser(configured.strip()))
    return os.path.join(os.path.expanduser("~"), ".ph4ntom_ida_instances.json")


def _is_pid_alive(pid):
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == 'nt':
        try:
            import ctypes
            from ctypes import wintypes

            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
            kernel.OpenProcess.restype = wintypes.HANDLE
            kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
            kernel.GetExitCodeProcess.restype = wintypes.BOOL
            kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
            handle = kernel.OpenProcess(0x1000, False, pid)
            if not handle:
                return ctypes.get_last_error() == 5
            try:
                exit_code = wintypes.DWORD(0)
                if not kernel.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return True
                return exit_code.value == 259
            finally:
                kernel.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _prune_dead_instances(raw_entries):
    cleaned = {}
    if not isinstance(raw_entries, dict):
        return cleaned
    for key, item in raw_entries.items():
        if not isinstance(item, dict):
            continue
        pid = item.get("pid")
        if pid is not None and not _is_pid_alive(pid):
            continue
        cleaned[str(key)] = item
    return cleaned


def _register_instance(host, port, token_path):
    try:
        reg_path = _instances_registry_path()
        entries = {}
        if os.path.isfile(reg_path):
            try:
                with open(reg_path, "r", encoding="utf-8") as fh:
                    entries = json.load(fh) or {}
            except Exception:
                entries = {}
        entries = _prune_dead_instances(entries)
        info = get_info()
        entries[str(port)] = {
            "port": int(port),
            "url": f"http://{host}:{port}",
            "pid": os.getpid(),
            "filename": info.get("filename"),
            "filepath": info.get("filepath"),
            "token_path": token_path,
            "version": BRIDGE_VERSION,
            "ida_version": IDA_VERSION,
            "started_at": round(_time.time(), 3),
            "idb_path": info.get("idb_path"),
            "managed": MANAGED_SESSION,
            "headless": HEADLESS_SESSION,
            "session_mode": SESSION_MODE,
            "idle_timeout_sec": IDLE_TIMEOUT_SEC,
        }
        payload_bytes = json.dumps(entries, indent=2, ensure_ascii=False).encode("utf-8")
        _write_private_file_atomic(reg_path, payload_bytes)
    except Exception:
        pass


def _unregister_instance(port):
    try:
        reg_path = _instances_registry_path()
        if not os.path.isfile(reg_path):
            return
        with open(reg_path, "r", encoding="utf-8") as fh:
            entries = json.load(fh) or {}
        entries = _prune_dead_instances(entries)
        entries.pop(str(port), None)
        payload_bytes = json.dumps(entries, indent=2, ensure_ascii=False).encode("utf-8")
        _write_private_file_atomic(reg_path, payload_bytes)
    except Exception:
        pass


def list_instances_api():
    """Return all registered active IDA Bridge instances (e.g. networksystem.dll on 13370, tier0.dll on 13371)."""
    reg_path = _instances_registry_path()
    instances = []
    if os.path.isfile(reg_path):
        try:
            with open(reg_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh) or {}
            pruned = _prune_dead_instances(raw)
            if pruned != raw and not READ_ONLY:
                try:
                    _write_private_file_atomic(reg_path, json.dumps(pruned, indent=2, ensure_ascii=False).encode("utf-8"))
                except Exception:
                    pass
            for _, item in sorted(pruned.items(), key=lambda kv: int(kv[0]) if (str(kv[0]).isascii() and str(kv[0]).isdigit()) else 0):
                instances.append(item)
        except Exception:
            pass
    cur_port = _server.server_port if _server is not None else PORT
    if not any(i.get("port") == cur_port for i in instances):
        info = get_info()
        instances.append({
            "port": cur_port,
            "url": f"http://{HOST}:{cur_port}",
            "pid": os.getpid(),
            "filename": info.get("filename"),
            "filepath": info.get("filepath"),
            "token_path": _token_path,
            "version": BRIDGE_VERSION,
            "ida_version": IDA_VERSION,
        })
    return {"instances": instances, "current_port": cur_port, "count": len(instances)}


def _hook_events():
    global _hooks_active, _CACHE_DISABLED
    if _hooks_active:
        return
    ui_hooks.hook()
    try:
        if dbg_hooks:
            dbg_hooks.hook()
    except Exception:
        ui_hooks.unhook()
        raise
    try:
        if idb_hooks:
            if idb_hooks.hook() is False:
                raise RuntimeError("IDB_Hooks.hook() returned False")
    except Exception:
        # Without IDB events GUI edits cannot invalidate cached scans.
        _CACHE_DISABLED = True
    _hooks_active = True


def _unhook_events():
    global _hooks_active
    if not _hooks_active:
        return
    try:
        ui_hooks.unhook()
    finally:
        if dbg_hooks:
            dbg_hooks.unhook()
        try:
            if idb_hooks:
                idb_hooks.unhook()
        except Exception:
            pass
        _hooks_active = False

def start_server(host=HOST, port=PORT):
    """Start the HTTP server in a background thread, auto-selecting next free port (13370..13389) if multiple IDA instances run."""
    global _server, _thread
    if _server is not None:
        print(f"[ph4ntom] Server already running on {host}:{_server.server_port}")
        return

    env_port = os.environ.get("IDA_BRIDGE_PORT")
    if env_port:
        candidate_ports = [bounded_int(env_port.strip(), 'IDA_BRIDGE_PORT', 1, 65535)]
    elif port == PORT:
        candidate_ports = list(range(PORT, PORT + 20))
    else:
        candidate_ports = [port]

    server = None
    last_err = None
    for cand_port in candidate_ports:
        try:
            server = BridgeHTTPServer((host, cand_port), BridgeHandler)
            port = cand_port
            break
        except OSError as exc:
            last_err = exc
            continue
    if server is None:
        raise last_err or OSError(f"Could not bind to any port in {candidate_ports}")

    try:
        thread = threading.Thread(
            target=server.serve_forever,
            name="ph4ntom-ida-bridge",
            daemon=True,
        )
        thread.start()
        _hook_events()
        _server = server
        _thread = thread
        _register_instance(host, port, _token_path)
        _bump_db_generation("server_start")  # edits made while stopped had no hooks
        _start_idle_watchdog()
    except Exception:
        try:
            if thread.is_alive():
                server.shutdown()
                thread.join(timeout=2.0)
        except (NameError, OSError, RuntimeError):
            pass
        try:
            server.server_close()
        except (NameError, OSError):
            pass
        _unhook_events()
        raise

    def _emit(line):
        if hasattr(ida_kernwin, 'msg') and callable(ida_kernwin.msg):
            ida_kernwin.msg(line + "\n")
        else:
            print(line)

    _emit(f"[ph4ntom] Bridge server started on http://{host}:{port}")
    _emit(f"[ph4ntom] Token file: {_token_path}")
    _emit(f"[ph4ntom] Dynamic execution: {'enabled' if ALLOW_SCRIPT_EXECUTION else 'disabled'}")
    _emit("[ph4ntom] Endpoints: /api/info, /api/functions, /api/function/<ea>/pseudocode, ...")

def stop_server():
    """Stop the HTTP server."""
    global _server, _thread
    server = _server
    thread = _thread
    _server = None
    _thread = None
    _bump_db_generation("server_stop")  # hooks go away; drop snapshots now

    if server is not None:
        _unregister_instance(server.server_port)
        server.shutdown()
        server.server_close()
    if thread is not None and thread is not threading.current_thread():
        thread.join(timeout=2.0)

    _unhook_events()
    if server is not None:
        if hasattr(ida_kernwin, 'msg') and callable(ida_kernwin.msg):
            ida_kernwin.msg("[ph4ntom] Bridge server stopped.\n")
        else:
            print("[ph4ntom] Bridge server stopped.")

# ─── IDA Plugin Interface ────────────────────────────────────────────────────

class Ph4ntomPlugin(ida_idaapi.plugin_t):
    flags = 0
    comment = "ph4ntom IDA Bridge Server"
    help = "Starts an HTTP server for external AI agent control"
    wanted_name = "ph4ntom Bridge"
    wanted_hotkey = "Ctrl-Shift-A"

    def init(self):
        print("[ph4ntom] Plugin loaded. Press Ctrl+Shift+A to toggle server.")
        if _env_flag('IDA_BRIDGE_AUTOSTART'):
            os.environ.pop('IDA_BRIDGE_AUTOSTART', None)
            start_server()
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        if _server is None:
            start_server()
        else:
            stop_server()

    def term(self):
        stop_server()

import atexit as _atexit
_atexit.register(stop_server)

def PLUGIN_ENTRY():
    return Ph4ntomPlugin()

# ─── Script Mode (File > Script File) ────────────────────────────────────────
# If run directly as a script, start the server immediately.
if __name__ == "__main__" or not hasattr(ida_idaapi, "plugin_t"):
    start_server()
