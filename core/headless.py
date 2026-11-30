"""Supervisor for managed IDA sessions: headless idalib / idat workers and supervised GUI.

The supervisor never runs a shell. Every child is started from an argument
list, the binary path is resolved to an absolute regular file, and the child
inherits the caller's environment minus authentication overrides. The plugin
inside the child binds 127.0.0.1 on a free port in 13370..13389, writes its own
256-bit token with an owner-only DACL, and registers in
``~/.ph4ntom_ida_instances.json`` with ``managed: true``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import socket
# Children are started from validated argument lists only (never shell=True).
import subprocess  # nosec B404
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.client import BridgeClient
from core.secure_fs import (
    _expand_win32_long_path,
    create_private_file,
    ensure_private_dir,
    has_ntfs_ads,
    has_trailing_dots_or_spaces,
    has_win32_reserved_device_name,
    is_sensitive_bridge_path,
)

HOST = "127.0.0.1"
PORT_FIRST = 13370
PORT_LAST = 13389
MODES = ("prefer_headless", "prefer_gui", "idalib", "idat", "gui")
WORKER_SCRIPT = Path(__file__).resolve().with_name("session_worker.py")
PLUGIN_FILENAME = "ph4ntom_ida_bridge.py"
_SENSITIVE_NAME = re.compile(r"^\.ph4ntom_ida_bridge_token(?:_\d+)?$|^\.ph4ntom_ida_instances\.json$", re.I)
_STRIPPED_CHILD_ENV = ("IDA_BRIDGE_DISABLE_AUTH", "IDA_BRIDGE_TOKEN_FILE", "IDA_BRIDGE_TOKEN", "IDA_BRIDGE_URL",
                       "IDA_BRIDGE_PORT", "IDA_BRIDGE_MANAGED_SESSION", "IDA_BRIDGE_SESSION_MODE",
                       "IDA_BRIDGE_IDLE_TIMEOUT", "IDA_BRIDGE_PLUGIN_PATH")
_IDALIB_PROBE_CACHE: Dict[Tuple[str, str], Tuple[bool, str]] = {}

GUI_NAMES = ("ida.exe", "ida64.exe", "ida", "ida64")
IDAT_NAMES = ("idat.exe", "idat64.exe", "idat", "idat64")
IDALIB_NAMES = ("idalib.dll", "libidalib.so", "libidalib.dylib")


class HeadlessError(RuntimeError):
    """Raised for invalid requests; the message is safe to show to the caller."""


# ── Discovery ────────────────────────────────────────────────────────────────

def _has_ida(directory: Path) -> bool:
    return directory.is_dir() and any((directory / name).is_file() for name in GUI_NAMES + IDAT_NAMES + IDALIB_NAMES)


def find_ida_install(ida_dir: Optional[str] = None) -> Optional[Path]:
    """Locate an IDA 9.x installation directory (explicit, env, registry, standard paths)."""
    if ida_dir:
        candidate = Path(ida_dir).expanduser()
        if candidate.is_file():
            candidate = candidate.parent
        return candidate.resolve() if _has_ida(candidate) else None
    for env_name in ("IDA_DIR", "IDADIR"):
        raw = os.environ.get(env_name)
        if raw and _has_ida(Path(raw).expanduser()):
            return Path(raw).expanduser().resolve()
    if sys.platform == "win32":
        try:
            import winreg

            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    with winreg.OpenKey(hive, r"Software\Hex-Rays\IDA") as key:
                        install_dir = Path(winreg.QueryValueEx(key, "InstallDir")[0])
                    if _has_ida(install_dir):
                        return install_dir.resolve()
                except OSError:
                    continue
        except ImportError:
            pass
        roots = [Path(os.environ.get(name, fallback)) for name, fallback in
                 (("ProgramFiles", r"C:\Program Files"), ("ProgramFiles(x86)", r"C:\Program Files (x86)"))]
        patterns = ("IDA Professional *", "IDA Pro *", "IDA Essential*", "IDA Home*", "IDA*")
    elif sys.platform == "darwin":
        roots, patterns = [Path("/Applications")], ("IDA Professional *.app", "IDA Pro *.app", "IDA*.app")
    else:
        roots, patterns = [Path("/opt"), Path.home()], ("ida-pro-*", "idapro-*", "ida*")
    for root in roots:
        if not root.is_dir():
            continue
        for pattern in patterns:
            for match in sorted(root.glob(pattern), key=lambda p: p.name, reverse=True):
                directory = match / "Contents" / "MacOS" if match.suffix == ".app" else match
                if _has_ida(directory):
                    return directory.resolve()
    return None


def ida_components(install: Path) -> Dict[str, Optional[str]]:
    def first(names):
        for name in names:
            candidate = install / name
            if candidate.is_file():
                return str(candidate.resolve())
        return None
    return {"install_dir": str(install), "gui": first(GUI_NAMES), "idat": first(IDAT_NAMES),
            "idalib": first(IDALIB_NAMES)}


def idalib_python() -> str:
    """Interpreter for the idalib worker (IDA_BRIDGE_IDALIB_PYTHON overrides sys.executable)."""
    override = os.environ.get("IDA_BRIDGE_IDALIB_PYTHON", "").strip()
    if override:
        candidate = Path(override).expanduser()
        if not candidate.is_file():
            raise HeadlessError("IDA_BRIDGE_IDALIB_PYTHON does not point to an interpreter")
        return str(candidate.resolve())
    return sys.executable


def _idalib_env(install: Path, base: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ if base is None else base)
    env["IDADIR"] = str(install)
    idalib_py = install / "idalib" / "python"
    if idalib_py.is_dir():
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(idalib_py) + (os.pathsep + existing if existing else "")
    return env


def _no_window_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def probe_idalib(install: Path, python: Optional[str] = None) -> Tuple[bool, str]:
    """Return (available, detail) by importing idapro in a throwaway interpreter."""
    python = python or idalib_python()
    key = (str(install), python)
    if key in _IDALIB_PROBE_CACHE:
        return _IDALIB_PROBE_CACHE[key]
    components = ida_components(install)
    if not components["idalib"]:
        result = (False, "idalib library not present in the IDA installation")
    else:
        code = "import idapro; v = idapro.get_library_version(); print('.'.join(map(str, v)) if v else 'unknown')"
        try:
            proc = subprocess.run(  # nosec B603 - fixed argument list
                [python, "-c", code], env=_idalib_env(install), capture_output=True, text=True, cwd=str(install),
                timeout=90, stdin=subprocess.DEVNULL, creationflags=_no_window_flags())
            ok = proc.returncode == 0
            detail = (proc.stdout.strip() if ok else (proc.stderr.strip().splitlines() or ["import idapro failed"])[-1])
            result = (ok, detail[:300])
        except (OSError, subprocess.SubprocessError) as exc:
            result = (False, f"idalib probe failed: {exc}")
    _IDALIB_PROBE_CACHE[key] = result
    return result


def plugin_source() -> Path:
    """Repository/package copy of the plugin used by the idalib worker and as an idat fallback."""
    local = Path(__file__).resolve().parents[1] / "ida_plugin" / PLUGIN_FILENAME
    if local.is_file():
        return local
    spec = importlib.util.find_spec("ida_plugin")
    if spec and spec.submodule_search_locations:
        for location in spec.submodule_search_locations:
            candidate = Path(location) / PLUGIN_FILENAME
            if candidate.is_file():
                return candidate
    raise HeadlessError("Bridge plugin source not found; reinstall ph4ntom-ida-bridge")


def installed_plugin(install: Path) -> Optional[Path]:
    """Return a v7.0+ managed-session-capable plugin file IDA itself will load for GUI/idat sessions, if any."""
    candidates = [install / "plugins" / PLUGIN_FILENAME]
    idausr = os.environ.get("IDAUSR")
    if idausr:
        candidates.extend(Path(part) / "plugins" / PLUGIN_FILENAME for part in idausr.split(os.pathsep) if part)
    elif sys.platform == "win32" and os.environ.get("APPDATA"):
        candidates.append(Path(os.environ["APPDATA"]) / "Hex-Rays" / "IDA Pro" / "plugins" / PLUGIN_FILENAME)
    else:
        candidates.append(Path.home() / ".idapro" / "plugins" / PLUGIN_FILENAME)
    return next((c.resolve() for c in candidates if c.is_file() and _compatible_plugin(c)), None)


def _compatible_plugin(path: Path) -> bool:
    try:
        with open(path, "rb") as stream:
            data = stream.read(524288)
        text = data.decode("utf-8", errors="replace")
        return "IDA_BRIDGE_MANAGED_SESSION" in text and "IDA_BRIDGE_SESSION_NONCE" in text
    except OSError:
        return False


# ── Registry helpers ─────────────────────────────────────────────────────────

def registry_path() -> Path:
    return BridgeClient._instances_registry_path()


def list_live_instances() -> List[Dict[str, Any]]:
    path = registry_path()
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        return []
    if not isinstance(raw, dict):
        return []
    live = []
    pruned = {}
    dead_found = False
    for key, item in sorted(raw.items(), key=lambda kv: int(kv[0]) if (str(kv[0]).isascii() and str(kv[0]).isdigit()) else 0):
        if isinstance(item, dict) and item.get("pid") is not None and BridgeClient._is_pid_alive(item["pid"]):
            live.append(item)
            pruned[str(key)] = item
        else:
            dead_found = True
    if dead_found:
        try:
            from core.secure_fs import write_private_file_atomic
            write_private_file_atomic(path, json.dumps(pruned, indent=2, ensure_ascii=False).encode("utf-8"))
        except OSError:
            pass
    return live


def _same_path(a: Any, b: Path) -> bool:
    if not isinstance(a, str) or not a.strip():
        return False
    try:
        candidate = Path(a).expanduser()
        if candidate.exists() and b.exists():
            return os.path.samefile(candidate, b)
        return os.path.normcase(os.path.abspath(str(candidate))) == os.path.normcase(str(b))
    except OSError:
        return False


def find_instance_for_binary(binary: Path) -> Optional[Dict[str, Any]]:
    for item in list_live_instances():
        if _same_path(item.get("filepath"), binary) or _same_path(item.get("idb_path"), binary):
            return item
    return None


def resolve_instance(target: Any) -> Optional[Dict[str, Any]]:
    text = str(target).strip()
    if not text:
        return None
    live = list_live_instances()
    if text.isascii() and text.isdigit():
        number = int(text)
        for key in ("port", "pid"):
            for item in live:
                if item.get(key) == number:
                    return item
        return None
    low = text.lower()
    exact = [item for item in live if low == (item.get("filename") or "").lower()]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise HeadlessError(f"'{target}' matches several sessions; use the port or PID")
    partial = [item for item in live
               if low in (item.get("filename") or "").lower() or low in (item.get("filepath") or "").lower()]
    if len(partial) > 1:
        raise HeadlessError(f"'{target}' matches several sessions; use the port or PID")
    return partial[0] if partial else None


def _token_candidates(port: int) -> List[Path]:
    import tempfile

    suffix = "" if port == PORT_FIRST else f"_{port}"
    name = f".ph4ntom_ida_bridge_token{suffix}"
    return [Path.home() / name, Path(tempfile.gettempdir()) / name]


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((HOST, port))
            return True
        except OSError:
            return False


def choose_free_port() -> int:
    used = {item.get("port") for item in list_live_instances()}
    for port in range(PORT_FIRST, PORT_LAST + 1):
        if port not in used and _port_is_free(port):
            return port
    raise HeadlessError(f"No free bridge port in {PORT_FIRST}..{PORT_LAST}; close an IDA session first")


# ── Validation ───────────────────────────────────────────────────────────────

def validate_binary_path(raw: Any) -> Path:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or len(raw) > 4096:
        raise HeadlessError("binary_path must be a non-empty path string")
    cleaned = raw.strip()
    if is_sensitive_bridge_path(cleaned):
        raise HeadlessError("Refusing to open bridge credential/registry files")
    if has_ntfs_ads(cleaned):
        raise HeadlessError("NTFS alternate data streams are not permitted")
    if has_trailing_dots_or_spaces(cleaned):
        raise HeadlessError("Trailing dots or spaces in path components are not permitted")
    if has_win32_reserved_device_name(cleaned):
        raise HeadlessError("Windows reserved device names are not permitted")
    candidate = Path(cleaned).expanduser()
    long_cand = Path(_expand_win32_long_path(str(candidate)))
    if (
        is_sensitive_bridge_path(str(candidate))
        or is_sensitive_bridge_path(str(long_cand))
        or _SENSITIVE_NAME.match(candidate.name)
        or _SENSITIVE_NAME.match(long_cand.name)
    ):
        raise HeadlessError("Refusing to open bridge credential/registry files")
    try:
        resolved = Path(_expand_win32_long_path(str(candidate.resolve(strict=True))))
    except (OSError, RuntimeError) as exc:
        raise HeadlessError(f"Binary not found: {candidate}") from exc
    if not resolved.is_file():
        raise HeadlessError(f"Not a regular file: {resolved}")
    if is_sensitive_bridge_path(str(resolved)) or _SENSITIVE_NAME.match(resolved.name):
        raise HeadlessError("Refusing to open bridge credential/registry files")
    # An absolute path never starts with '-', so it cannot be parsed as an IDA switch.
    if not resolved.is_absolute() or str(resolved).startswith("-"):
        raise HeadlessError("binary_path must resolve to an absolute path")
    return resolved


def _validate_idle_timeout(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise HeadlessError("idle_timeout_sec must be an integer")
    if not 0 <= value <= 7 * 86400:
        raise HeadlessError("idle_timeout_sec must be between 0 (disabled) and 604800")
    return value


# ── Session manager ──────────────────────────────────────────────────────────

DEFAULT_IDLE_TIMEOUT = 3600
LOG_RETENTION_SEC = 7 * 86400


def _session_dir() -> Path:
    return ensure_private_dir(Path.home() / ".ph4ntom_ida_sessions")


def _prune_logs(directory: Path) -> None:
    cutoff = time.time() - LOG_RETENTION_SEC
    for old in directory.glob("session-*.log"):
        try:
            if old.is_file() and not old.is_symlink() and old.stat().st_mtime < cutoff:
                old.unlink()
        except OSError:
            continue


def _open_private_log(port: int):
    directory = _session_dir()
    _prune_logs(directory)
    path = directory / f"session-{port}-{int(time.time())}-{secrets.token_hex(4)}.log"
    try:
        create_private_file(path, b"")
        return path, open(path, "ab", buffering=0)
    except OSError as exc:
        raise HeadlessError(f"Cannot create session log in {directory}: {exc}") from exc


def _log_tail(path: Path, limit: int = 1500) -> str:
    try:
        data = path.read_bytes()[-limit:]
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _child_env(mode: str, port: int, idle_timeout: int, install: Path, nonce: str = "",
               script_plugin: bool = False) -> Dict[str, str]:
    env = dict(os.environ)
    for key in _STRIPPED_CHILD_ENV:
        env.pop(key, None)
    env.update({
        "IDA_BRIDGE_PORT": str(port),
        "IDA_BRIDGE_MANAGED_SESSION": "1",
        "IDA_BRIDGE_SESSION_MODE": mode,
        "IDA_BRIDGE_IDLE_TIMEOUT": str(idle_timeout),
        "IDADIR": str(install),
    })
    if nonce:
        env["IDA_BRIDGE_SESSION_NONCE"] = nonce
    if mode == "gui" and not script_plugin:
        # The IDA-installed v7+ plugin starts the server itself in GUI sessions.
        env["IDA_BRIDGE_AUTOSTART"] = "1"
    else:
        # Headless workers start the server from session_worker.py, and GUI -S
        # fallback starts from __main__; any auto-loaded older plugin stays idle.
        env.pop("IDA_BRIDGE_AUTOSTART", None)
        if mode != "gui":
            env["IDA_BRIDGE_PLUGIN_PATH"] = str(plugin_source())
    if mode == "idalib":
        env = _idalib_env(install, env)
    if mode == "idat":
        env["TVHEADLESS"] = "1"
    return env


def _build_command(mode: str, binary: Path, port: int, install: Path,
                   components: Dict[str, Optional[str]]) -> Tuple[List[str], Dict[str, Any]]:
    notes: Dict[str, Any] = {}
    if mode == "idalib":
        return [idalib_python(), str(WORKER_SCRIPT), "--binary", str(binary), "--port", str(port),
                "--plugin", str(plugin_source())], notes
    if mode == "idat":
        if not components["idat"]:
            raise HeadlessError(f"idat executable not found in {install}")
        return [components["idat"], "-A", '-S"' + str(WORKER_SCRIPT) + '"', str(binary)], notes
    if not components["gui"]:
        raise HeadlessError(f"IDA GUI executable not found in {install}")
    command = [components["gui"], "-A"]
    installed = installed_plugin(install)
    if installed is None:
        # IDA will not auto-load a readable plugin; run the packaged copy as a startup script.
        command.append('-S"' + str(plugin_source()) + '"')
        notes["plugin"] = "script"
    else:
        notes["plugin"] = str(installed)
    command.append(str(binary))
    return command, notes


def _spawn(command: List[str], env: Dict[str, str], cwd: Path, log_handle, gui: bool) -> subprocess.Popen:
    # cwd is the private session directory, never the (possibly hostile) sample directory,
    # so DLL/module search order cannot pick up files planted next to the binary.
    kwargs: Dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": log_handle, "stderr": subprocess.STDOUT,
                              "env": env, "cwd": str(cwd), "close_fds": True}
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        if not gui:
            flags |= _no_window_flags()
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(command, **kwargs)  # nosec B603 - validated argument list, shell=False


def _client_for(port: int, timeout: float = 10.0) -> Optional[BridgeClient]:
    token = next((p for p in _token_candidates(port) if p.is_file()), None)
    if token is None:
        return None
    return BridgeClient(url=f"http://{HOST}:{port}", timeout=timeout, token_file=str(token))


def _instance_summary(item: Dict[str, Any]) -> Dict[str, Any]:
    keys = ("port", "url", "pid", "filename", "filepath", "idb_path", "managed", "headless", "session_mode",
            "idle_timeout_sec", "version")
    return {key: item.get(key) for key in keys if key in item}


def _ping_ok(item: Dict[str, Any]) -> bool:
    try:
        with BridgeClient(url=item["url"], timeout=3) as probe:
            return probe.ping(timeout=3).get("status") == "ok"
    except (KeyError, ValueError):
        return False


def resolve_mode(mode: str, install: Path, components: Dict[str, Optional[str]]) -> Tuple[str, List[str]]:
    if mode not in MODES:
        raise HeadlessError(f"mode must be one of: {', '.join(MODES)}")
    tried: List[str] = []
    if mode in ("idalib", "prefer_headless"):
        ok, detail = probe_idalib(install)
        if ok:
            return "idalib", tried
        tried.append(f"idalib unavailable: {detail}")
        if mode == "idalib":
            raise HeadlessError(tried[-1])
    if mode in ("idat", "prefer_headless"):
        if components["idat"]:
            return "idat", tried
        tried.append("idat executable not found")
        if mode == "idat":
            raise HeadlessError(tried[-1])
        if components["gui"]:
            tried.append("falling back to supervised GUI")
            return "gui", tried
        raise HeadlessError("; ".join(tried))
    if components["gui"]:
        return "gui", tried
    tried.append("GUI executable not found")
    if components["idat"]:
        return "idat", tried
    raise HeadlessError("; ".join(tried))


def open_session(binary_path: str, mode: str = "prefer_headless", auto_wait_analysis: bool = True,
                 idle_timeout_sec: Optional[int] = None, ida_dir: Optional[str] = None,
                 startup_timeout: float = 180.0, analysis_timeout: float = 1800.0) -> Dict[str, Any]:
    """Open (or transparently reuse) a bridge session for `binary_path`.

    idle_timeout_sec=None means 3600 s for headless workers and 0 (never) for a
    supervised GUI, whose human user is invisible to the bridge's idle timer.
    """
    binary = validate_binary_path(binary_path)
    if idle_timeout_sec is not None:
        _validate_idle_timeout(idle_timeout_sec)
    if type(auto_wait_analysis) is not bool:
        raise HeadlessError("auto_wait_analysis must be a boolean")
    if mode not in MODES:
        raise HeadlessError(f"mode must be one of: {', '.join(MODES)}")

    existing = find_instance_for_binary(binary)
    if existing is not None and _ping_ok(existing):
        return {"success": True, "reused": True, "instance": _instance_summary(existing),
                "mode": existing.get("session_mode") or ("gui" if not existing.get("managed") else None),
                "note": "Binary already open in a live IDA session; reusing it."}

    install = find_ida_install(ida_dir)
    if install is None:
        raise HeadlessError("IDA Pro installation not found. Pass ida_dir or set IDA_DIR/IDADIR.")
    components = ida_components(install)
    chosen, fallbacks = resolve_mode(mode, install, components)
    if idle_timeout_sec is None:
        idle = 0 if chosen == "gui" else DEFAULT_IDLE_TIMEOUT
    else:
        idle = idle_timeout_sec
    port = choose_free_port()
    nonce = secrets.token_hex(16)
    command, notes = _build_command(chosen, binary, port, install, components)
    env = _child_env(chosen, port, idle, install, nonce, script_plugin=(notes.get("plugin") == "script"))
    log_path, log_handle = _open_private_log(port)
    launched_at = time.time()
    try:
        process = _spawn(command, env, _session_dir(), log_handle, gui=(chosen == "gui"))
    finally:
        log_handle.close()

    # Headless workers analyze the database before they start serving.
    budget = max(5.0, float(startup_timeout)) + (float(analysis_timeout) if chosen in ("idalib", "idat") else 0.0)
    deadline = time.monotonic() + budget
    session: Optional[Dict[str, Any]] = None
    while time.monotonic() < deadline:
        code = process.poll()
        if code is not None:
            return {"success": False, "error": f"IDA ({chosen}) exited with code {code} before the bridge came up",
                    "mode": chosen, "log_path": str(log_path), "log_tail": _log_tail(log_path),
                    "fallbacks": fallbacks}
        client = _client_for(port)
        if client is not None:
            with client:
                ping = client.ping(timeout=2)
                if ping.get("status") == "ok" and ping.get("managed_session"):
                    info = client.get("/api/session")
                    # Match the per-launch nonce, not Popen.pid: venv/Store python.exe
                    # launchers run the real interpreter as a child process.
                    if not info.get("error") and info.get("nonce") == nonce:
                        session = info
                        break
        time.sleep(0.5)
    if session is None:
        _terminate_pid(process.pid)
        return {"success": False, "error": f"Bridge did not become ready within {budget:g}s; process stopped",
                "mode": chosen, "log_path": str(log_path), "log_tail": _log_tail(log_path)}

    pid = int(session.get("pid") or process.pid)
    result: Dict[str, Any] = {"success": True, "reused": False, "mode": chosen, "pid": pid, "port": port,
                              "url": f"http://{HOST}:{port}", "binary": str(binary), "idle_timeout_sec": idle,
                              "startup_sec": round(time.time() - launched_at, 1), "log_path": str(log_path),
                              "fallbacks": fallbacks, **notes}
    client = _client_for(port, timeout=max(30.0, float(analysis_timeout)))
    if client is not None:
        with client:
            if auto_wait_analysis:
                waited = client.get("/api/wait-analysis")
                result["analysis"] = "complete" if not waited.get("error") else waited.get("error")
                if chosen == "gui" and not waited.get("error"):
                    # IDA GUI runs a secondary post-open signature/rename pass on the UI
                    # event loop shortly after init(); wait briefly until analysis_done is
                    # True and the IDB cache generation stops advancing.
                    settle_deadline = time.monotonic() + 5.0
                    prev_gen = None
                    while time.monotonic() < settle_deadline:
                        cache_state = client.get("/api/cache")
                        cur_gen = cache_state.get("generation") if isinstance(cache_state, dict) else None
                        if cur_gen is None:
                            break
                        cur_info = client.info()
                        done_now = cur_info.get("analysis_done", True) if isinstance(cur_info, dict) else True
                        if done_now and prev_gen is not None and cur_gen == prev_gen:
                            break
                        prev_gen = cur_gen if done_now else None
                        time.sleep(0.25)
                        client.get("/api/wait-analysis")
            info = client.info()
            if not info.get("error"):
                keys = ("filename", "processor", "bitness", "func_count", "idb_path", "hexrays_available",
                        "analysis_done")
                result["database"] = {k: info.get(k) for k in keys}
            ping = client.ping()
            result["exec_enabled"] = bool(ping.get("dynamic_exec_enabled"))
            result["dbg_start_enabled"] = bool(ping.get("dbg_start_enabled"))
    return result


def _posix_descendant_pids(root_pid: int) -> List[int]:
    children_map: Dict[int, List[int]] = {}
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for entry in proc_root.iterdir():
            name = entry.name
            if not (name.isascii() and name.isdigit()):
                continue
            try:
                stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
                rparen = stat_txt.rfind(")")
                if rparen == -1:
                    continue
                fields = stat_txt[rparen + 1:].split()
                if len(fields) >= 2:
                    ppid = int(fields[1])
                    children_map.setdefault(ppid, []).append(int(name))
            except (OSError, ValueError):
                continue
    else:
        try:
            cp = subprocess.run(  # nosec B603
                ["ps", "-eo", "pid=,ppid="],
                capture_output=True, text=True, timeout=3, stdin=subprocess.DEVNULL,
            )
            for line in cp.stdout.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    children_map.setdefault(int(parts[1]), []).append(int(parts[0]))
        except (OSError, subprocess.SubprocessError):
            pass
    descendants: List[int] = []
    stack = list(children_map.get(root_pid, ()))
    seen = {root_pid}
    while stack:
        cur = stack.pop()
        if cur in seen or cur <= 0:
            continue
        seen.add(cur)
        descendants.append(cur)
        stack.extend(children_map.get(cur, ()))
    return descendants


def _terminate_pid(pid: int) -> None:
    try:
        target = int(pid)
    except (TypeError, ValueError):
        return
    if target <= 0 or target == os.getpid():
        return
    targets = [target]
    if os.name == "nt":
        try:
            subprocess.run(  # nosec B603 - fixed argument list
                ["taskkill", "/T", "/F", "/PID", str(target)],
                capture_output=True, timeout=10, stdin=subprocess.DEVNULL, creationflags=_no_window_flags(),
            )
        except (OSError, subprocess.SubprocessError):
            try:
                os.kill(target, signal.SIGTERM)
            except OSError:
                pass
    else:
        targets.extend(_posix_descendant_pids(target))
        for p in targets:
            try:
                os.kill(p, signal.SIGTERM)
            except OSError:
                pass
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and any(BridgeClient._is_pid_alive(p) for p in targets):
        time.sleep(0.05)
    if os.name != "nt":
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        still_alive = [p for p in targets if BridgeClient._is_pid_alive(p)]
        if still_alive:
            for p in still_alive:
                try:
                    os.kill(p, sigkill)
                except OSError:
                    pass
            kill_deadline = time.monotonic() + 1.0
            while time.monotonic() < kill_deadline and any(BridgeClient._is_pid_alive(p) for p in still_alive):
                time.sleep(0.05)


def close_session(target: Any, save: bool = True, timeout: Optional[float] = None,
                  force: bool = False) -> Dict[str, Any]:
    """Close a managed session by port, PID or binary name. Interactive sessions are refused.

    The worker saves (when requested) while exiting; the supervisor waits for the
    process to end. A still-running process is terminated only with force=True,
    and never after a failed close request when save=True.
    """
    if type(save) is not bool or type(force) is not bool:
        raise HeadlessError("save and force must be booleans")
    wait_for = float(timeout) if timeout is not None else (300.0 if save else 60.0)
    entry = resolve_instance(target)
    if entry is None:
        raise HeadlessError(f"No live IDA session matches '{target}'")
    if not entry.get("managed"):
        raise HeadlessError("Refusing to close an interactive IDA session that was not started by the supervisor")
    pid = int(entry["pid"])
    token = BridgeClient._validated_registry_token_path(entry.get("token_path"))
    if token is None:
        raise HeadlessError("The session's registry entry has no valid token file; refusing to close it blindly")
    try:
        with BridgeClient(url=entry["url"], timeout=30.0, token_file=token) as client:
            response = client.post("/api/session/close", {"save": save})
    except ValueError as exc:
        response = {"error": str(exc), "success": False}
    accepted = response.get("success") is True and response.get("closing") is True
    if not accepted and (save or not force):
        return {"success": False, "error": response.get("error") or "Session did not accept the close request",
                "instance": _instance_summary(entry),
                "hint": "The session is still running. Inspect it, or retry with save=false and force=true."}
    deadline = time.monotonic() + max(1.0, wait_for)
    while time.monotonic() < deadline and BridgeClient._is_pid_alive(pid):
        time.sleep(0.25)
    forced = False
    if BridgeClient._is_pid_alive(pid) and force:
        current = resolve_instance(str(entry.get("port")))
        if current is not None and current.get("managed") and int(current.get("pid", -1)) == pid:
            _terminate_pid(pid)
            forced = True
            time.sleep(0.5)
    alive = BridgeClient._is_pid_alive(pid)
    result: Dict[str, Any] = {"success": not alive, "instance": _instance_summary(entry),
                              "saved": response.get("saved"), "graceful": accepted and not forced and not alive,
                              "forced": forced}
    if response.get("error"):
        result["close_error"] = response["error"]
    if alive:
        result["error"] = (f"Process {pid} is still running after {wait_for:g}s "
                           "(a large database may still be saving); retry later or pass force=true")
    return result


def status() -> Dict[str, Any]:
    """Describe headless capabilities of this machine (used by `ph4ntom-ida headless --check`)."""
    install = find_ida_install()
    if install is None:
        return {"success": False, "error": "IDA Pro installation not found"}
    components = ida_components(install)
    ok, detail = probe_idalib(install)
    return {"success": True, **components, "idalib_python": idalib_python(), "idalib_available": ok,
            "idalib_detail": detail, "installed_plugin": str(installed_plugin(install) or "") or None,
            "which_idat": shutil.which("idat") or shutil.which("idat64")}
