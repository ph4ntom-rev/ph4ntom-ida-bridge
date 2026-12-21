#!/usr/bin/env python3
"""Command-line interface for ph4ntom IDA Bridge."""

from __future__ import annotations

import argparse
import filecmp
import json
import math
import os
import shutil
# Only a validated IDA executable is launched, always without a shell.
import subprocess  # nosec B404
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

from core.client import BridgeClient

__version__ = "7.1.0"
PROJECT_ROOT = Path(__file__).resolve().parent
PLUGIN_SOURCE = PROJECT_ROOT / "ida_plugin" / "ph4ntom_ida_bridge.py"
SCHEMA_SOURCE = next(
    (
        path
        for path in (
            PROJECT_ROOT / "api_schema.json",
            Path(sys.prefix) / "share" / "ph4ntom-ida-bridge" / "api_schema.json",
        )
        if path.is_file()
    ),
    PROJECT_ROOT / "api_schema.json",
)
SKILL_SOURCE_DIR = next(
    (
        path
        for path in (
            PROJECT_ROOT / ".agents" / "skills" / "ida-pro",
            Path(sys.prefix) / "share" / "ph4ntom-ida-bridge" / "skills" / "ida-pro",
        )
        if (path / "SKILL.md").is_file()
    ),
    PROJECT_ROOT / ".agents" / "skills" / "ida-pro",
)


def format_output(data: Dict[str, Any], compact: bool = False) -> int:
    """Print one stable JSON result and return an appropriate exit code."""
    print(
        json.dumps(
            data,
            indent=None if compact else 2,
            separators=(",", ":") if compact else None,
            ensure_ascii=False,
        )
    )
    return 1 if data.get("error") or data.get("success") is False else 0


def find_ida(ida_dir: Optional[str] = None) -> str:
    """Find an IDA executable from an explicit directory, env, registry, or PATH."""
    def find_in_directory(directory: Path) -> str:
        for name in ("ida64.exe", "ida.exe", "ida64", "ida"):
            candidate = directory / name
            if candidate.is_file():
                return str(candidate.resolve())
        return ""

    if ida_dir:
        return find_in_directory(Path(ida_dir).expanduser())
    candidate_dirs = []
    if os.environ.get("IDA_DIR"):
        candidate_dirs.append(Path(os.environ["IDA_DIR"]).expanduser())

    for directory in candidate_dirs:
        found = find_in_directory(directory)
        if found:
            return found

    if sys.platform == "win32":
        try:
            import winreg

            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    with winreg.OpenKey(hive, r"Software\Hex-Rays\IDA") as key:
                        install_dir = winreg.QueryValueEx(key, "InstallDir")[0]
                    found = find_in_directory(Path(install_dir))
                    if found:
                        return found
                except OSError:
                    continue
        except ImportError:
            pass

    for name in ("ida64", "ida64.exe", "ida", "ida.exe"):
        found = shutil.which(name)
        if found:
            return found

    if sys.platform == "win32":
        roots = []
        for env_name, fallback in (
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ):
            raw = os.environ.get(env_name, fallback)
            if raw:
                roots.append(Path(raw))
        for root in roots:
            if not root.is_dir():
                continue
            for pattern in ("IDA Professional *", "IDA Pro *", "IDA Free*", "IDA*"):
                for match in sorted(root.glob(pattern), key=lambda p: p.name, reverse=True):
                    if match.is_dir():
                        found = find_in_directory(match)
                        if found:
                            return found
    elif sys.platform == "darwin":
        app_root = Path("/Applications")
        if app_root.is_dir():
            for pattern in ("IDA Professional *.app", "IDA Pro *.app", "IDA*.app"):
                for match in sorted(app_root.glob(pattern), key=lambda p: p.name, reverse=True):
                    macos_dir = match / "Contents" / "MacOS"
                    if macos_dir.is_dir():
                        found = find_in_directory(macos_dir)
                        if found:
                            return found
    else:
        for base in (Path("/opt"), Path.home()):
            if base.is_dir():
                for match in sorted(base.glob("ida*"), key=lambda p: p.name, reverse=True):
                    if match.is_dir():
                        found = find_in_directory(match)
                        if found:
                            return found
    return ""


def _plugin_directory(ida_executable: str) -> Path:
    return Path(ida_executable).resolve().parent / "plugins"


def _user_plugin_directory() -> Path:
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "Hex-Rays" / "IDA Pro" / "plugins"
    return Path.home() / ".idapro" / "plugins"


def install_plugin(
    ida_executable: str,
    force: bool = False,
    plugin_dir_override: Optional[Path] = None,
) -> Dict[str, Any]:
    """Preflight, stage, back up, and replace the plugin/schema as one operation."""
    plugin_dir = plugin_dir_override if plugin_dir_override is not None else _plugin_directory(ida_executable)
    is_junc = getattr(os.path, "isjunction", lambda _p: False)
    cur = plugin_dir.absolute()
    while True:
        if cur.is_symlink() or is_junc(str(cur)):
            return {"error": f"Refusing symlink/junction plugin directory: {cur}", "success": False}
        if cur.parent == cur:
            break
        cur = cur.parent
    installed = []
    unchanged = []
    pending = []
    backups = {}
    for source in (PLUGIN_SOURCE, SCHEMA_SOURCE):
        if not source.is_file():
            return {"error": f"Required project file is missing: {source}", "success": False}
        destination = plugin_dir / source.name
        if destination.is_symlink() or is_junc(str(destination)):
            return {"error": f"Refusing symlink/junction plugin destination: {destination}", "success": False}
        if destination.exists():
            try:
                same = filecmp.cmp(source, destination, shallow=False)
            except PermissionError:
                same = False
            if same:
                unchanged.append(str(destination))
                continue
            if not force:
                return {
                    "error": f"Plugin file already exists and differs: {destination}",
                    "hint": "Re-run with --force to back up and replace both files.",
                    "success": False,
                }
        pending.append((source, destination))
    plugin_dir.mkdir(parents=True, exist_ok=True)
    staged_files = []
    try:
        for source, destination in pending:
            staged = plugin_dir / f".ph4ntom-stage-{uuid.uuid4().hex}-{source.name}.tmp"
            staged_files.append(staged)
            with open(source, "rb") as src_f, open(staged, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)
            if destination.exists():
                backup = destination.with_suffix(destination.suffix + '.bak')
                if backup.is_symlink() or is_junc(str(backup)) or backup.exists():
                    backup = destination.with_suffix(destination.suffix + '.' + uuid.uuid4().hex + '.bak')
                try:
                    shutil.copy2(destination, backup)
                    backups[str(destination)] = str(backup)
                except PermissionError:
                    if not force:
                        raise
        for (_, destination), staged in zip(pending, staged_files):
            os.replace(staged, destination)
            installed.append(str(destination))
    except OSError as exc:
        rollback_errors = []
        for filename in reversed(installed):
            try:
                if filename in backups:
                    shutil.copy2(backups[filename], filename)
                else:
                    Path(filename).unlink()
            except OSError as rollback_error:
                rollback_errors.append(str(rollback_error))
        return {'success': False, 'error': str(exc), 'backups': backups,
                'rollback_complete': not rollback_errors, 'rollback_errors': rollback_errors}
    finally:
        for staged in staged_files:
            try:
                if staged.exists():
                    staged.unlink()
            except OSError:
                pass
    return {
        "success": True,
        "plugin_directory": str(plugin_dir),
        "installed": installed,
        "unchanged": unchanged,
        "backups": backups,
    }


def _skill_target_root(runtime: str, dest: Optional[str]) -> Path:
    if dest:
        return Path(dest).expanduser()
    home = Path.home()
    if runtime == "antigravity":
        return home / ".gemini" / "config" / "skills"
    if runtime == "claude":
        return home / ".claude" / "skills"
    return home / ".agents" / "skills"


def install_skill(
    runtime: str = "antigravity",
    dest: Optional[str] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Install the bundled ida-pro Agent Skill (SKILL.md + references/) into an agent skills root."""
    if not (SKILL_SOURCE_DIR / "SKILL.md").is_file():
        return {"error": f"Bundled skill directory not found: {SKILL_SOURCE_DIR}", "success": False}
    if dest is not None:
        from core.secure_fs import validate_user_file_path

        try:
            skills_root = validate_user_file_path(dest)
        except ValueError as exc:
            return {"error": str(exc), "success": False}
    else:
        skills_root = _skill_target_root(runtime, dest)
    target_dir = skills_root / "ida-pro"
    is_junc = getattr(os.path, "isjunction", lambda _p: False)
    cur = target_dir.absolute()
    while True:
        if cur.is_symlink() or is_junc(str(cur)):
            return {"error": f"Refusing symlink/junction skill destination: {cur}", "success": False}
        if cur.parent == cur:
            break
        cur = cur.parent

    source_files = sorted(p for p in SKILL_SOURCE_DIR.rglob("*") if p.is_file())
    pending = []
    unchanged = []
    for src in source_files:
        rel = src.relative_to(SKILL_SOURCE_DIR)
        dst = target_dir / rel
        if dst.is_symlink() or is_junc(str(dst)):
            return {"error": f"Refusing symlink/junction skill file: {dst}", "success": False}
        if dst.exists():
            if filecmp.cmp(src, dst, shallow=False):
                unchanged.append(str(dst))
                continue
            if not force:
                return {
                    "error": f"Skill file already exists and differs: {dst}",
                    "hint": "Re-run with --force to replace existing skill files.",
                    "success": False,
                }
        pending.append((src, dst))

    installed = []
    for src, dst in pending:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        installed.append(str(dst))

    return {
        "success": True,
        "skill": "ida-pro",
        "skill_directory": str(target_dir),
        "installed": installed,
        "unchanged": unchanged,
    }


def _parse_json_object(raw: Optional[str], label: str) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _parse_params(values: Iterable[str]) -> Dict[str, str]:
    params = {}
    for value in values:
        if "=" not in value:
            raise ValueError(f"Query parameter must use KEY=VALUE syntax: {value}")
        key, item = value.split("=", 1)
        if not key:
            raise ValueError("Query parameter key cannot be empty")
        params[key] = item
    return params


def _read_script(code: Optional[str], filename: Optional[str]) -> str:
    if filename:
        from core.secure_fs import validate_user_file_path

        return validate_user_file_path(filename).read_text(encoding="utf-8")
    if code and code != "-":
        return code
    if sys.stdin.isatty():
        raise ValueError("Provide inline code, --file PATH, or pipe the script on stdin")
    return sys.stdin.read()


def _wait_for_bridge(client: BridgeClient, timeout: float) -> Dict[str, Any]:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('wait timeout must be positive and finite')
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        remaining = timeout - (time.monotonic() - started)
        response = client.ping(timeout=max(0.001, min(1, remaining)))
        if response.get('status') == 'ok' and not response.get('error'):
            return {"success": True, "online": True, "waited": round(time.monotonic() - started, 1)}
        time.sleep(max(0, min(0.25, timeout - (time.monotonic() - started))))
    return {"error": f"Bridge did not become ready within {timeout:g} seconds", "success": False}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Control IDA Pro through ph4ntom IDA Bridge")
    parser.add_argument("--version", action="version", version=f"ph4ntom-ida {__version__}")
    parser.add_argument("--url", default=None, help="Bridge URL (default: IDA_BRIDGE_URL or localhost)")
    parser.add_argument("--timeout", type=float, default=30, help="HTTP timeout in seconds")
    parser.add_argument("--token", default=None, help="Bearer token override")
    parser.add_argument("--token-file", default=None, help="Bearer token file override")
    parser.add_argument("--compact", action="store_true", help="Print compact JSON")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("ping", help="Check bridge connectivity and capabilities")
    sub.add_parser("info", help="Show loaded binary metadata")
    sub.add_parser("imports", help="List imported symbols")
    sub.add_parser("exports", help="List exported symbols")
    sub.add_parser("schema", help="Return the complete REST API schema")
    sub.add_parser("doctor", help="Check runtime files and authenticated IDA connectivity")
    sub.add_parser("classes", help="List decompiler language-neutral classes (IDA 9.5+)")
    sub.add_parser("dbg-status", help="Show debugger status, IP/SP, active thread, and trace state")
    sub.add_parser("dbg-regs", help="Show CPU registers and pointer telescoping")
    sub.add_parser("dbg-bps", help="List breakpoints and watchpoints")
    sub.add_parser("dbg-modules", help="List loaded modules in the debugged process")
    sub.add_parser("dbg-memmap", help="Show live virtual memory map of the debugged process")
    sub.add_parser("dbg-threads", help="List threads in the debugged process")
    sub.add_parser("dbg-stack", help="Show call stack trace in the debugged process")
    sub.add_parser("dbg-events", help="Show buffered debugger hook events")
    sub.add_parser("instances", help="List all running IDA Pro bridge instances")

    evidence = sub.add_parser("evidence", help="Capture reverse-engineering / debugger evidence to JSON")
    evidence.add_argument("--ea", default="", help="Optional target address for function/disassembly context")
    evidence.add_argument("--save", default="", help="Optional file path to save evidence JSON")
    evidence.add_argument("--notes", default="", help="Optional analyst notes")

    functions = sub.add_parser("functions", help="List functions")
    functions.add_argument("--limit", type=int, default=None)
    functions.add_argument("--offset", type=int, default=0)

    strings = sub.add_parser("strings", help="List strings")
    strings.add_argument("--filter", default=None, help="Server-side regular expression or substring")
    strings.add_argument("--limit", type=int, default=2000, help="Max strings per page (default: 2000)")
    strings.add_argument("--offset", type=int, default=0, help="Pagination start index")

    for command in ("decompile", "pseudocode", "xrefs", "callers", "callees"):
        endpoint = sub.add_parser(command, help=f"Run {command} for a function")
        endpoint.add_argument("ea", help="Function address, for example 0x140001000")

    rename = sub.add_parser("rename-func", help="Rename a function")
    rename.add_argument("ea")
    rename.add_argument("name")

    execute = sub.add_parser("exec", help="Execute IDAPython (server must explicitly enable it)")
    execute.add_argument("code", nargs="?", help="Inline code or '-' for stdin")
    execute.add_argument("--file", help="Read code from a UTF-8 file")

    api = sub.add_parser("api", help="Call any documented GET or POST endpoint")
    api.add_argument("method", choices=("GET", "POST", "get", "post"))
    api.add_argument("path")
    api.add_argument("--body", help="POST body as a JSON object")
    api.add_argument("--param", action="append", default=[], help="GET parameter as KEY=VALUE")

    wait = sub.add_parser("wait", help="Wait for the bridge to become ready")
    wait.add_argument("--wait-timeout", type=float, default=120)

    install = sub.add_parser("install-plugin", help="Install the plugin and API schema into IDA")
    install.add_argument("--ida-dir", help="IDA installation directory")
    install.add_argument("--user", action="store_true", help="Install into the user IDA plugins directory ($IDAUSR/plugins)")
    install.add_argument("--force", action="store_true", help="Back up and replace differing files")

    skill_cmd = sub.add_parser("install-skill", help="Install the ida-pro Agent Skill (SKILL.md + references)")
    skill_cmd.add_argument(
        "--runtime",
        choices=("antigravity", "agents", "claude"),
        default="antigravity",
        help="Target skill runtime directory (default: antigravity -> ~/.gemini/config/skills)",
    )
    skill_cmd.add_argument("--dest", default=None, help="Explicit parent skills directory override")
    skill_cmd.add_argument("--force", action="store_true", help="Replace existing skill files if modified")

    launch = sub.add_parser("launch", help="Launch IDA with a binary")
    launch.add_argument("binary")
    launch.add_argument("--ida-dir", help="IDA installation directory")
    launch.add_argument("--headless", action="store_true", help="Pass IDA's autonomous-analysis flag")
    launch.add_argument("--wait", action="store_true", help="Wait until the bridge responds")
    launch.add_argument("--wait-timeout", type=float, default=120)

    headless = sub.add_parser("headless", help="Open a binary in a managed background IDA session (idalib/idat)")
    headless.add_argument("binary", nargs="?", help="Binary or .i64/.idb to open (omit with --check)")
    headless.add_argument("--mode", choices=("prefer_headless", "prefer_gui", "idalib", "idat", "gui"),
                          default="prefer_headless", help="Session backend preference (default: prefer_headless)")
    headless.add_argument("--no-wait-analysis", action="store_true", help="Return before auto-analysis completes")
    headless.add_argument("--idle-timeout", type=int, default=None,
                          help="Close the session after N idle seconds (0 disables; default 3600, GUI 0)")
    headless.add_argument("--ida-dir", help="IDA installation directory")
    headless.add_argument("--startup-timeout", type=float, default=180, help="Seconds to wait for the bridge")
    headless.add_argument("--check", action="store_true", help="Report idalib/idat availability and exit")

    headless_close = sub.add_parser("headless-close", help="Close a managed session by port, PID or binary name")
    headless_close.add_argument("target")
    headless_close.add_argument("--no-save", action="store_true", help="Discard unsaved database changes")
    headless_close.add_argument("--close-timeout", type=float, default=None,
                                help="Seconds to wait for exit (default 300 with save, 60 without)")
    headless_close.add_argument("--force", action="store_true", help="Terminate the process if it does not exit")

    mcp_config = sub.add_parser("mcp-config", help="Generate or install the MCP server entry for a client")
    mcp_config.add_argument("--client", required=True,
                            choices=("claude", "cursor", "windsurf", "cline", "codex", "antigravity"))
    mcp_config.add_argument("--mode", default="compact", choices=("compact", "static", "full"),
                            help="MCP tool exposure profile (default: compact)")
    mcp_config.add_argument("--toolsets", default=None,
                            help="Optional comma-separated toolset filter (e.g. sessions,navigation,decompiler,types)")
    mcp_config.add_argument("--install", action="store_true", help="Merge the entry into the client's config file")
    mcp_config.add_argument("--config", default=None, help="Explicit config file path override")
    mcp_config.add_argument("--name", default="ida-bridge", help="Server key in the config (default: ida-bridge)")
    mcp_config.add_argument("--python", default=None, help="Interpreter for the MCP server (default: this one)")

    int_conv = sub.add_parser("int-convert", help="Exact hex/dec/signed/endianness/float conversions (offline)")
    int_conv.add_argument("values", nargs="+", help="Values such as 0x7fffffff, -1, 'de ad be ef', 1.5")
    int_conv.add_argument("--size", type=int, default=0, choices=(0, 1, 2, 4, 8, 16), help="Force byte width")
    return parser


def _dispatch(client: BridgeClient, args: argparse.Namespace) -> Dict[str, Any]:
    command = args.command
    if command == 'doctor':
        ping = client.ping()
        info = client.info() if ping.get('status') == 'ok' else {'error': 'Bridge offline'}
        files = {'plugin': PLUGIN_SOURCE.is_file(), 'schema': SCHEMA_SOURCE.is_file()}
        return {'success': all(files.values()) and not info.get('error') and info.get('success') is not False,
                'python': sys.executable, 'runtime_files': files, 'bridge': ping, 'database': info}
    if command == "ping":
        return client.ping()
    if command == "info":
        return client.info()
    if command == "imports":
        return client.get("/api/imports")
    if command == "exports":
        return client.get("/api/exports")
    if command == "schema":
        return client.get("/api/schema")
    if command == "classes":
        return client.classes()
    if command == "dbg-status":
        return client.dbg_status()
    if command == "dbg-regs":
        return client.dbg_regs()
    if command == "dbg-bps":
        return client.dbg_breakpoints()
    if command == "dbg-modules":
        return client.dbg_modules()
    if command == "dbg-memmap":
        return client.dbg_memory_map()
    if command == "dbg-threads":
        return client.dbg_threads()
    if command == "dbg-stack":
        return client.dbg_stack()
    if command == "dbg-events":
        return client.dbg_events()
    if command == "instances":
        res = client.list_instances()
        if isinstance(res, dict) and "error" not in res:
            return {"success": True, "active_url": client.base_url, **res}
        return res
    if command == "evidence":
        payload_ev: Dict[str, Any] = {"ea": args.ea, "notes": args.notes}
        res = client.post("/api/dbg/evidence", payload_ev)
        if res.get("error") == "Bridge is configured read-only":
            ev_params = {"ea": args.ea} if args.ea else {}
            res = client.get("/api/dbg/evidence", **ev_params)
            if not res.get("error") and args.notes:
                res["notes"] = args.notes
        if args.notes and not res.get("error") and "notes" not in res:
            res["notes"] = args.notes
        if args.save and not res.get("error") and res.get("success") is not False:
            from core.secure_fs import validate_user_file_path

            out_file = validate_user_file_path(args.save)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
            res["saved_to"] = str(out_file)
        return res
    if command == "functions":
        return client.functions(limit=args.limit, offset=args.offset)
    if command == "strings":
        return client.strings(args.filter, limit=args.limit, offset=args.offset)
    if command in ("decompile", "pseudocode"):
        return client.decompile(args.ea)
    if command == "xrefs":
        return client.xrefs_to(args.ea)
    if command in ("callers", "callees"):
        ea = client.path_component(args.ea)
        return client.get(f"/api/function/{ea}/{command}")
    if command == "rename-func":
        return client.rename_func(args.ea, args.name)
    if command == "exec":
        return client.exec_python(_read_script(args.code, args.file))
    if command == "api":
        if args.method.upper() == "GET":
            payload = _parse_params(args.param)
        else:
            if args.param:
                raise ValueError("--param is only valid for GET requests")
            payload = _parse_json_object(args.body, "--body")
        return client.call_api(args.method, args.path, payload)
    if command == "wait":
        return _wait_for_bridge(client, args.wait_timeout)
    return {"error": f"Unsupported command: {command}", "success": False}


def _launch(args: argparse.Namespace, client: BridgeClient) -> Dict[str, Any]:
    from core import headless as headless_mod

    try:
        target = headless_mod.validate_binary_path(args.binary)
    except headless_mod.HeadlessError as exc:
        return {"error": str(exc), "success": False}
    ida_executable = find_ida(args.ida_dir)
    if not ida_executable:
        return {"error": "IDA Pro not found. Pass --ida-dir or set IDA_DIR.", "success": False}

    command = [ida_executable]
    if args.headless:
        command.append("-A")
    command.append(str(target))
    # Both executable and binary paths were resolved and validated above.
    environment = os.environ.copy()
    if args.wait:
        environment['IDA_BRIDGE_AUTOSTART'] = '1'
    process = subprocess.Popen(command, env=environment,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0) if args.headless else 0)  # nosec B603
    result = {"success": True, "status": "launched", "pid": process.pid, "ida": ida_executable}
    if args.wait:
        result["bridge"] = _wait_for_bridge(client, args.wait_timeout)
        if result["bridge"].get("error"):
            result["success"] = False
    return result


def _offline_command(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """Commands that never talk to an already-running bridge."""
    if args.command == "headless":
        from core import headless as headless_mod

        if args.check:
            return headless_mod.status()
        if not args.binary:
            raise ValueError("Provide a binary path or --check")
        try:
            return headless_mod.open_session(
                args.binary, mode=args.mode, auto_wait_analysis=not args.no_wait_analysis,
                idle_timeout_sec=args.idle_timeout, ida_dir=args.ida_dir, startup_timeout=args.startup_timeout)
        except headless_mod.HeadlessError as exc:
            return {"success": False, "error": str(exc)}
    if args.command == "headless-close":
        from core import headless as headless_mod

        try:
            return headless_mod.close_session(args.target, save=not args.no_save, timeout=args.close_timeout,
                                              force=args.force)
        except headless_mod.HeadlessError as exc:
            return {"success": False, "error": str(exc)}
    if args.command == "mcp-config":
        from core.mcp_config import configure

        return configure(args.client, install=args.install, config_path=args.config, name=args.name,
                         python=args.python, mode=args.mode, toolsets=args.toolsets)
    if args.command == "int-convert":
        from core.int_convert import convert_values

        result = convert_values(list(args.values), args.size)
        result["success"] = result["errors"] == 0
        return result
    return None


_TOP_VALUE_FLAGS = ("--url", "--timeout", "--token", "--token-file")
_TOP_BOOL_FLAGS = ("-h", "--help", "--version", "--compact")


def _normalize_int_convert_argv(argv_list: list[str]) -> list[str]:
    """Normalize 'int-convert' arguments so negative literals and trailing '--size' parse cleanly."""
    i = 0
    n = len(argv_list)
    while i < n:
        tok = argv_list[i]
        if tok in _TOP_BOOL_FLAGS:
            i += 1
        elif tok in _TOP_VALUE_FLAGS:
            i += 2
        elif any(tok.startswith(flag + "=") for flag in _TOP_VALUE_FLAGS):
            i += 1
        elif tok.startswith("-"):
            return argv_list
        else:
            break
    if i >= n or argv_list[i] != "int-convert":
        return argv_list

    prefix = list(argv_list[:i + 1])
    rest = argv_list[i + 1:]
    opts: list[str] = []
    values: list[str] = []
    j = 0
    while j < len(rest):
        tok = rest[j]
        if tok == "--":
            values.extend(rest[j + 1:])
            break
        if tok in ("-h", "--help"):
            opts.append(tok)
            j += 1
        elif tok == "--size" and j + 1 < len(rest):
            opts.extend((tok, rest[j + 1]))
            j += 2
        elif tok == "--size":
            opts.append(tok)
            j += 1
        elif tok.startswith("--size="):
            opts.append(tok)
            j += 1
        else:
            values.append(tok)
            j += 1
    if values:
        return prefix + opts + ["--"] + values
    return prefix + opts


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(_normalize_int_convert_argv(raw_argv))
    try:
        offline = _offline_command(args)
        if offline is not None:
            return format_output(offline, args.compact)

        if args.command == "install-skill":
            result = install_skill(runtime=args.runtime, dest=args.dest, force=args.force)
            return format_output(result, args.compact)

        if args.command == "install-plugin":
            if getattr(args, "user", False):
                result = install_plugin("", force=args.force, plugin_dir_override=_user_plugin_directory())
            else:
                ida_executable = find_ida(args.ida_dir)
                if not ida_executable:
                    result = {"error": "IDA Pro not found. Pass --ida-dir, set IDA_DIR, or use --user.", "success": False}
                else:
                    result = install_plugin(ida_executable, force=args.force)
            return format_output(result, args.compact)

        with BridgeClient(
            url=args.url,
            timeout=args.timeout,
            token=args.token,
            token_file=args.token_file,
        ) as client:
            result = _launch(args, client) if args.command == "launch" else _dispatch(client, args)
        return format_output(result, args.compact)
    except (OSError, ValueError) as exc:
        return format_output({"error": str(exc), "success": False}, args.compact)


if __name__ == "__main__":
    raise SystemExit(main())
