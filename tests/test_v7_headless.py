"""Headless session supervisor (core/headless.py) without a real IDA installation."""
import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

from core import headless
from core.client import BridgeClient


@pytest.fixture
def registry(tmp_path, monkeypatch):
    path = tmp_path / "instances.json"
    monkeypatch.setenv("IDA_BRIDGE_INSTANCES_FILE", str(path))

    def write(entries):
        path.write_text(json.dumps(entries), encoding="utf-8")

    write({})
    return write


@pytest.fixture
def binary(tmp_path):
    target = tmp_path / "target.exe"
    target.write_bytes(b"MZ" + b"\x00" * 64)
    return target


# ─── validate_binary_path ────────────────────────────────────────────────────

def test_validate_binary_path_accepts_regular_file(binary):
    resolved = headless.validate_binary_path(str(binary))
    assert resolved == binary.resolve() and resolved.is_absolute()
    assert headless.validate_binary_path(f"  {binary}  ") == binary.resolve()


@pytest.mark.parametrize("raw,message", [
    ("", "non-empty"), ("   ", "non-empty"), (None, "non-empty"), (123, "non-empty"),
    ("bad\x00name", "non-empty"), ("x" * 4097, "non-empty"),
])
def test_validate_binary_path_rejects_bad_strings(raw, message):
    with pytest.raises(headless.HeadlessError, match=message):
        headless.validate_binary_path(raw)


def test_validate_binary_path_rejects_missing_and_directories(tmp_path):
    with pytest.raises(headless.HeadlessError, match="Binary not found"):
        headless.validate_binary_path(str(tmp_path / "missing.exe"))
    with pytest.raises(headless.HeadlessError, match="Not a regular file"):
        headless.validate_binary_path(str(tmp_path))


@pytest.mark.parametrize("name", [".ph4ntom_ida_bridge_token", ".ph4ntom_ida_bridge_token_13371",
                                  ".PH4NTOM_IDA_INSTANCES.JSON"])
def test_validate_binary_path_refuses_credential_files(tmp_path, name):
    secret = tmp_path / name
    secret.write_text("secret", encoding="utf-8")
    with pytest.raises(headless.HeadlessError, match="credential"):
        headless.validate_binary_path(str(secret))
    # Even when the name does not exist yet, the check happens before resolution.
    with pytest.raises(headless.HeadlessError, match="credential"):
        headless.validate_binary_path(str(tmp_path / "sub" / ".ph4ntom_ida_bridge_token"))


# ─── _child_env / _build_command ─────────────────────────────────────────────

@pytest.fixture
def install(tmp_path):
    root = tmp_path / "IDA Professional 9.5"
    (root / "idalib" / "python").mkdir(parents=True)
    return root


@pytest.fixture
def hostile_env(monkeypatch):
    existing_pypath = "C:/existing" if os.name == "nt" else "/existing"
    for key, value in {"IDA_BRIDGE_DISABLE_AUTH": "1", "IDA_BRIDGE_TOKEN_FILE": "C:/evil/token",
                       "IDA_BRIDGE_TOKEN": "leak", "IDA_BRIDGE_URL": "http://127.0.0.1:1",
                       "IDA_BRIDGE_PORT": "1", "IDA_BRIDGE_MANAGED_SESSION": "0",
                       "IDA_BRIDGE_SESSION_MODE": "gui", "IDA_BRIDGE_IDLE_TIMEOUT": "5",
                       "IDA_BRIDGE_PLUGIN_PATH": "C:/evil.py", "IDA_BRIDGE_AUTOSTART": "1",
                       "PYTHONPATH": existing_pypath}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("IDA_BRIDGE_ALLOW_EXEC", raising=False)


@pytest.mark.parametrize("mode", ["idalib", "idat", "gui"])
def test_child_env_strips_auth_overrides(install, hostile_env, mode):
    env = headless._child_env(mode, 13377, 900, install)
    for key in ("IDA_BRIDGE_DISABLE_AUTH", "IDA_BRIDGE_TOKEN_FILE", "IDA_BRIDGE_TOKEN", "IDA_BRIDGE_URL",
                "IDA_BRIDGE_ALLOW_EXEC"):
        assert key not in env, key
    assert env["IDA_BRIDGE_PORT"] == "13377"
    assert env["IDA_BRIDGE_MANAGED_SESSION"] == "1"
    assert env["IDA_BRIDGE_SESSION_MODE"] == mode
    assert env["IDA_BRIDGE_IDLE_TIMEOUT"] == "900"
    assert all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    if mode == "gui":
        assert env["IDA_BRIDGE_AUTOSTART"] == "1" and "IDA_BRIDGE_PLUGIN_PATH" not in env
    else:
        assert "IDA_BRIDGE_AUTOSTART" not in env
        assert Path(env["IDA_BRIDGE_PLUGIN_PATH"]) == headless.plugin_source()
    if mode == "idalib":
        expected_existing = "C:/existing" if os.name == "nt" else "/existing"
        assert env["IDADIR"] == str(install)
        assert env["PYTHONPATH"].split(os.pathsep) == [str(install / "idalib" / "python"), expected_existing]
    if mode == "idat":
        assert env["TVHEADLESS"] == "1"


def test_child_env_does_not_mutate_parent_environment(install, hostile_env):
    before = dict(os.environ)
    headless._child_env("idalib", 13377, 0, install)
    assert dict(os.environ) == before


def test_build_command_is_argument_list_without_shell(install, binary, monkeypatch):
    components = {"install_dir": str(install), "gui": str(install / "ida.exe"), "idat": str(install / "idat.exe"),
                  "idalib": str(install / "idalib.dll")}
    idalib_cmd, notes = headless._build_command("idalib", binary, 13377, install, components)
    assert isinstance(idalib_cmd, list) and all(isinstance(part, str) for part in idalib_cmd)
    assert idalib_cmd[1] == str(headless.WORKER_SCRIPT)
    assert idalib_cmd[2:6] == ["--binary", str(binary), "--port", "13377"]
    assert idalib_cmd[6:] == ["--plugin", str(headless.plugin_source())] and notes == {}

    idat_cmd, _ = headless._build_command("idat", binary, 13377, install, components)
    assert idat_cmd == [components["idat"], "-A", '-S"' + str(headless.WORKER_SCRIPT) + '"', str(binary)]
    assert headless.WORKER_SCRIPT.name == "session_worker.py" and headless.WORKER_SCRIPT.is_file()

    monkeypatch.setattr(headless, "installed_plugin", lambda _install: None)
    gui_cmd, gui_notes = headless._build_command("gui", binary, 13377, install, components)
    assert gui_cmd == [components["gui"], "-A", '-S"' + str(headless.plugin_source()) + '"', str(binary)]
    assert gui_notes == {"plugin": "script"}
    monkeypatch.setattr(headless, "installed_plugin", lambda _install: Path("C:/plugins/ph4ntom_ida_bridge.py"))
    gui_cmd, gui_notes = headless._build_command("gui", binary, 13377, install, components)
    assert gui_cmd == [components["gui"], "-A", str(binary)] and gui_notes["plugin"].endswith("ph4ntom_ida_bridge.py")

    missing = dict(components, idat=None, gui=None)
    with pytest.raises(headless.HeadlessError, match="idat executable not found"):
        headless._build_command("idat", binary, 13377, install, missing)
    with pytest.raises(headless.HeadlessError, match="GUI executable not found"):
        headless._build_command("gui", binary, 13377, install, missing)


def test_spawn_never_uses_shell(monkeypatch, tmp_path):
    seen = {}

    class FakePopen:
        def __init__(self, command, **kwargs):
            seen["command"], seen["kwargs"] = command, kwargs
            self.pid = 1

    monkeypatch.setattr(headless.subprocess, "Popen", FakePopen)
    with open(tmp_path / "log", "ab") as log:
        headless._spawn(["idat.exe", "-A", "x"], {"A": "1"}, tmp_path, log, gui=False)
    assert seen["command"] == ["idat.exe", "-A", "x"]
    assert "shell" not in seen["kwargs"] and seen["kwargs"]["stdin"] == subprocess.DEVNULL
    assert seen["kwargs"]["env"] == {"A": "1"} and seen["kwargs"]["close_fds"] is True


# ─── resolve_mode ────────────────────────────────────────────────────────────

FULL = {"install_dir": "x", "gui": "ida.exe", "idat": "idat.exe", "idalib": "idalib.dll"}


@pytest.mark.parametrize("probe,mode,components,expected,tried_fragment", [
    ((True, "9.5"), "prefer_headless", FULL, "idalib", None),
    ((True, "9.5"), "idalib", FULL, "idalib", None),
    ((False, "no python"), "prefer_headless", FULL, "idat", "idalib unavailable: no python"),
    ((False, "no python"), "prefer_headless", dict(FULL, idat=None), "gui", "falling back to supervised GUI"),
    ((False, "x"), "idat", FULL, "idat", None),
    ((False, "x"), "prefer_gui", FULL, "gui", None),
    ((False, "x"), "prefer_gui", dict(FULL, gui=None), "idat", "GUI executable not found"),
    ((False, "x"), "gui", FULL, "gui", None),
])
def test_resolve_mode_fallbacks(monkeypatch, probe, mode, components, expected, tried_fragment):
    monkeypatch.setattr(headless, "probe_idalib", lambda install, python=None: probe)
    chosen, tried = headless.resolve_mode(mode, Path("C:/IDA"), components)
    assert chosen == expected
    if tried_fragment:
        assert any(tried_fragment in item for item in tried)
    else:
        assert tried == []


@pytest.mark.parametrize("mode,components,message", [
    ("idalib", FULL, "idalib unavailable"),
    ("idat", dict(FULL, idat=None), "idat executable not found"),
    ("prefer_headless", dict(FULL, idat=None, gui=None), "idat executable not found"),
    ("prefer_gui", dict(FULL, idat=None, gui=None), "GUI executable not found"),
    ("bogus", FULL, "mode must be one of"),
])
def test_resolve_mode_errors(monkeypatch, mode, components, message):
    monkeypatch.setattr(headless, "probe_idalib", lambda install, python=None: (False, "missing"))
    with pytest.raises(headless.HeadlessError, match=message):
        headless.resolve_mode(mode, Path("C:/IDA"), components)


def test_probe_idalib_without_library_does_not_spawn(tmp_path, monkeypatch):
    monkeypatch.setattr(headless.subprocess, "run", lambda *a, **k: pytest.fail("must not spawn"))
    assert headless.probe_idalib(tmp_path, python="python") == (False, "idalib library not present in the IDA installation")


# ─── Registry, ports, reuse ──────────────────────────────────────────────────

def _entry(port, **extra):
    item = {"port": port, "url": f"http://127.0.0.1:{port}", "pid": os.getpid(), "filename": "target.exe",
            "managed": True, "session_mode": "idalib"}
    item.update(extra)
    return item


def test_choose_free_port_skips_registered_and_busy_ports(registry, monkeypatch):
    port = headless.choose_free_port()
    assert headless.PORT_FIRST <= port <= headless.PORT_LAST
    registry({"13370": _entry(13370), "13371": _entry(13371, pid=2 ** 31 - 2)})  # second entry is dead
    monkeypatch.setattr(headless, "_port_is_free", lambda port: True)
    assert headless.choose_free_port() == 13371
    monkeypatch.setattr(headless, "_port_is_free", lambda port: port == 13385)
    assert headless.choose_free_port() == 13385
    monkeypatch.setattr(headless, "_port_is_free", lambda port: False)
    with pytest.raises(headless.HeadlessError, match="No free bridge port"):
        headless.choose_free_port()


def test_port_is_free_detects_bound_socket():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        assert headless._port_is_free(sock.getsockname()[1]) is False


def test_token_candidates_follow_plugin_naming():
    assert [p.name for p in headless._token_candidates(13370)] == [".ph4ntom_ida_bridge_token"] * 2
    assert [p.name for p in headless._token_candidates(13377)] == [".ph4ntom_ida_bridge_token_13377"] * 2


def test_find_and_resolve_instances(registry, binary, tmp_path):
    registry({"13372": _entry(13372, filepath=str(binary)),
              "13373": _entry(13373, filename="other.dll", filepath=str(tmp_path / "other.dll"),
                              idb_path=str(tmp_path / "other.i64"))})
    assert headless.find_instance_for_binary(binary)["port"] == 13372
    assert headless.find_instance_for_binary(tmp_path / "other.i64")["port"] == 13373
    assert headless.find_instance_for_binary(tmp_path / "nope.exe") is None
    assert headless.resolve_instance("13373")["filename"] == "other.dll"
    assert headless.resolve_instance(str(os.getpid()))["port"] == 13372
    assert headless.resolve_instance("OTHER.DLL")["port"] == 13373
    assert headless.resolve_instance("oth")["port"] == 13373
    assert headless.resolve_instance("") is None and headless.resolve_instance("13999") is None


def test_corrupt_registry_is_treated_as_empty(registry, tmp_path):
    Path(os.environ["IDA_BRIDGE_INSTANCES_FILE"]).write_text("{broken", encoding="utf-8")
    assert headless.list_live_instances() == []


def test_open_session_reuses_live_instance_without_launching(registry, binary, monkeypatch):
    registry({"13399": _entry(13399, filepath=str(binary), session_mode="idat")})
    monkeypatch.setattr(headless, "_ping_ok", lambda item: item["port"] == 13399)
    monkeypatch.setattr(headless, "find_ida_install", lambda *a: pytest.fail("must not look for IDA"))
    result = headless.open_session(str(binary), mode="idalib")
    assert result["success"] is True and result["reused"] is True and result["mode"] == "idat"
    assert result["instance"]["port"] == 13399 and result["instance"]["managed"] is True


def test_open_session_reuses_interactive_gui_instance(registry, binary, monkeypatch):
    registry({"13370": _entry(13370, filepath=str(binary), managed=False, session_mode=None)})
    monkeypatch.setattr(headless, "_ping_ok", lambda item: True)
    result = headless.open_session(str(binary))
    assert result["reused"] is True and result["mode"] == "gui"


def test_open_session_does_not_reuse_dead_bridge(registry, binary, monkeypatch):
    registry({"13399": _entry(13399, filepath=str(binary))})
    monkeypatch.setattr(headless, "_ping_ok", lambda item: False)
    monkeypatch.setattr(headless, "find_ida_install", lambda *a: None)
    with pytest.raises(headless.HeadlessError, match="installation not found"):
        headless.open_session(str(binary))


@pytest.mark.parametrize("kwargs,message", [
    ({"idle_timeout_sec": True}, "idle_timeout_sec must be an integer"),
    ({"idle_timeout_sec": -1}, "between 0"),
    ({"idle_timeout_sec": 7 * 86400 + 1}, "between 0"),
    ({"auto_wait_analysis": "yes"}, "auto_wait_analysis"),
    ({"mode": "turbo"}, "mode must be one of"),
])
def test_open_session_argument_validation(registry, binary, kwargs, message):
    with pytest.raises(headless.HeadlessError, match=message):
        headless.open_session(str(binary), **kwargs)


# ─── Simulated launch (no real IDA) ──────────────────────────────────────────

class _FakeProcess:
    def __init__(self, pid=4242, code=None):
        self.pid, self.code = pid, code

    def poll(self):
        return self.code


class _FakeBridge:
    def __init__(self, session_pid, echo_nonce=True):
        self.session_pid = session_pid
        self.echo_nonce = echo_nonce
        self.nonce = None
        self.paths = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ping(self, timeout=None):
        return {"status": "ok", "managed_session": True, "dynamic_exec_enabled": False}

    def get(self, path, **params):
        self.paths.append(path)
        if path == "/api/session":
            return {"pid": self.session_pid, "nonce": self.nonce if self.echo_nonce else "foreign"}
        return {"success": True}

    def info(self):
        return {"filename": "target.exe", "processor": "metapc", "bitness": 64, "func_count": 12}


@pytest.fixture
def launch(registry, monkeypatch, tmp_path):
    state = {"spawned": [], "terminated": [], "bridge": _FakeBridge(4242), "process": _FakeProcess()}
    components = {"install_dir": str(tmp_path), "gui": None, "idat": str(tmp_path / "idat.exe"), "idalib": None}
    monkeypatch.setattr(headless, "find_ida_install", lambda ida_dir=None: tmp_path)
    monkeypatch.setattr(headless, "ida_components", lambda install: components)
    monkeypatch.setattr(headless, "probe_idalib", lambda install, python=None: (False, "absent"))
    monkeypatch.setattr(headless, "choose_free_port", lambda: 13388)
    log_path = tmp_path / "session.log"
    log_path.write_bytes(b"IDA said hello\n")
    monkeypatch.setattr(headless, "_open_private_log", lambda port: (log_path, open(log_path, "ab")))

    def spawn(command, env, cwd, log_handle, gui):
        state["spawned"].append((command, env, cwd, gui))
        state["bridge"].nonce = env.get("IDA_BRIDGE_SESSION_NONCE")
        return state["process"]

    monkeypatch.setattr(headless, "_session_dir", lambda: tmp_path / "sessions")

    monkeypatch.setattr(headless, "_spawn", spawn)
    monkeypatch.setattr(headless, "_client_for", lambda port, timeout=10.0: state["bridge"])
    monkeypatch.setattr(headless, "_terminate_pid", lambda pid: state["terminated"].append(pid))
    monkeypatch.setattr(headless.time, "sleep", lambda seconds: None)
    return state


def test_open_session_launches_idat_when_idalib_missing(launch, binary):
    result = headless.open_session(str(binary), mode="prefer_headless", idle_timeout_sec=120)
    assert result["success"] is True and result["reused"] is False and result["mode"] == "idat"
    assert result["port"] == 13388 and result["pid"] == 4242 and result["idle_timeout_sec"] == 120
    assert any("idalib unavailable" in item for item in result["fallbacks"])
    assert result["analysis"] == "complete" and result["database"]["func_count"] == 12
    assert result["exec_enabled"] is False
    (command, env, cwd, gui), = launch["spawned"]
    assert command[1:3] == ["-A", '-S"' + str(headless.WORKER_SCRIPT) + '"'] and gui is False
    assert env["IDA_BRIDGE_MANAGED_SESSION"] == "1" and env["IDA_BRIDGE_PORT"] == "13388"
    # Children never run with the (possibly hostile) sample directory as cwd.
    assert cwd == headless._session_dir() and cwd != binary.resolve().parent
    assert len(env["IDA_BRIDGE_SESSION_NONCE"]) == 32
    assert launch["bridge"].paths[:2] == ["/api/session", "/api/wait-analysis"]


def test_open_session_reports_early_exit_with_log_tail(launch, binary):
    launch["process"].code = 3
    result = headless.open_session(str(binary), mode="idat")
    assert result["success"] is False and "exited with code 3" in result["error"]
    assert "IDA said hello" in result["log_tail"] and launch["terminated"] == []


def test_open_session_refuses_bridge_owned_by_another_process(launch, binary, monkeypatch):
    launch["bridge"] = _FakeBridge(session_pid=9999, echo_nonce=False)  # a foreign bridge on the chosen port
    ticks = iter(range(0, 10000, 2))
    monkeypatch.setattr(headless.time, "monotonic", lambda: float(next(ticks)))
    result = headless.open_session(str(binary), mode="idat", startup_timeout=5)
    assert result["success"] is False and "did not become ready" in result["error"]
    assert launch["terminated"] == [4242]


# ─── close_session ───────────────────────────────────────────────────────────

class _CloseClient(BridgeClient):
    alive = {}
    posted = []
    response = {"success": True, "closing": True, "saved": None}
    dies_on_close = True

    def __init__(self, url=None, timeout=10.0, token=None, token_file=None, **kwargs):
        self.base_url, self.timeout = url, timeout

    def close(self):
        pass

    @staticmethod
    def _validated_registry_token_path(raw):
        return "token-file"

    def post(self, path, data=None, timeout=None):
        _CloseClient.posted.append((path, data))
        if _CloseClient.dies_on_close:
            _CloseClient.alive.clear()
        return dict(_CloseClient.response)

    @staticmethod
    def _is_pid_alive(pid):
        return _CloseClient.alive.get(int(pid), False)


@pytest.fixture
def closer(registry, monkeypatch):
    _CloseClient.alive = {777001: True}
    _CloseClient.posted = []
    _CloseClient.response = {"success": True, "closing": True, "saved": None}
    _CloseClient.dies_on_close = True
    monkeypatch.setattr(headless, "BridgeClient", _CloseClient)
    terminated = []

    def terminate(pid):
        terminated.append(pid)
        _CloseClient.alive.clear()

    monkeypatch.setattr(headless, "_terminate_pid", terminate)
    registry({"13380": _entry(13380, pid=777001)})
    return registry, terminated


def test_close_session_refuses_non_managed_entries(closer):
    write, terminated = closer
    write({"13380": _entry(13380, pid=777001, managed=False)})
    with pytest.raises(headless.HeadlessError, match="interactive"):
        headless.close_session("13380", save=False)
    assert _CloseClient.posted == [] and terminated == []
    with pytest.raises(headless.HeadlessError, match="No live IDA session"):
        headless.close_session("13999")
    with pytest.raises(headless.HeadlessError, match="booleans"):
        headless.close_session("13380", save="no")


def test_close_session_graceful(closer):
    _, terminated = closer
    result = headless.close_session("13380", save=False, timeout=2)
    assert result["success"] is True and result["graceful"] is True and result["forced"] is False
    assert _CloseClient.posted == [("/api/session/close", {"save": False})] and terminated == []


def test_close_session_keeps_session_open_when_save_fails(closer):
    _, terminated = closer
    _CloseClient.dies_on_close = False
    _CloseClient.response = {"success": False, "error": "IDA refused to save the database; session left open"}
    result = headless.close_session("13380", save=True, timeout=2)
    assert result["success"] is False and "save=false" in result["hint"] and terminated == []


def test_close_session_forces_unresponsive_managed_process(closer):
    _, terminated = closer
    _CloseClient.dies_on_close = False
    result = headless.close_session("target.exe", save=False, timeout=1, force=True)
    assert result["success"] is True and result["forced"] is True and result["graceful"] is False
    assert terminated == [777001]
    _CloseClient.alive = {777001: True}
    no_force = headless.close_session("13380", save=False, timeout=1, force=False)
    assert no_force["success"] is False and "still running" in no_force["error"]
    assert terminated == [777001]  # no second termination without force=True


def test_installed_plugin_rejects_pre_v7_plugin_and_omits_autostart_for_script_fallback(tmp_path, binary, monkeypatch):
    install = tmp_path / "IDA"
    plugins_dir = install / "plugins"
    plugins_dir.mkdir(parents=True)
    monkeypatch.setenv("IDAUSR", str(tmp_path / "empty_idausr"))

    legacy = plugins_dir / "ph4ntom_ida_bridge.py"
    legacy.write_text('BRIDGE_VERSION = "6.4.0"\n', encoding="utf-8")
    assert headless.installed_plugin(install) is None

    components = {"install_dir": str(install), "gui": str(install / "ida.exe"), "idat": None, "idalib": None}
    cmd, notes = headless._build_command("gui", binary, 13377, install, components)
    assert notes == {"plugin": "script"}
    env_script = headless._child_env("gui", 13377, 0, install, script_plugin=True)
    assert "IDA_BRIDGE_AUTOSTART" not in env_script

    legacy.write_text(headless.plugin_source().read_text(encoding="utf-8"), encoding="utf-8")
    assert headless.installed_plugin(install) == legacy.resolve()
    env_installed = headless._child_env("gui", 13377, 0, install, script_plugin=False)
    assert env_installed["IDA_BRIDGE_AUTOSTART"] == "1"


def test_terminate_pid_waits_until_spawned_process_exits():
    import sys as _sys
    code = (
        "import subprocess, sys, time; "
        "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        "print(c.pid, flush=True); "
        "time.sleep(60)"
    )
    proc = subprocess.Popen([_sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    child_pid = int(proc.stdout.readline().strip())
    try:
        headless._terminate_pid(proc.pid)
        assert not BridgeClient._is_pid_alive(proc.pid)
        assert not BridgeClient._is_pid_alive(child_pid)
    finally:
        for pid in (child_pid, proc.pid):
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)


def test_session_worker_signal_exit_never_saves_when_read_only(monkeypatch):
    import signal as _signal
    import threading as _threading
    import types as _types
    from core import session_worker

    fake_plugin = _types.SimpleNamespace(
        READ_ONLY=True,
        _MAIN_THREAD_EXECUTOR=None,
        _SESSION_EXIT_HOOK=None,
        start_server=lambda port=None: None,
        stop_server=lambda: None,
    )
    captured_handlers = {}
    monkeypatch.setattr(session_worker, "_load_plugin", lambda path: fake_plugin)
    monkeypatch.setattr(session_worker.signal, "signal", lambda sig, fn: captured_handlers.setdefault(sig, fn))

    def trigger_sigterm():
        while not captured_handlers:
            _threading.Event().wait(0.01)
        next(iter(captured_handlers.values()))(_signal.SIGTERM, None)

    t = _threading.Thread(target=trigger_sigterm, daemon=True)
    t.start()
    save_flag = session_worker.serve("dummy_plugin.py", 13370, "idalib")
    t.join(2)
    assert save_flag is False


def test_round2_gui_open_session_waits_for_cache_generation_to_settle(launch, binary, monkeypatch):
    gens = iter([844, 1094, 1207, 1207, 1207])
    done_flags = iter([False, True, True, True, True])
    seen_generations = []

    orig_get = launch["bridge"].get

    def gui_get(path, **params):
        if path == "/api/cache":
            g = next(gens, 1207)
            seen_generations.append(g)
            return {"generation": g}
        return orig_get(path, **params)

    def gui_info():
        return {"filename": "target.exe", "processor": "metapc", "bitness": 64,
                "func_count": 79, "analysis_done": next(done_flags, True)}

    launch["bridge"].get = gui_get
    launch["bridge"].info = gui_info
    components = {"install_dir": "C:/IDA", "gui": "C:/IDA/ida.exe", "idat": None, "idalib": None}
    monkeypatch.setattr(headless, "ida_components", lambda install: components)
    monkeypatch.setattr(headless, "installed_plugin", lambda install: Path("C:/IDA/plugins/ph4ntom_ida_bridge.py"))

    res = headless.open_session(str(binary), mode="gui", auto_wait_analysis=True)
    assert res["success"] is True and res["mode"] == "gui"
    assert seen_generations[-2:] == [1207, 1207]
    assert res["database"]["analysis_done"] is True



