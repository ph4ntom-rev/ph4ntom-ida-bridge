"""Headless host for ph4ntom IDA Bridge sessions (spawned by core/headless.py).

Two entry modes share one kernel-thread loop:

* idalib  -- ``python session_worker.py --binary <file> --port <n> --plugin <path>``
  imports ``idapro`` (IDA as a library), opens the database and serves it.
* idat    -- executed by ``idat -A -S"session_worker.py"`` with
  ``IDA_BRIDGE_PORT`` / ``IDA_BRIDGE_PLUGIN_PATH`` in the environment. In
  TVHEADLESS mode idat exits as soon as its startup scripts return, so the
  script keeps the kernel thread alive by serving requests until the session
  is closed.

The IDA kernel is single-threaded in both modes: HTTP threads hand their
callbacks to this loop through the plugin's ``_MAIN_THREAD_EXECUTOR`` hook
instead of ``ida_kernwin.execute_sync``.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import queue
import signal
import sys
import threading


def _load_plugin(path):
    spec = importlib.util.spec_from_file_location("ph4ntom_ida_bridge_session", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load bridge plugin from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["ph4ntom_ida_bridge_session"] = module
    spec.loader.exec_module(module)
    return module


def serve(plugin_path, port, label):
    """Start the bridge and pump kernel-thread callbacks until a close request; returns save flag."""
    plugin = _load_plugin(os.path.abspath(plugin_path))
    tasks = queue.Queue()
    stop = threading.Event()
    loop_exited = threading.Event()
    read_only = bool(getattr(plugin, "READ_ONLY", False))
    save_on_exit = [not read_only]
    kernel_thread = threading.get_ident()

    def executor(wrapper, write):
        if threading.get_ident() == kernel_thread:
            wrapper()
            return 0
        if stop.is_set():
            return -1
        done = threading.Event()

        def task():
            try:
                wrapper()
            finally:
                done.set()

        tasks.put(task)
        while not done.wait(0.25):
            if loop_exited.is_set():
                return -1
        return 0

    def exit_hook(save=True):
        save_on_exit[0] = bool(save)
        stop.set()

    def on_signal(signum, frame):  # pragma: no cover - platform signal delivery
        stop.set()

    if threading.current_thread() is threading.main_thread():
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                try:
                    signal.signal(getattr(signal, name), on_signal)
                except (OSError, ValueError):
                    pass

    plugin._MAIN_THREAD_EXECUTOR = executor
    plugin._SESSION_EXIT_HOOK = exit_hook
    plugin.start_server(port=port)
    print(f"[ph4ntom-{label}] serving on 127.0.0.1:{port}", flush=True)
    while not stop.is_set():
        try:
            task = tasks.get(timeout=0.25)
        except queue.Empty:
            continue
        task()
    loop_exited.set()
    try:
        plugin.stop_server()
    except Exception as exc:  # pragma: no cover - best-effort shutdown
        print(f"[ph4ntom-{label}] stop_server failed: {type(exc).__name__}", flush=True)
    return bool(save_on_exit[0]) and not bool(getattr(plugin, "READ_ONLY", False))


def _validated_port(raw):
    port = int(raw)
    if not 13370 <= port <= 13389:
        raise ValueError("port must be within 13370..13389")
    return port


def main_idalib(argv=None):
    parser = argparse.ArgumentParser(description="ph4ntom IDA Bridge idalib worker")
    parser.add_argument("--binary", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--plugin", required=True)
    args = parser.parse_args(argv)
    try:
        port = _validated_port(args.port)
    except ValueError as exc:
        parser.error(str(exc))
    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        parser.error("--binary must be an existing file")
    os.environ["IDA_BRIDGE_PORT"] = str(port)

    idadir = os.environ.get("IDADIR", "")
    idalib_py = os.path.join(idadir, "idalib", "python") if idadir else ""
    if idalib_py and os.path.isdir(idalib_py) and idalib_py not in sys.path:
        sys.path.insert(0, idalib_py)

    import idapro  # must precede every ida_* import

    rc = idapro.open_database(binary, True)
    if rc != 0:
        print(f"[ph4ntom-idalib] open_database failed with code {rc}", flush=True)
        return 2
    save = serve(args.plugin, port, "idalib")
    idapro.close_database(save)
    print(f"[ph4ntom-idalib] database closed (saved={save})", flush=True)
    return 0


def main_idat():
    import ida_auto
    import ida_loader
    import idc

    port = _validated_port(os.environ["IDA_BRIDGE_PORT"])
    plugin_path = os.environ.pop("IDA_BRIDGE_PLUGIN_PATH")
    ida_auto.auto_wait()
    save = serve(plugin_path, port, "idat")
    if save:
        ida_loader.save_database(None, 0)
    else:
        ida_loader.set_database_flag(ida_loader.DBFL_KILL)
    idc.qexit(0)


if __name__ == "__main__":
    if "--binary" in sys.argv[1:]:
        raise SystemExit(main_idalib())
    main_idat()
