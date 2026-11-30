"""HTTP client shared by the CLI, MCP server, agents, and integrations."""

from __future__ import annotations

import logging
import math
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, Optional
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import JSONDecodeError, RequestException
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

DEFAULT_BRIDGE_URL = "http://127.0.0.1:13370"
DEFAULT_TIMEOUT = 30


class BridgeClient:
    """Resilient client for the local ph4ntom IDA Bridge API.

    A lock serializes access to the underlying ``requests.Session``. If IDA is
    restarted and rotates its token, the client reloads the token after the
    first 401 response and retries that request once.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        token: Optional[str] = None,
        token_file: Optional[str] = None,
        *,
        base_url: Optional[str] = None,
    ) -> None:
        raw_url = url or base_url or os.environ.get("IDA_BRIDGE_URL", DEFAULT_BRIDGE_URL)
        self.base_url = self._normalize_url(raw_url)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be greater than zero")
        self.timeout = timeout
        self._explicit_token = token or os.environ.get("IDA_BRIDGE_TOKEN")
        self._explicit_token_file = token_file or os.environ.get("IDA_BRIDGE_TOKEN_FILE")
        self._request_lock = threading.RLock()
        self.session = self._build_session()

    @staticmethod
    def _normalize_url(url: str) -> str:
        normalized = url.strip().rstrip("/")
        parsed = urlsplit(normalized)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Bridge URL must be an absolute http:// or https:// URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Bridge URL must not contain credentials, a query, or a fragment")
        allowed_hosts = {'127.0.0.1', 'localhost', '::1'}
        if os.environ.get('IDA_BRIDGE_ALLOW_DOCKER_HOST', '').strip().lower() in ('1', 'true', 'yes'):
            allowed_hosts.add('host.docker.internal')
        if parsed.hostname.lower() not in allowed_hosts:
            raise ValueError('Bridge URL must target loopback; session tokens must stay on this computer')
        if parsed.path not in ('', '/'):
            raise ValueError('Bridge URL must not contain a path')
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError('Invalid bridge port')
        return normalized

    def _build_session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
        self._load_token(session)

        retry_strategy = Retry(
            total=3,
            connect=3,
            read=3,
            status=3,
            backoff_factor=0.3,
            status_forcelist=(429, 502, 503, 504),
            allowed_methods=frozenset(("GET", "HEAD", "OPTIONS")),
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(pool_connections=20, pool_maxsize=20, max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        # Health probes must honor the launcher's overall readiness deadline.
        session.mount(self.base_url + '/api/ping', HTTPAdapter(max_retries=0))
        return session

    def _token_candidates(self) -> Iterable[Path]:
        seen = set()
        candidates = []
        if self._explicit_token_file:
            candidates.append(Path(self._explicit_token_file).expanduser())
        else:
            parsed = urlsplit(self.base_url)
            port = parsed.port or 13370
            if port != 13370:
                candidates.extend((
                    Path.home() / f".ph4ntom_ida_bridge_token_{port}",
                    Path(tempfile.gettempdir()) / f".ph4ntom_ida_bridge_token_{port}",
                ))
            candidates.extend((
                Path.home() / ".ph4ntom_ida_bridge_token",
                Path(tempfile.gettempdir()) / ".ph4ntom_ida_bridge_token",
            ))
        for candidate in candidates:
            key = os.path.normcase(os.path.abspath(str(candidate)))
            if key not in seen:
                seen.add(key)
                yield candidate

    def _load_token(self, session: requests.Session) -> bool:
        token = self._explicit_token
        if not token:
            for token_path in self._token_candidates():
                try:
                    if token_path.is_file():
                        token = token_path.read_text(encoding="utf-8").strip()
                        if token:
                            break
                except OSError as exc:
                    logger.warning("Failed to read token from %s: %s", token_path, exc)

        if token:
            session.headers["Authorization"] = "Bearer " + token
            return True
        session.headers.pop("Authorization", None)
        return False

    def _refresh_token(self) -> bool:
        previous = self.session.headers.get("Authorization")
        self.session.headers.pop("Authorization", None)
        loaded = self._load_token(self.session)
        current = self.session.headers.get("Authorization")
        return loaded and current != previous

    def _request(self, method: str, path: str, **kwargs: Any) -> Dict[str, Any]:
        """Send one API request and return a JSON-compatible result."""
        if not isinstance(path, str) or not path.startswith('/api/') or any(c in path for c in ('\r', '\n', '#', '?')):
            return {"error": "Path must start with /api/ and contain no query or fragment", "success": False}
        clean_path = path.lstrip("/")
        url = self.base_url + "/" + clean_path
        kwargs.setdefault("timeout", self.timeout)
        kwargs['allow_redirects'] = False

        try:
            with self._request_lock:
                response = self.session.request(method, url, **kwargs)
                if response.status_code == 401 and self._refresh_token():
                    response = self.session.request(method, url, **kwargs)

            if 300 <= response.status_code < 400:
                return {"error": "Bridge redirects are not allowed", "success": False}
            response.raise_for_status()
            if not response.text.strip():
                return {"success": True, "data": None}
            payload = response.json()
            if isinstance(payload, dict):
                return payload
            return {"success": True, "data": payload}
        except requests.ConnectionError:
            return {"error": f"Cannot communicate with IDA Bridge at {self.base_url}", "success": False,
                    **({"delivery_state": "uncertain", "hint": "Inspect IDA before repeating a write"} if method == 'POST' else {})}
        except JSONDecodeError:
            return {
                "error": f"Invalid JSON response from server (HTTP {response.status_code})",
                "success": False,
            }
        except requests.exceptions.HTTPError as exc:
            try:
                payload = response.json()
            except (ValueError, JSONDecodeError):
                payload = None
            if isinstance(payload, dict):
                payload.setdefault("error", str(exc))
                payload["success"] = False
                return payload
            return {
                "error": f"HTTP {response.status_code}: {response.text[:200]}",
                "success": False,
            }
        except requests.exceptions.Timeout:
            return {"error": "Request timed out", "success": False,
                    **({"delivery_state": "uncertain", "hint": "Inspect IDA before repeating a write"} if method == 'POST' else {})}
        except RequestException as exc:
            return {"error": f"HTTP request failed: {exc}", "success": False}

    def get(self, path: str, **params: Any) -> Dict[str, Any]:
        return self._request("GET", path, params=params)

    def post(self, path: str, data: Optional[Dict[str, Any]] = None, timeout: Optional[float] = None) -> Dict[str, Any]:
        req_kwargs: Dict[str, Any] = {"json": data or {}}
        if timeout is not None:
            req_kwargs["timeout"] = timeout
        return self._request("POST", path, **req_kwargs)

    def call_api(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        normalized_method = method.upper()
        req_kwargs: Dict[str, Any] = {}
        if timeout is not None:
            req_kwargs["timeout"] = timeout
        if normalized_method == "GET":
            return self._request("GET", path, params=payload or {}, **req_kwargs)
        if normalized_method == "POST":
            return self._request("POST", path, json=payload or {}, **req_kwargs)
        return {"error": "Only GET and POST are supported", "success": False}

    @staticmethod
    def path_component(value: Any) -> str:
        return quote(str(value), safe="")

    def ping(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        return self._request('GET', '/api/ping', params={}, timeout=timeout or min(self.timeout, 5))

    def info(self) -> Dict[str, Any]:
        return self.get("/api/info")

    def is_online(self) -> bool:
        response = self.ping()
        return response.get("status") == "ok" and not response.get("error")

    def decompile(self, ea: str) -> Dict[str, Any]:
        return self.get(f"/api/function/{self.path_component(ea)}/pseudocode")

    def pseudocode(self, ea: str) -> Dict[str, Any]:
        return self.decompile(ea)

    def functions(self, limit: Optional[int] = None, offset: int = 0) -> Dict[str, Any]:
        if limit is not None:
            return self.get("/api/functions-page", offset=offset, limit=limit)
        return self.get("/api/functions")

    def strings(
        self,
        filter_pattern: Optional[str] = None,
        *,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if filter_pattern:
            params["filter"] = filter_pattern
        if limit is not None:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return self.get("/api/strings", **params)

    def xrefs_to(self, ea: str) -> Dict[str, Any]:
        return self.get(f"/api/function/{self.path_component(ea)}/xrefs-to")

    def exec_python(self, script: str) -> Dict[str, Any]:
        return self.post("/api/exec", {"script": script})

    def batch(self, mutations: list, *, dry_run: bool = False, mode: str = 'rollback') -> Dict[str, Any]:
        return self.post("/api/batch", {"mutations": mutations, "dry_run": dry_run, "mode": mode})

    def wait_analysis(self) -> Dict[str, Any]:
        return self.get("/api/wait-analysis")

    def rename_func(self, ea: str, name: str) -> Dict[str, Any]:
        return self.post(
            f"/api/function/{self.path_component(ea)}/rename",
            {"name": name},
        )

    def classes(
        self,
        filter_pattern: Optional[str] = None,
        *,
        toplevel_only: bool = False,
        include_hidden: bool = False,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if filter_pattern:
            params["filter"] = filter_pattern
        if toplevel_only:
            params["toplevel"] = "1"
        if include_hidden:
            params["hidden"] = "1"
        return self.get("/api/classes", **params)

    def class_details(
        self,
        name: str,
        *,
        ea: Optional[str] = None,
        render: bool = True,
        no_bodies: bool = False,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if ea is not None:
            params["ea"] = ea
        if not render:
            params["render"] = "0"
        if no_bodies:
            params["no_bodies"] = "1"
        return self.get(f"/api/class/{self.path_component(name)}", **params)

    def dbg_status(self) -> Dict[str, Any]:
        return self.get("/api/dbg/status")

    def dbg_regs(self, tid: Optional[int] = None, include_all: bool = False) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if tid is not None:
            params["tid"] = tid
        if include_all:
            params["all"] = "1"
        return self.get("/api/dbg/regs", **params)

    def dbg_breakpoints(self) -> Dict[str, Any]:
        return self.get("/api/dbg/breakpoints")

    def dbg_modules(self) -> Dict[str, Any]:
        return self.get("/api/dbg/modules")

    def dbg_memory_map(self) -> Dict[str, Any]:
        return self.get("/api/dbg/memory-map")

    def dbg_threads(self) -> Dict[str, Any]:
        return self.get("/api/dbg/threads")

    def dbg_stack(self) -> Dict[str, Any]:
        return self.get("/api/dbg/stack")

    def dbg_events(self, limit: int = 50) -> Dict[str, Any]:
        return self.get("/api/dbg/events", limit=limit)

    @staticmethod
    def _instances_registry_path() -> Path:
        configured = os.environ.get("IDA_BRIDGE_INSTANCES_FILE")
        if configured and configured.strip():
            return Path(configured.strip()).expanduser()
        return Path.home() / ".ph4ntom_ida_instances.json"

    @staticmethod
    def _is_pid_alive(pid: Any) -> bool:
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            return False
        if pid_int <= 0:
            return False
        if pid_int == os.getpid():
            return True
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes

                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
                kernel.OpenProcess.restype = wintypes.HANDLE
                kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
                kernel.GetExitCodeProcess.restype = wintypes.BOOL
                kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
                handle = kernel.OpenProcess(0x1000, False, pid_int)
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
            os.kill(pid_int, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        stat_path = Path(f"/proc/{pid_int}/stat")
        if stat_path.exists():
            try:
                stat_txt = stat_path.read_text(encoding="utf-8", errors="ignore")
                rparen = stat_txt.rfind(")")
                if rparen != -1:
                    fields = stat_txt[rparen + 1:].split()
                    if fields and fields[0] in ("Z", "X", "x"):
                        return False
            except OSError:
                return False
        return True

    @staticmethod
    def _validated_registry_token_path(raw_path: Any) -> Optional[str]:
        if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
            return None
        from core.secure_fs import _expand_win32_long_path

        candidate = Path(raw_path.strip()).expanduser()
        is_junc = getattr(os.path, "isjunction", lambda _p: False)
        if candidate.is_symlink() or is_junc(str(candidate)) or is_junc(str(candidate.parent)):
            return None
        if not re.fullmatch(r"\.ph4ntom_ida_bridge_token(?:_\d+)?", candidate.name):
            return None
        try:
            if not candidate.is_file():
                return None
            resolved_parent = os.path.normcase(_expand_win32_long_path(str(candidate.parent.resolve())))
            trusted_dirs = {
                os.path.normcase(_expand_win32_long_path(str(Path.home().resolve()))),
                os.path.normcase(_expand_win32_long_path(str(Path(tempfile.gettempdir()).resolve()))),
            }
            configured_tok = os.environ.get("IDA_BRIDGE_TOKEN_FILE")
            if configured_tok and configured_tok.strip():
                trusted_dirs.add(
                    os.path.normcase(_expand_win32_long_path(str(Path(configured_tok.strip()).expanduser().resolve().parent)))
                )
            if resolved_parent not in trusted_dirs:
                return None
            return _expand_win32_long_path(str(candidate.resolve()))
        except OSError:
            return None

    def _probe_live_bridge(self, probe_url: str) -> bool:
        try:
            resp = self.session.request("GET", f"{probe_url}/api/ping", timeout=0.5, allow_redirects=False)
            if resp.status_code != 200:
                return False
            body = resp.json()
            return isinstance(body, dict) and body.get("status") == "ok" and body.get("server") == "ph4ntom-ida-bridge"
        except Exception:
            return False

    def list_instances(self) -> Dict[str, Any]:
        """Return active IDA Bridge instances from ~/.ph4ntom_ida_instances.json or /api/instances."""
        import json as _json
        reg_path = self._instances_registry_path()
        instances = []
        if reg_path.is_file():
            try:
                raw = _json.loads(reg_path.read_text(encoding="utf-8")) or {}
                pruned = {}
                dead_found = False
                for key, item in sorted(raw.items(), key=lambda kv: int(kv[0]) if (str(kv[0]).isascii() and str(kv[0]).isdigit()) else 0):
                    if not isinstance(item, dict):
                        dead_found = True
                        continue
                    pid = item.get("pid")
                    if pid is not None and not self._is_pid_alive(pid):
                        dead_found = True
                        continue
                    pruned[str(key)] = item
                    instances.append(item)
                if dead_found:
                    try:
                        from core.secure_fs import write_private_file_atomic
                        write_private_file_atomic(reg_path, _json.dumps(pruned, indent=2, ensure_ascii=False).encode("utf-8"))
                    except OSError:
                        pass
            except Exception:
                pass
        if not instances:
            res = self.get("/api/instances")
            if not res.get("error"):
                return res
        return {"instances": instances, "active_url": self.base_url, "count": len(instances)}

    def select_instance(self, target: Any) -> Dict[str, Any]:
        """Switch this client to target IDA instance by port (e.g. 13371), PID, or binary name."""
        instances = self.list_instances().get("instances", [])
        if isinstance(target, bool) or target is None or not isinstance(target, (str, int)) or not str(target).strip():
            return {"success": False, "error": "target must be a non-empty binary name, port, or PID", "instances": instances}
        target_str = str(target).strip()
        chosen = None
        if target_str.isascii() and target_str.isdigit():
            num = int(target_str)
            for item in instances:
                if item.get("port") == num:
                    chosen = item
                    break
            if chosen is None:
                for item in instances:
                    if item.get("pid") == num:
                        chosen = item
                        break
            if chosen is None and 1 <= num <= 65535:
                probe_url = f"http://127.0.0.1:{num}"
                if self._probe_live_bridge(probe_url):
                    chosen = {"port": num, "url": probe_url}
        else:
            t_low = target_str.lower()
            exact = [item for item in instances if (item.get("filename") or "").lower() == t_low]
            if len(exact) > 1:
                return {"success": False, "error": f"'{target_str}' matches several active IDA instances; use port or PID",
                        "instances": instances}
            if len(exact) == 1:
                chosen = exact[0]
            else:
                partial = [
                    item for item in instances
                    if t_low in (item.get("filename") or "").lower() or t_low in (item.get("filepath") or "").lower()
                ]
                if len(partial) > 1:
                    return {"success": False, "error": f"'{target_str}' matches several active IDA instances; use port or PID",
                            "instances": instances}
                if len(partial) == 1:
                    chosen = partial[0]
        if chosen is None:
            return {"success": False, "error": f"No active IDA instance matching '{target_str}'", "instances": instances}
        with self._request_lock:
            new_url = self._normalize_url(chosen["url"])
            valid_token_path = self._validated_registry_token_path(chosen.get("token_path"))
            if new_url != self.base_url or valid_token_path is not None:
                self._explicit_token = None
            self.base_url = new_url
            self.session.mount(self.base_url + '/api/ping', HTTPAdapter(max_retries=0))
            self._explicit_token_file = valid_token_path
            self._load_token(self.session)
        return {"success": True, "selected": chosen, "active_url": self.base_url}

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> "BridgeClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
