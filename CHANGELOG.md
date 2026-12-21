# Changelog

## 7.1.0 (2026-12-22)

Context-efficiency release for MCP clients. All 138 MCP tools, 2 resources, 150
REST endpoints and security defaults remain intact.

### Hybrid MCP exposure profiles (`full` / `static` / `compact`) & toolsets
- Added `--mode {full,static,compact}` (`IDA_BRIDGE_MCP_MODE`), `--no-debug`,
  and `--toolsets` (`IDA_BRIDGE_MCP_TOOLSETS`) to `mcp_server.py` (`ph4ntom-mcp`):
  - **`full` (bare process default)**: exposes all `138` annotated tools directly
    (`103.5 KB` wire / `55.9 KB` schema), preserving 100% compatibility with
    catalog indexers (Glama), `verify_mcp.py`, `check_package.py`, and MCP hosts
    with built-in client-side tool search.
  - **`compact` (`mcp-config` default)**: attaches FastMCP's
    `BM25SearchTransform` with `16` pinned high-frequency tools
    (`list_ida_instances`, `select_ida_instance`, `open_headless_session`,
    `get_binary_info`, `batch_query`, `list_functions`, `list_strings`,
    `get_xrefs_to`, `decompile`, `get_disassembly`, `rename_function`,
    `comment_function`, `batch_mutations`, `get_struct`, `create_struct`,
    `patch_asm`) plus `search_tools` and `call_tool` (`18` visible tools total),
    shrinking upfront `tools/list` from `103.5 KB` (~`25.8k` wire tokens) to
    `16.5 KB` (`10.2 KB` / ~`2.5k` prompt schema tokens — >82% reduction) while
    keeping all 138 tools discoverable and callable on demand.
  - **`static` (`--no-debug`)**: hides the `43` live-debugger tools (`95` tools,
    `67.5 KB` wire / `35.0 KB` schema) via FastMCP `Visibility` transforms.
  - **`--toolsets`**: filters by named domain (`sessions`, `navigation`, `code`,
    `decompiler`, `types`, `curation`, `debugger`, `static`, `all`) and composes
    with `compact` mode so disabled toolsets are excluded from both
    `search_tools` and `call_tool`.
- Updated `core/mcp_config.py` and `ph4ntom-ida mcp-config`:
  - Added `--mode {compact,static,full}` (defaulting to **`compact`** for IDE
    configs) and `--toolsets`.
  - Added `cline` client support alongside `claude`, `cursor`, `windsurf`,
    `codex`, and `antigravity`.

### Compact UTF-8 JSON tool responses
- Replaced `json.dumps(..., indent=2)` across MCP tool and resource responses
  with compact UTF-8 serialization (`separators=(",", ":")`,
  `ensure_ascii=False`), saving ~30–40% response tokens (and up to 3× on
  Cyrillic/UTF-8 identifiers and comments). Set `IDA_BRIDGE_PRETTY_JSON=1` or
  pass `--pretty-json` for formatted debug output. Local file exports on disk
  remain pretty-printed.

## 7.0.0 (2026-11-28)

Major release. All 131 v6.4 MCP tools, REST routes and security defaults are
unchanged; the additions below are opt-in.

### Managed headless sessions
- Added `core/headless.py`, a session supervisor used by the MCP server and the
  CLI. `open_headless_session(binary_path, mode, auto_wait_analysis, idle_timeout_sec)`
  and `ph4ntom-ida headless <binary>` start an idalib worker (`mode=prefer_headless`),
  fall back to TVHEADLESS `idat`, then to a supervised GUI (`prefer_gui` reverses
  the order; `idalib` / `idat` / `gui` force a backend).
- Added `core/session_worker.py`. idalib and TVHEADLESS idat are single-threaded,
  so the worker runs a kernel-thread task loop and the plugin's `_run_synced`
  dispatches through a new `_MAIN_THREAD_EXECUTOR` hook instead of
  `execute_sync`. TVHEADLESS idat is kept alive by the worker script until the
  session is closed.
- Workers bind a free port in `13370..13389`, reuse the plugin's 256-bit token
  and owner-only token files, and register `managed`, `headless`,
  `session_mode`, `idle_timeout_sec` and `idb_path` in
  `~/.ph4ntom_ida_instances.json`. A binary (or IDB) that is already open in a
  live GUI or worker is reused instead of relaunched.
- Added `close_headless_session(target, save)` / `ph4ntom-ida headless-close`,
  `POST /api/session/close` and `GET /api/session`. Only managed sessions can be
  closed over HTTP; interactive IDA windows return HTTP 403. A rejected close
  leaves the session open; forced termination is opt-in.
- Managed headless sessions exit after `IDA_BRIDGE_IDLE_TIMEOUT` seconds without
  authenticated requests (default 3600; 0 for a supervised GUI; saved unless
  `IDA_BRIDGE_IDLE_SAVE=0`). Child environments drop `IDA_BRIDGE_DISABLE_AUTH`
  and token overrides; `IDA_BRIDGE_ALLOW_EXEC` / `IDA_BRIDGE_ALLOW_DBG_START`
  are inherited from the caller and never set by the supervisor.
- Session logs are written to owner-only files in `~/.ph4ntom_ida_sessions/`
  (`core/secure_fs.py` shares the plugin's protected-DACL file creation).

### New analysis and patching primitives
- `get_struct_field_xrefs(struct_name, field_name, limit, offset)` /
  `GET /api/struct-field-xrefs`: xrefs to one struct/union member through its
  IDA 9.x member tid (`tinfo_t.find_udm` + `get_udm_tid`), by name or byte
  offset, with function, access kind, code flag and disassembly; scans are
  capped at 200,000 xrefs.
- `patch_asm(ea, assembly, nop_pad, dry_run)` / `POST /api/patch-asm`: assembles
  `;`-separated instructions with `idautils.Assemble` (C-style `0x` literals are
  rewritten to IDA syntax) and falls back to `keystone-engine` when installed
  (`pip install .[asm]`; x86/x64, ARM/Thumb, ARM64, MIPS, PPC). Rejects
  addresses inside an existing item and patches crossing a segment end, reports
  the overwritten instruction span and leftover partial bytes, pads with NOPs on
  request, returns old/new bytes and disassembly, recreates instructions, and
  creates an IDA undo point (also added to `patch_bytes`).
- `batch_mutations` accepts `patch-bytes` and `patch-asm` ops in `rollback`
  mode; original bytes are captured before each write and restored with
  readback verification on failure.
- `search_instructions(pattern, start_ea, end_ea, limit, offset, regex,
  time_budget_sec)` / `GET /api/search-insn`: `;`-separated instruction globs
  (`xor *, *; ret`; `ret` also matches x86 `retn`) or regexes over code
  segments, executed in 150 ms main-thread slices with a 0.5–60 s budget and a
  `resume_start_ea` cursor.
- `int_convert(values, size)`: local exact conversions (hex, unsigned, signed
  8/16/32/64, LE/BE bytes, ASCII, binary, float32/float64, byte-string and float
  inputs, up to 256 values); also `ph4ntom-ida int-convert`.

### Batch-first reads and caching
- `batch_query(operations_json, max_response_bytes)` / `POST /api/batch-query`:
  up to 64 read ops (`decompile`, `get_disassembly`, `get_xrefs_to`,
  `get_xrefs_from`, `get_callers`, `get_callees`, `get_basic_blocks`,
  `analyze_function_context`, `get_function_details`, `get_strings_used`,
  `get_instruction`, `read_bytes`) in one request, returning
  `[{index, op, ea, ok, data, error}]`. Each op runs in its own main-thread
  callback; results past the response budget (default 256 KiB, max 4 MiB) are
  replaced by truncation errors. Allowed in read-only mode.
- `list_functions`, `/api/functions` and `list_strings` reuse in-memory
  snapshots. Every bridge write (`safe_write`), IDB hooks (renames,
  function/segment changes, byte patches, database close) and
  `refresh=1` string-list rebuilds invalidate them. Responses include `cached`;
  `GET /api/cache` and `POST /api/cache/clear` expose and reset the cache.

### Tooling
- `ph4ntom-ida mcp-config --client claude|cursor|windsurf|codex|antigravity
  [--install] [--config PATH] [--name NAME]` renders or merges the MCP entry.
  JSON configs keep other servers, unrelated keys and user keys inside the entry;
  Codex TOML keeps other tables and `.env` sub-tables and is re-validated with
  `tomllib`. Invalid files are refused, a timestamped backup is written, and
  writes are atomic. No token is written into client configs.
- `ph4ntom-ida --version`; `ping` reports `managed_session`, `headless` and
  `session_mode`; `/api/info` reports `idb_path`.
- The HTTP server drains a bounded request body before answering 415 so Windows
  clients receive the response instead of a connection reset.
- MCP tools: 131 → 138. Documented REST endpoints: 142 → 150 (75 read, 75 write).

### Hardening from the pre-release security audit
- Readiness is matched by a per-launch `IDA_BRIDGE_SESSION_NONCE` returned by the
  authenticated `GET /api/session`, not by `Popen.pid`, so venv/Store Python
  launchers work and a foreign bridge on the chosen port is never adopted.
- Children start with the private `~/.ph4ntom_ida_sessions` directory as cwd
  (never the sample's directory), `IDADIR` pinned to the selected install, and
  managed-session variables removed from `os.environ` after the plugin reads them.
- The database is written once, by the exit path (idalib `close_database`,
  idat save + `qexit`, GUI save-on-exit). `close_session` never terminates a
  process after a rejected close request when `save=true`; forced termination is
  opt-in (`force=true` / `--force`) and re-checks the registry entry.
- A supervised GUI defaults to no idle TTL; GUI cursor activity counts as
  activity; the watchdog never expires a session whose server was toggled off;
  only authenticated requests extend the TTL; exit start is guarded by a lock.
- `search_instructions` matching moved off the IDA main thread; glob matching is
  linear-time (at most 8 `*` per element, 256 characters), regex mode rejects
  nested quantifiers, and resume points at the start of a partial match window.
- The scan cache is dropped when the server starts or stops, bypassed when IDB
  hooks cannot be installed or a debugger is active (strings), and invalidated by
  GUI Undo/Redo, rebases, function tail changes and function updates.
- Bearer comparison runs on bytes (non-ASCII headers yield 401, not an
  exception); read-only 403s drain the request body; `IDA_BRIDGE_PORT` is range
  checked and token files use the bound port.
- `patch_asm` requires `ea`; batches reject overlapping patch ranges; patch-asm
  rollback re-decodes instructions; struct field offsets parse as hex (`0x`) or
  decimal with a 32-bit bound.
- `int_convert`: `1e5` is reported as a float (with a note), `0bad` parses as hex,
  `size` smaller than the byte input is rejected, non-finite inputs serialize as
  strings.
- `mcp-config` backups keep the original file mode; Codex TOML edits require
  `tomllib` (3.11+) or `tomli`.

### Post-release IDA 9.5 runtime & security hardening
- `execute_batch` creates a single batch-level `ida_undo` point (`ph4ntom.batch`)
  instead of per-item undo points and unwinds it on `rollback` failure so a
  subsequent Undo never resurrects compensated mutations.
- `load_type_library` (`POST /api/type-library/load`) restricts bare names to
  built-in TIL identifiers, gates external `.til` paths on
  `IDA_BRIDGE_ALLOWED_IMPORT_ROOTS`, passes `ADDTIL_SILENT`, and treats
  `ADDTIL_ABORTED` (`3`) as failure.
- `create_struct`, `create_type` and `import_c_header` pass `PT_SIL` and delete
  newly allocated orphan local-type ordinals when `idc.parse_decls` reports
  syntax errors; `BADSIZE` (`2^64-1`) normalizes to `null` across type queries;
  `add_struct_member(..., offset=-1)` places the first member at offset `0` on
  1-byte empty C/C++ UDTs.
- `search_bytes` splits contiguous hex tokens into byte pairs instead of
  word-endian literals; `list_classes` preserves regex filters while anchoring
  and escaping wildcard globs; `create_segment` and `set_segment_attrs` reject
  overlapping ranges, duplicate segment names and whitespace/control characters,
  with `SEGMOD_SILENT` on `delete_segment`.
- NTFS path validation expands Win32 8.3 short aliases, rejects trailing
  dots/spaces, DOS reserved device names and UNC network paths before OS path
  calls, checks ancestor symlinks/junctions across `mcp-config` and
  `install-plugin`/`install-skill`, and validates remote `dbg_load_debugger`
  backend identifiers.
- Unit and regression suite expanded to `361` tests (`tests/test_audit_hardening.py`);
  `tests/fixtures/batch_fixture.c` avoids MinGW-w64 `__data_start__` symbol
  aliasing on PE64.
- Session filename matching for `close_headless_session` must be unambiguous;
  session logs get a random suffix and are pruned after 7 days.

## 6.4.0 (2026-11-13)

### Security & Isolation
- Closed conditional-breakpoint script execution bypass: non-empty `condition` expressions on `POST /api/dbg/breakpoint`, `POST /api/dbg/watchpoint`, `POST /api/dbg/update-breakpoint`, and `POST /api/dbg/breakpoints/import` now require `IDA_BRIDGE_ALLOW_EXEC=1` (HTTP `403` otherwise).
- Gated local debugger process launch/attach (`POST /api/dbg/start`, `POST /api/dbg/attach`, local `POST /api/dbg/load`, and inactive-session `POST /api/dbg/run-to`) behind explicit `IDA_BRIDGE_ALLOW_DBG_START=1` (or `IDA_BRIDGE_ALLOW_EXEC=1`), returning HTTP `403` by default.
- Prohibited server-side file writes via `HTTP GET` (`GET /api/dbg/breakpoints/export` and `GET /api/dbg/evidence` reject `?output=` / `?save_path=` with HTTP `400`).
- Restricted server-side file exports/imports (`POST /api/decompile-batch`, `POST /api/dbg/breakpoints/export`, `POST /api/dbg/breakpoints/import`, `POST /api/dbg/evidence`) with `_validate_trusted_file_path` (`IDA_BRIDGE_ALLOWED_EXPORT_ROOTS` / `IDA_BRIDGE_ALLOWED_IMPORT_ROOTS`, symlink rejection, credential-filename block, and `READ_ONLY` enforcement), while moving MCP and CLI file persistence (`decompile_batch`, `dbg_export_breakpoints`, `dbg_import_breakpoints`, `capture_evidence`, `cli.py evidence --save`) completely client-side.
- Secured `~/.ph4ntom_ida_instances.json` (`IDA_BRIDGE_INSTANCES_FILE`) with atomic owner-only DACL / `0600` permissions, dead-PID pruning, `database_inited` metadata refresh, and strict `token_path` validation in `BridgeClient.select_instance()`.
- Removed Python tracebacks and host filesystem paths from HTTP `500` responses while preserving structured `400`/`403` client errors across `_run_synced`; gated `host.docker.internal` in `BridgeClient` behind `IDA_BRIDGE_ALLOW_DOCKER_HOST=1` and stopped retrying HTTP `500` responses.

### Architecture, Debugger Reliability & Performance
- Replaced monolithic `execute_sync` blocking waits in `dbg_wait_event` and synchronous step/continue/run-to operations with `40ms` `WFNE_USEC | WFNE_SILENT` slices (`_dbg_wait_sliced`), keeping IDA's UI responsive, dequeuing IDA 9.5 debug events cleanly (including `ev.exc()` details and immediate `DEC_NOTASK` termination), suppressing modal warning dialogs in headless/MCP sessions, and allowing concurrent `POST /api/dbg/pause` without deadlocking.
- Enforced strict thread-selection verification and `finally`-block restoration across `_read_regs_inner`, `dbg_get_regs`, `dbg_set_reg`, and `dbg_appcall_api` so failed `select_thread(tid)` calls never mutate or leak another thread's registers/IP/SP.
- Consolidated `get_call_graph` into a single `safe_read` synchronization barrier and updated it (along with `get_xrefs_from`, `get_callees`, and `get_strings_used`) to iterate `_iter_func_items` across non-contiguous function chunks while preserving multiple call sites to the same callee.
- Added chunk-boundary overlap and hit deduplication to `dbg_search_memory_api` so patterns straddling `256 KiB` boundaries are reliably detected.
- Eliminated `build_strlist()` rebuilds on paginated `GET /api/strings` requests and removed duplicate startup/shutdown banners in IDA's Output window.

### Firmware, SDK Contracts & MCP Expansion (98 → 131 Tools)
- Fixed Hex-Rays decompiler timeout conversion (`seconds` ↔ milliseconds in `DECOMPILER_TIMEOUT`), `capture_evidence` contract fields (`target.disasm`, `ascii`, `notes`, `include_*` flags), safe regex fallback (`_compile_filter_regex`) across strings/xrefs/classes, `GET /api/classes` & `GET /api/class/<name>` query routing, `dbg_update_bp(tid=0)` clearing thread filters, exception name/flag preservation in `dbg_configure_exception_api`, pointer-width telescoping, ARM Thumb vtable resolution & function prototypes, and 32/64-bit/PIC jump-table parsing in `get_switch_info`.
- Improved embedded/firmware support (`imagebase == 0` formats `module_rva` as `SEG+0xOFFSET`, `BADADDR` entry point serializes as `None`, symbol names take precedence over bare hex strings like `add`/`dead` in `parse_ea`, hyphenated `.so` module names resolve cleanly in `module+RVA`, and `execute_batch` accepts symbolic/`module+RVA` addresses).
- Exposed all **33 remaining REST capabilities** as annotated MCP tools in `mcp_server.py` (**131 total MCP tools**, plus `ph4ntom-mcp` console script), fixed query-string handling in `agent.py`, and fixed status/URL-encoding bugs in `integrations/ide_extension.py`.
- Bundled a portable **IDA Pro 9.5 Agent Skill** in `.agents/skills/ida-pro/` (`SKILL.md` + `idapython-95-sdk.md`, `firmware-types-and-vtables.md`, and `debugging-microcode-and-batch.md` references) with `ph4ntom-ida install-skill` (`--runtime antigravity|agents|claude`, `--dest`, `--force`), and added animated live workflow demo & Retina feature screenshots in `assets/`.

## 6.3.0 (2026-11-08)

- Added full **IDA Professional 9.5** SDK compatibility:
  - Updated debugger hook registration to support IDA 9.5 `ida_dbg.DBG_Hooks` while preserving backward compatibility with legacy `DbgHooks`.
  - Updated binary bitness detection to use `ida_ida.inf_is_32bit_exactly()` and `inf_is_16bit()` (replacing removed `inf_is_32bit()`).
  - Updated hardware breakpoint/watchpoint mode resolution across `ida_dbg`, `ida_idd`, and `idc` (`BPT_EXEC`, `BPT_WRITE`, `BPT_READ`, `BPT_RDWR`, `BPT_SOFT`).
  - Updated thread enumeration to use `ida_dbg.getn_thread_name(i)` (replacing removed `get_thread_name(tid)`).
  - Added IDA 9.5 Hex-Rays language-neutral Class Model endpoints (`GET /api/classes`, `GET /api/class/<name>`), Decompiler Timeout controls (`GET/POST /api/decompiler/timeout`), and exact cross-reference matching (`XREF_EXACT`).
  - Enhanced `cli.py` IDA auto-discovery to detect `IDA Professional 9.5` and added `install-plugin --user` for `$IDAUSR/plugins`.
- Expanded **Dynamic Debugging**, **Static Analysis**, and **Evidence & Multi-Instance** suite to 139 REST endpoints and 98 MCP tools:
  - Explicit debugger status enum (`not_attached`, `running`, `paused`, `breakpoint_hit`) across `/api/dbg/status` and `/api/dbg/regs`.
  - Symbolic `module+RVA` address resolution (`networksystem.dll+0xC3EA7`) across all endpoints with automatic live ASLR module base calculation.
  - Hardware data watchpoints (`BPT_READ`, `BPT_WRITE`, `BPT_RDWR`) with configurable byte range `size`, conditional breakpoints (`condition`, `elang`), thread filtering (`tid`), hit counters (`hit_count`), and `action="log_and_continue"` auto-resume register logging.
  - Breakpoint persistence (`GET/POST /api/dbg/breakpoints/export`, `POST /api/dbg/breakpoints/import`) and structured JSON evidence capture (`GET/POST /api/dbg/evidence` / `capture_evidence`).
  - Static analysis range & regex filters, full pagination beyond 2000 strings / 1000 names, arbitrary range disassembly (`GET /api/disasm-range`), clean `get_strings_used` (excluding machine code instructions), batch decompilation (`POST /api/decompile-batch`), and vtable C structure generation (`POST /api/vtable/create-struct`).
  - Multi-instance IDA support (`13370..13389`, `~/.ph4ntom_ida_instances.json`, `list_ida_instances`, `select_ida_instance`).
  - Synchronous step/continue/run-to waiting (`POST /api/dbg/step-out`, `POST /api/dbg/run-to`, `POST /api/dbg/wait`, and `wait=true` on `step-into`, `step-over`, `continue`).
  - Register telescoping & modification (`GET /api/dbg/regs`, `POST /api/dbg/set-reg`), live memory map (`GET /api/dbg/memory-map`), memory refresh (`POST /api/dbg/refresh-memory`), and live process memory search (`POST /api/dbg/search-memory`).
  - Loaded modules (`GET /api/dbg/modules`), thread control (`POST /api/dbg/thread-action`), instruction/function/basic-block tracing (`POST /api/dbg/trace/configure`, `GET /api/dbg/trace`, `POST /api/dbg/trace/clear`), exception table management (`GET/POST /api/dbg/exceptions`), and buffered debugger event hooks (`GET /api/dbg/events`, `POST /api/dbg/events/clear`).
  - Opt-in raw debugger CLI commands (`POST /api/dbg/cmd`) and target process Appcall (`POST /api/dbg/appcall`) guarded by `IDA_BRIDGE_ALLOW_EXEC=1`.

## 6.2.0 (2026-09-07)

- Fixed IDA 9.3 structure member creation/deletion, enum widths, persistent
  local-variable names/types/comments, combined analysis context, and saving
  the current database with truthful status.
- Verify byte patches and exact names after mutation; detect partial debugger
  memory writes and use the correct hardware execution-breakpoint type.
- Importing the plugin or failing to bind an occupied port no longer rotates
  a running server's token. Windows token files use a protected owner-only DACL
  before any secret bytes are written. Explicit token-file failures fail closed.
- Reject remote/ambiguous headers, duplicate JSON fields, non-finite JSON,
  malformed function paths, oversized reads and invalid pagination/depth.
  Bound HTTP connections and body-read time; add a read-only server option.
- Broadcast events to independent bounded subscriber queues, report overflow,
  and release disconnected subscribers, including failed header writes.
- Keep client tokens on loopback, ignore proxy/netrc environment settings,
  prohibit redirects, and mark uncertain writes without replaying them.
- MCP now reports bridge failures as protocol errors and annotates read/write
  tools. Launch readiness probes respect the overall deadline.
- Make plugin installation staged and recoverable with preserved backups;
  add `doctor` and process-scoped launch autostart.
- Expand socket/failure regression tests and licensed IDA integration checks,
  including saving, exiting IDA and reopening the resulting database.

## 6.1.0

### Changed

- Renamed the project, Python distribution, CLI command, server identity, token
  file, and IDA plugin to **ph4ntom IDA Bridge**.
- Renamed the canonical GitHub repository to `ph4ntom-ida-bridge`.

### Fixed

- Added IDA 9.3 compatibility for segments, local types, structures, enums,
  byte search, stack variables, debugger memory, and call stacks.
- Made `/api/schema` work when IDA executes the plugin without defining
  `__file__`.

## 6.0.0

### Fixed

- Merged duplicate function routers that made ctree, microcode, callers,
  callees, string-use, local-variable type, and local-variable comment actions
  unreachable.
- Removed the divergent second server implementation; `server.py` is now a
  compatibility wrapper around the canonical IDA plugin.
- Fixed duplicate UI/debug hook registration and incomplete shutdown cleanup.
- Corrected all CLI, MCP, and agent documentation paths.
- Added automatic token refresh after IDA restarts.

### Security

- Session tokens are 256-bit, atomically written, and owner-readable only where
  supported.
- Token values are no longer printed to the IDA log.
- Authorization comparison is constant-time.
- POST requests are limited to 5 MiB and validated as UTF-8 JSON objects.
- Host and browser-origin checks restrict access to localhost.
- Dynamic IDAPython and local header imports are disabled by default.

### Added

- Full CLI with generic API access, safe plugin installation, launch, and wait
  commands.
- Python package metadata, console entry point, optional dependency groups, and
  wheel resources.
- GitHub Actions checks for Python 3.10–3.12.
- Runtime tests for authentication, CORS, body limits, route coverage, MCP
  registration, packaging, CLI behavior, and repository contracts.
- Dry-run-by-default behavior for the swarm worker.
