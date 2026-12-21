# ph4ntom IDA Bridge 🌉

> **Autonomous AI & MCP Control Layer for IDA Pro 9.x**  
> Turn IDA Pro into an agentic reverse-engineering workstation. Connect Claude Desktop, Cursor, Windsurf, Codex, Antigravity, or custom LLM agents via Model Context Protocol (MCP), a localhost REST API, or the `ph4ntom-ida` CLI — against a live IDA window or a headless `idalib`/`idat` worker.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-3776AB.svg?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![IDA Pro 9.x](https://img.shields.io/badge/IDA_Pro-9.0--9.5-blueviolet?style=flat-square)](https://hex-rays.com)
[![MCP Compatible](https://img.shields.io/badge/MCP-138_Tools_|_2_Resources-00c853?style=flat-square&logo=anthropic&logoColor=white)](#%EF%B8%8F-mcp-tools-reference-138-tools--2-resources)
[![Glama Rating](https://glama.ai/mcp/servers/ph4ntom-rev/ph4ntom-ida-bridge/badges/score.svg)](https://glama.ai/mcp/servers/ph4ntom-rev/ph4ntom-ida-bridge)
[![REST API](https://img.shields.io/badge/REST_API-150_Endpoints-orange?style=flat-square)](#-components)
[![Release](https://img.shields.io/badge/release-v7.1.0-blue?style=flat-square)](https://github.com/ph4ntom-rev/ph4ntom-ida-bridge/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg?style=flat-square)](LICENSE)
[![Security Hardened](https://img.shields.io/badge/security-localhost_only_|_token_auth-red?style=flat-square)](#-security-model)

<p align="center">
  <img src="assets/demo.gif" alt="ph4ntom IDA Bridge live workflow demo" width="100%">
</p>

<details>
<summary><b>📸 View High-Resolution Feature Screenshots (Hex-Rays + Microcode IR, Safe Batch Curation & Live Debugger)</b></summary>
<br>

### 1. Live IDA Pro 9.5 Analysis — Disassembly, Hex-Rays C & Microcode IR (`MMAT_0`)
![Live IDA Pro 9.5 Analysis](assets/screenshot-1-live-analysis.png)

### 2. Struct Reconstruction, ARM32 Thumb Vtables & Compensated Batch Curation
![Before vs After Type & Batch Curation](assets/screenshot-2-type-curation.png)

### 3. Sliced Non-Blocking Live Debugger (`40ms WFNE_USEC`), Multi-Instance CLI & Security Guardrails
![Live Debugger, CLI & Security Architecture](assets/screenshot-3-debugger-and-security.png)

</details>

---

```
        ┌───────────────────────────────┐        ┌───────────────────────────────┐
        │   IDA Pro 9.x GUI (plugin)    │        │  Headless worker (v7.0.0)     │
        │   ph4ntom_ida_bridge.py       │        │  idalib  ─or─  idat TVHEADLESS│
        │   150 REST endpoints          │        │  same plugin, same endpoints  │
        └──────────────┬────────────────┘        └──────────────┬────────────────┘
                       │   127.0.0.1:13370..13389, 256-bit bearer token,        │
                       │   owner-only token files, ~/.ph4ntom_ida_instances.json│
                       └───────────────────────────┬────────────────────────────┘
                                                   │ REST / JSON / SSE
          ┌────────────────────────────────────────┼────────────────────────────────────┐
          ▼                                        ▼                                    ▼
   ┌───────────────┐                       ┌───────────────┐                    ┌───────────────┐
   │  MCP Server   │                       │   CLI / SDK   │                    │   AI Agents   │
   │  138 Tools    │                       │ `ph4ntom-ida` │                    │  Multi-LLM    │
   │  + supervisor │                       │ headless,     │                    │  Gemini       │
   │  for headless │                       │ mcp-config    │                    │  Ollama, GPT  │
   └───────────────┘                       └───────────────┘                    └───────────────┘
```

**ph4ntom IDA Bridge** is a localhost-only control layer for **IDA Pro 9.x (including 9.5)**. It combines a self-contained IDA plugin, a JSON REST API, a Python client, a CLI (`ph4ntom-ida`), **138 annotated MCP tools** (`ph4ntom-mcp`), a headless session supervisor, and optional standalone AI backends.

### What's new in 7.1.0 — Context-Efficient MCP Profiles

Sending all 138 MCP tool schemas upfront consumes **`103.5 KB` (~`25.8k` MCP wire tokens / ~`14.0k` prompt schema tokens)** on every turn in IDE clients without native tool deferral. **v7.1.0** introduces a hybrid default architecture, BM25 progressive tool discovery, domain toolsets, and compact UTF-8 JSON responses:

| Profile (`--mode` / `IDA_BRIDGE_MCP_MODE`) | Visible `tools/list` | Measured Schema Payload | Default Where |
|:---|:---|:---|:---|
| **`compact`** | `18` tools (`16` pinned core tools + `search_tools` & `call_tool` via FastMCP `BM25SearchTransform`) | **`16.5 KB` wire / `10.2 KB` schema (~`2.5k`–`4.1k` tokens, >82% reduction)** | **`ph4ntom-ida mcp-config`** (`claude`, `cursor`, `windsurf`, `cline`, `codex`, `antigravity`) |
| **`static`** (`--no-debug`) | `95` tools (full static analysis, `ctree`, `microcode`, types, patching — excludes `43` `dbg_*` tools) | `67.5 KB` wire / `35.0 KB` schema (~`8.8k`–`16.9k` tokens) | Optional profile when live debugging is not needed |
| **`full`** | All `138` tools directly | `103.5 KB` wire / `55.9 KB` schema (~`14.0k`–`25.8k` tokens) | **Bare `mcp_server.py` / `ph4ntom-mcp`** (Glama/catalog indexers, `verify_mcp.py`, `check_package.py`, hosts with native `ToolSearch`) |

- **Compact UTF-8 responses**: MCP tools and resources now serialize with `separators=(",", ":")` and `ensure_ascii=False` (~30–40% smaller responses, up to 3× smaller on non-ASCII/UTF-8 strings and comments; set `IDA_BRIDGE_PRETTY_JSON=1` or `--pretty-json` for human debugging).
- **Composable `--toolsets`**: Filter by domain (`sessions`, `navigation`, `code`, `decompiler`, `types`, `curation`, `debugger`, `static`, `all`), e.g. `ph4ntom-mcp --mode compact --toolsets static`.

### What's new in 7.0.0

| Area | Change |
|:---|:---|
| **Headless sessions** | `open_headless_session` / `close_headless_session` (and `ph4ntom-ida headless <binary>`) open binaries without a Qt window: an **idalib** worker, falling back to **TVHEADLESS idat**, then a supervised GUI. Sessions bind a free port in `13370..13389`, use the same 256-bit token and owner-only token files, register as `managed` in `~/.ph4ntom_ida_instances.json`, close themselves after an idle TTL, and an already-open binary is reused transparently. |
| **Struct field xrefs** | `get_struct_field_xrefs(struct, field)` lists every reference to one member through IDA 9.x member tids, with function, access kind and disassembly. |
| **Assembler patching** | `patch_asm(ea, "xor eax, eax; ret", nop_pad, dry_run)` assembles with IDA's assembler (optional `keystone-engine` fallback), checks instruction spans, pads with NOPs on request, returns old/new bytes and disassembly, creates an undo point, and is a reversible `patch-asm` op in `batch_mutations`. |
| **Instruction search** | `search_instructions("xor *, *; ret")` finds instruction sequences (globs or regex) across code segments, paginated and executed in 150 ms main-thread slices with a time budget and resume address. |
| **Batch-first reads** | `batch_query` runs up to 64 `decompile` / `get_disassembly` / xref / caller / CFG / context reads in one round trip with a hard response-size budget. |
| **Exact arithmetic** | `int_convert` returns hex, unsigned, signed 8–64, LE/BE bytes, ASCII, binary and float32/float64 views locally — no IDA call. |
| **Scan cache** | `list_functions` / `list_strings` reuse in-memory snapshots that are invalidated by every bridge write, IDB hooks (renames, function/segment changes, patches) and string-list refreshes. |
| **1-click MCP setup** | `ph4ntom-ida mcp-config --client claude\|cursor\|windsurf\|cline\|codex\|antigravity [--mode compact\|static\|full] [--install]` merges the server entry without touching neighbouring servers. |

All 131 v6.4 tools and every v6.4 security default are unchanged.

---

## ⚡ Quickstart

### 1. Clone & install
```bash
git clone https://github.com/ph4ntom-rev/ph4ntom-ida-bridge.git
cd ph4ntom-ida-bridge
python -m pip install -e ".[mcp]"          # add ,asm for the keystone-engine fallback
```

### 2. Install the plugin into IDA Pro (GUI sessions)
```bash
python cli.py install-plugin --user --force
```
*(Or copy `ida_plugin/ph4ntom_ida_bridge.py` and `api_schema.json` into your IDA `plugins/` directory.) Headless `idalib`/`idat` sessions load the plugin from the package and do not require this step.*

### 3. Register the MCP server with your client
```bash
python cli.py mcp-config --client claude                       # print entry (defaults to --mode compact)
python cli.py mcp-config --client claude --install             # merge it (backup created, other servers kept)
python cli.py mcp-config --client cursor --mode static --install
python cli.py mcp-config --client claude --mode full --install # expose all 138 tools upfront
```
Supported clients: `claude` (Claude Desktop), `cursor`, `windsurf`, `cline`, `codex` (`~/.codex/config.toml`), `antigravity` (`~/.gemini/config/mcp_config.json`). Use `--mode compact|static|full` (default: `compact`), `--toolsets ...`, and `--config PATH` for project-level files. Tokens are never written into client configs; the MCP server reads them from the owner-only token file.

### 4. Analyze
- **GUI:** start IDA, press `Ctrl+Shift+A`, then ask your assistant to work on the open database.
- **Headless:** ask the assistant to call `open_headless_session("C:/samples/target.exe")`, or run:

```bash
python cli.py headless --check                      # idalib / idat availability
python cli.py headless C:/samples/target.exe        # opens, waits for analysis, prints port/pid
python cli.py headless-close target.exe --no-save   # close by port, PID or filename
```

> *"Open C:/samples/target.exe headlessly, find every `xor reg, reg; ret` gadget, batch-decompile their callers, and list all writes to `Config.flags`."*

---

## ⚔️ Comparison

Feature comparison against the two most common IDA MCP servers, based on their public READMEs as of November 2026. "Not documented" means we could not find the capability in the project's documentation; it does not prove absence.

| Capability | **ph4ntom IDA Bridge 7.1** | [mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) | [HexRaysSA/ida-mcp](https://github.com/HexRaysSA/ida-mcp) |
|:---|:---|:---|:---|
| Transport | MCP + REST (150 endpoints) + CLI + Python SDK | MCP | MCP |
| Live GUI session | Yes | Yes | Yes |
| Headless sessions | idalib → TVHEADLESS idat → supervised GUI, idle TTL, reuse of open binaries | idalib supervisor with idle TTL | idalib |
| Multiple concurrent IDBs | Yes (port registry, `select_ida_instance`) | Yes | Yes |
| Struct-member xrefs | `get_struct_field_xrefs` | `xrefs_to_field` | Not documented |
| Assemble & patch | `patch_asm` (IDA assembler + optional keystone, NOP padding, dry run, undo point, batch rollback) | `patch_asm` | Not documented |
| Instruction-sequence search | `search_instructions` (glob/regex, time-sliced, paginated) | Not documented | Not documented |
| Batch reads | `batch_query` (64 ops, response budget) + `decompile_batch` | List-accepting tools | Not documented |
| Exact number conversion | `int_convert` | `int_convert` | Not documented |
| Compensated batch mutations | Names, comments, patches with verified rollback | Not documented | Not documented |
| Hex-Rays AST / microcode | ctree JSON + microcode maturities 0–7 | Not documented | Not documented |
| Live debugger | 40+ tools: watchpoints, conditional BPs, tracing, Appcall, evidence capture | Debugger tools behind an opt-in flag | Not documented |
| Script execution | Off by default (`IDA_BRIDGE_ALLOW_EXEC=1`) | Opt-in | `run_script` |
| Auth on the local socket | 256-bit bearer token, constant-time compare, owner-only DACL token files, Host/Origin checks | Not documented | Not documented |
| Client setup helper | `mcp-config` for 6 clients (`compact`/`static`/`full` profiles) with merge + backup | `--install` for several clients | Documented manual setup |

---

## 🛠️ MCP Tools Reference (138 Tools & 2 Resources)

| Category | Tools | Description |
|:---|:---|:---|
| **🛰️ Sessions & Multi-Instance** | `open_headless_session`, `close_headless_session`, `list_ida_instances`, `select_ida_instance`, `ping` | Headless idalib/idat sessions with idle TTL, transparent reuse, port/PID/filename selection |
| **🔍 Binary, Segments & Vtables** | `get_binary_info`, `list_segments`, `create_segment`, `delete_segment`, `set_segment_attrs`, `read_bytes`, `read_vtable`, `create_vtable_struct` | Metadata, hashes, `module+RVA` / `SEG+0xOFFSET`, segment CRUD, vtable structs |
| **🧩 Decompilation, AST & IDA 9.5 Classes** | `decompile`, `decompile_batch`, `batch_query`, `analyze_function_context`, `get_disassembly`, `get_disasm_range`, `get_instruction`, `get_switch_info`, `get_ctree`, `get_microcode`, `get_local_variables`, `get_stack_vars`, `get_function_details`, `list_classes`, `get_class`, `get_decompiler_timeout`, `set_decompiler_timeout` | Pseudocode, one-shot context, 64-op batch reads, jump tables, ctree JSON, microcode 0–7, class model |
| **🕸️ Callgraphs & Xrefs** | `get_xrefs_to`, `get_xrefs_from`, `get_struct_field_xrefs`, `get_callers`, `get_callees`, `get_call_graph`, `get_basic_blocks`, `get_strings_used` | Filtered xrefs (`XREF_EXACT`), struct-member xrefs, caller trees, CFG |
| **🔎 Search & Exploration** | `list_functions`, `search_function`, `search_bytes`, `search_text`, `search_instructions`, `list_strings`, `list_names`, `get_global_vars`, `list_imports`, `list_exports`, `list_patches`, `list_function_gaps`, `list_bookmarks`, `add_bookmark`, `delete_bookmark`, `get_cursor`, `get_selection`, `wait_for_analysis` | Cached pagination, range filters, instruction-sequence search, gaps, bookmarks |
| **🏷️ Types, Structs & Enums** | `list_structs`, `get_struct`, `create_struct`, `add_struct_member`, `delete_struct`, `apply_struct`, `list_enums`, `get_enum`, `create_enum`, `add_enum_member`, `delete_enum`, `list_types`, `get_type`, `create_type`, `delete_type`, `list_type_libraries`, `load_type_library` | Struct/enum/type CRUD and TIL management |
| **✏️ Mutation, Patching & Code/Data** | `rename_function`, `set_name`, `comment_function`, `set_inline_comment`, `rename_variable`, `set_variable_type`, `set_function_type`, `make_function`, `delete_function`, `make_code`, `make_data`, `undefine`, `reanalyze`, `patch_bytes`, `patch_asm`, `batch_mutations`, `undo`, `redo`, `save_database`, `navigate_to` | Verified renames, typing, assembler patches, compensating batch rollback |
| **🧮 Utilities** | `int_convert` | Local exact conversions: hex, signed/unsigned, LE/BE bytes, ASCII, binary, float32/64 |
| **🐞 Live Debugger & Evidence** | `dbg_get_status`, `dbg_load_debugger`, `dbg_start`, `dbg_exit`, `dbg_list_processes`, `dbg_attach`, `dbg_detach`, `dbg_pause`, `dbg_set_breakpoint`, `dbg_set_watchpoint`, `dbg_list_breakpoints`, `dbg_delete_breakpoint`, `dbg_toggle_breakpoint`, `dbg_update_breakpoint`, `dbg_export_breakpoints`, `dbg_import_breakpoints`, `capture_evidence`, `dbg_continue`, `dbg_step_into`, `dbg_step_over`, `dbg_step_out`, `dbg_run_to`, `dbg_wait_event`, `dbg_get_registers`, `dbg_set_register`, `dbg_read_memory`, `dbg_write_memory`, `dbg_get_memory_map`, `dbg_refresh_memory`, `dbg_search_memory`, `dbg_list_modules`, `dbg_list_threads`, `dbg_thread_action`, `dbg_get_stack`, `dbg_configure_trace`, `dbg_get_trace`, `dbg_clear_trace`, `dbg_list_exceptions`, `dbg_configure_exception`, `dbg_get_events`, `dbg_clear_events`, `dbg_send_command`, `dbg_appcall` | Sliced non-blocking waits, watchpoints, conditional `log_and_continue` breakpoints, `module+RVA` persistence, client-side evidence files |
| **⚡ Dynamic IDAPython** | `execute_idapython` | Opt-in IDAPython execution with structured `result` capture |
| **📦 MCP Resources** | `ida://info`, `ida://schema` | Binary metadata and the REST schema |

### v7.0.0 tool examples

```jsonc
// Open a binary without a GUI; the MCP client switches to it automatically.
open_headless_session({"binary_path": "C:/samples/target.exe", "idle_timeout_sec": 1800})

// One round trip instead of three.
batch_query({"operations_json": "[{\"op\":\"decompile\",\"ea\":\"main\"},{\"op\":\"get_callers\",\"ea\":\"main\"},{\"op\":\"get_basic_blocks\",\"ea\":\"0x140001480\"}]"})

// Who writes Config.flags?
get_struct_field_xrefs({"struct_name": "Config", "field_name": "flags"})

// Preview, then apply, a patch that keeps instruction boundaries intact.
patch_asm({"ea": "0x140001480", "assembly": "xor eax, eax; ret", "nop_pad": true, "dry_run": true})

// Gadget hunt, resumable when the time budget runs out.
search_instructions({"pattern": "pop *; ret", "limit": 50})

int_convert({"values": ["0xfffffffe", "de ad be ef", 1.5]})
```

---

## 🛰️ Headless Sessions

| Mode | Backend | When it is used |
|:---|:---|:---|
| `prefer_headless` (default) | idalib worker → TVHEADLESS `idat` → supervised GUI | First available backend |
| `prefer_gui` | `ida` with `-A` (plugin autostart) → `idat` | Interactive inspection while the agent works |
| `idalib` / `idat` / `gui` | Forced backend | Reproducible automation |

- The supervisor runs inside the MCP server or CLI process. It locates IDA via `--ida-dir`, `IDA_DIR`, `IDADIR`, the registry or standard install paths, probes `import idapro` with `IDADIR`/`PYTHONPATH` set (no `pip install` of the wheel needed; override the interpreter with `IDA_BRIDGE_IDALIB_PYTHON`), and starts the child from an argument list (never a shell).
- Workers host the same plugin code. idalib and TVHEADLESS idat are single-threaded, so HTTP threads hand work to the worker's kernel-thread loop instead of `execute_sync`.
- Sessions are marked `managed` in the registry. Only managed sessions accept `POST /api/session/close` and idle expiry; interactive IDA windows are never closed remotely. `close_headless_session` waits for the worker to save and exit; it terminates a stuck process only with `force=true`.
- Idle TTL counts authenticated requests only (default 3600 s for idalib/idat, disabled for a supervised GUI). On expiry the database is saved (`IDA_BRIDGE_IDLE_SAVE=0` disables) and the process exits.
- Headless workers finish auto-analysis before they start serving; the supervisor allows `startup_timeout + analysis_timeout` for that.
- Children run with `~/.ph4ntom_ida_sessions/` as their working directory (never the sample's folder); logs are written there as owner-only files and pruned after 7 days.

---

## 🔒 Security Model

The bridge runs inside IDA Pro, granting powerful capabilities. Defaults:

- **Loopback binding only**: every server (GUI plugin and headless workers) binds `127.0.0.1` on `13370..13389`.
- **Cryptographic session token**: 256-bit token per instance in `~/.ph4ntom_ida_bridge_token[_<port>]`, compared in constant time on every route except unauthenticated `GET /api/ping` and `GET /api/schema`.
- **Owner-only DACL**: token files, the instance registry and session logs are created with a protected owner-only DACL (Windows) or mode `0600` before data is written.
- **No shell in the supervisor**: argument lists only; binary paths are resolved to absolute regular files; credential/registry files are rejected; `IDA_BRIDGE_DISABLE_AUTH` and token overrides are stripped from child environments.
- **Execution gates unchanged**: `/api/exec`, `/api/dbg/cmd`, `/api/dbg/appcall` and breakpoint conditions need `IDA_BRIDGE_ALLOW_EXEC=1`; debugger launch/attach needs `IDA_BRIDGE_ALLOW_DBG_START=1`. Headless sessions inherit these from the caller's environment; the supervisor never sets them.
- **Read-only mode**: `IDA_BRIDGE_READ_ONLY=1` blocks POST mutations; `batch_query` remains available, `patch_asm` is blocked, and closing with `save=true` is refused.
- **Bounded work**: 5 MiB POST bodies, 16 connections, 64-op batch reads with a response budget, time-sliced instruction search, capped xref scans.

> [!CAUTION]
> Never expose ports 13370–13389 through a public interface, tunnel, or reverse proxy. See [SECURITY.md](SECURITY.md).

---

## 📦 Components

| Path | Purpose |
|:---|:---|
| `ida_plugin/ph4ntom_ida_bridge.py` | IDA plugin and REST server (150 documented endpoints) |
| `api_schema.json` | Machine-readable REST reference |
| `core/client.py` | Authenticated HTTP client with token refresh & multi-instance discovery |
| `core/headless.py` | Headless/GUI session supervisor (discovery, launch, reuse, close) |
| `core/session_worker.py` | idalib / TVHEADLESS idat worker hosting the bridge |
| `core/int_convert.py`, `core/mcp_config.py`, `core/secure_fs.py` | Offline conversions, MCP client config merge, owner-only file helpers |
| `cli.py` | CLI: installer, doctor, headless, mcp-config, evidence, launcher |
| `mcp_server.py` | FastMCP server (`ph4ntom-mcp`) exposing 138 tools and two resources |
| `agent.py` / `swarm_worker.py` | Terminal agent with 5 LLM backends / structured batch worker |
| `.agents/skills/ida-pro/` | Portable IDA Pro 9.5 Agent Skill (`ph4ntom-ida install-skill`) |

---

## 💻 CLI Quick Start

```bash
ph4ntom-ida ping
ph4ntom-ida --version

python cli.py functions --limit 50
python cli.py strings --filter "socket|http|connect"
python cli.py decompile 0x140001000
python cli.py api GET /api/search-insn --param "pattern=xor *, *; ret"
python cli.py api POST /api/batch-query --body '{"operations":[{"op":"decompile","ea":"main"}]}'
python cli.py api POST /api/patch-asm --body '{"ea":"0x140001480","assembly":"nop","dry_run":true}'

python cli.py headless sample.exe --idle-timeout 900
python cli.py instances
python cli.py headless-close 13371
python cli.py int-convert 0xdeadbeef -1 "de ad be ef"
python cli.py mcp-config --client cursor --install
```

---

## ⚡ Optional Dynamic IDAPython Execution

Dynamic execution is off by default. Enable it only on trusted machines, before IDA (or the headless supervisor) starts:

```powershell
$env:IDA_BRIDGE_ALLOW_EXEC = "1"
```

```bash
python cli.py exec "result['ea'] = hex(idc.here())"
python cli.py exec --file custom_scan.py
```

---

## 🤖 Standalone Multi-Backend AI Agent

```bash
python -m pip install -e ".[agents]"
python agent.py --backend ollama        # local
python agent.py --backend gemini        # GEMINI_API_KEY
python agent.py --backend anthropic     # ANTHROPIC_API_KEY
python agent.py --backend openai        # OPENAI_API_KEY
python agent.py --backend deepseek      # DEEPSEEK_API_KEY
```

---

## 🧪 Testing & Verification

```bash
python -m pip install -e ".[dev,mcp]"
python -m compileall -q agent.py cli.py core ida_plugin integrations mcp_server.py server.py swarm_worker.py tests
python -m flake8 . --select=F --exclude=.venv,build
python -m pytest -q
python verify_mcp.py
```

Live verification against IDA Professional 9.5 (idalib and TVHEADLESS idat) is described in [TESTING.md](TESTING.md).

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE).
