---
name: ida-pro
description: >-
  Use when reverse engineering binaries, firmware, drivers, or malware in IDA Pro 9.x,
  reconstructing C++/Rust/Go types and vtables, deobfuscating Hex-Rays ctree or microcode,
  writing IDAPython 9.5 scripts, patching code, or debugging live targets through IDA.
---

# IDA Pro 9.5 Reverse Engineering & Analysis

## Overview

Evidence-driven binary, firmware, and live-debugger analysis in **IDA Pro 9.0–9.5**. Always prefer structured MCP/CLI primitives over raw `execute_idapython` (disabled by default), lock the target IDA instance before writes, and treat database mutations as non-transactional.

**COMPANION SKILL:** Use `ida-bridge` for bridge connectivity, CLI flags, headless sessions, MCP context profiles (`compact` / `static` / `full`), and the full 138-tool MCP catalog (ph4ntom IDA Bridge v7.1.0).

> **Note (`compact` MCP mode):** When connected via `--mode compact` (default in `mcp-config`), 16 core triage/curation tools are directly visible and the remaining 122 tools (`get_microcode`, `get_ctree`, `read_vtable`, `search_instructions`, `int_convert`, `dbg_*`, etc.) are 1-step accessible via `search_tools(query=...)` -> `call_tool(name=..., arguments={...})`.

## Operational Workflow

1. **Lock Session & Capabilities**
   - No IDA window open? Call `open_headless_session(binary_path)` (idalib → idat → GUI); it reuses a session that already has the binary open and selects it automatically. Close it with `close_headless_session(target, save=...)` when done.
   - Call `ping` to inspect `version`, `managed_session`, `session_mode`, `dynamic_exec_enabled`, `dbg_start_enabled`, and `read_only`.
   - Whenever multiple IDBs could be open, call `list_ida_instances` -> `select_ida_instance(target="<pid|port|filename>")` -> `get_binary_info` before any mutation or `save_database`.

2. **Triage & Architecture Addressing**
   - Map `list_segments`, `list_imports`, `list_exports`, `list_strings`, `list_functions` (cached; responses carry `cached`), and `list_function_gaps`.
   - **Raw Firmware (`imagebase == 0x0`)**: `entry_point` may be `null`; bridge `module_rva` formats addresses as `SEG+0xOFFSET` (e.g., `ROM+0x7498`). Persist firmware breakpoints as absolute EAs (use hardware execution BPs in flash/ROM), never bare segment offsets.
   - **ASLR Binaries/DLLs**: Persist breakpoints as `module+RVA` (`target.dll+0x1234`), computed from `runtime_ea - module_base` (not `get_imagebase()` for secondary DLLs).
   - **Numbers**: never convert hex/signed/endianness/float bit patterns mentally — call `int_convert(values)` (local, no IDA round trip).

3. **Decompilation, Classes & IR Inspection**
   - Start with `analyze_function_context(ea)` (one-shot pseudocode, lvars, callers, callees, strings, xrefs, CFG).
   - For several functions, use one `batch_query('[{"op":"decompile","ea":"..."},{"op":"get_callers","ea":"..."}]')` instead of many calls; check each item's `ok` and the top-level `truncated`.
   - Drop to `get_microcode(ea, maturity=0..7)` or `get_ctree(ea)` when Hex-Rays optimizes away dead stores, opaque predicates, or indirect jumps.
   - Use `list_classes` / `get_class` for IDA 9.5 C++, Swift, Go, Rust, and Dalvik class hierarchies.

4. **Search, Types, Field Usage & Vtables**
   - Instruction idioms: `search_instructions("xor *, *; ret")`, `"call *; test eax, eax; j* *"`, or `regex=True`; continue with `start_ea=resume_start_ea` when `timed_out`.
   - Register custom structs/enums first via `create_struct` / `create_type` / `create_enum` (`parse_errors == 0` means success).
   - Find every read/write of a member with `get_struct_field_xrefs(struct_name, field_name_or_offset)`; it only sees operands IDA has typed with that struct (struct offsets / typed pointers).
   - Use `read_vtable` and `create_vtable_struct` (automatically strips ARM32 Thumb bit `0` via `ptr & ~1`).

5. **Safe Database Curation & Patching (No Fake ACID Claims)**
   - **Compensated Batch**: `batch_mutations(mutations, dry_run=True, mode="rollback")` supports `rename-func`, `comment-func`, `comment`, `patch-bytes`, and `patch-asm`. Execute with `dry_run=False` only after a clean preview, then verify `rollback_complete` and `state`.
   - **Assembler patches**: preview `patch_asm(ea, asm, nop_pad=True, dry_run=True)`; inspect `leftover_partial_bytes` and `old_disasm` before writing. `ea` must be an instruction start.
   - **Types & Locals**: `rename-var`, `create-struct`, and `set-type` (function prototype) require `mode="best_effort"` (no automatic rollback). **Local variable retyping (`set_variable_type`) is NOT a `batch_mutations` op** — call `set_variable_type(ea, var_name, type_str)` per variable and confirm in fresh `decompile(ea)`.
   - **Persistence**: Never call `save_database` (or `close_headless_session(save=True)`) if any step failed (`failed_at` present or `state == "inspect_required"`), and never save `.i64`/`.idb` without explicit user authorization for persistent DB writes. Managed sessions auto-save on idle expiry unless started with `IDA_BRIDGE_IDLE_SAVE=0`.

6. **Live Debugging & Evidence**
   - Use built-in `dbg_step_*`, `dbg_continue(..., wait=True)`, `dbg_wait_event`, and `capture_evidence(..., save_path)` (saved client-side).
   - Respect default security gates: `IDA_BRIDGE_ALLOW_DBG_START=1` gates `dbg_start`, `dbg_attach`, local `dbg_load_debugger`, and inactive `dbg_run_to`; `IDA_BRIDGE_ALLOW_EXEC=1` gates `execute_idapython`, `dbg_send_command`, `dbg_appcall`, and breakpoint `condition` scripts.

## Red Flags & Common Mistakes

| Mistake / Rationalization | Reality in IDA Pro 9.5 + `ida-bridge` |
|:---|:---|
| Importing `ida_struct` or `ida_enum`, or calling `inf_is_32bit()` | Removed in IDA 9.0+. Use `ida_typeinf` (`tinfo_t`, `udt_type_data_t`, `udm_t`, `get_udm_tid`) and `ida_ida.inf_is_32bit_exactly()`. |
| Passing `False` as 3rd arg to `ida_typeinf.parse_decls` | Signature is `parse_decls(til, input, printer, hti_flags)` — pass `None` for `printer`, or use `idc.parse_decls(decl, idc.PT_TYP)`. |
| Polling `wait_for_next_event` with `WFNE_NOWAIT` | In IDA 9.5, `WFNE_NOWAIT` does **not** dequeue events and immediately returns `DEC_TIMEOUT (0)`. Slice waits with `WFNE_USEC \| WFNE_SILENT` and `timeout >= 40000` (`40ms`). |
| Calling IDA APIs from a worker thread in idalib | idalib is single-threaded: every kernel call must run on the thread that imported `idapro` (the bridge's session worker does this for you). |
| Computing `0xFFFFFFF0` as `-16` "in your head" for a 64-bit operand | Call `int_convert` — it returns `signed_32` and `signed_64` separately. |
| Patching with `patch_bytes` and hand-assembled opcodes | Use `patch_asm` (`dry_run` first); it checks instruction spans and pads with NOPs. |
| Reaching for `execute_idapython` first under time pressure | Disabled by default (`HTTP 403`). Use structured MCP tools (`create_struct`, `batch_mutations`, `set_variable_type`, `patch_asm`). |
| Putting `set_variable_type` inside `batch_mutations` or claiming 100% ACID rollback | Only `rename-func`, `comment-func`, `comment`, `patch-bytes`, `patch-asm` compensate in `rollback` mode; call `set_variable_type` separately and use `undo` if a `best_effort` step fails. |

## Detailed References

- **IDA 9.5 IDAPython SDK, `ida_typeinf` & Sync/Wait Contracts**: [idapython-95-sdk.md](./references/idapython-95-sdk.md)
- **Raw Firmware (`0x0` Base), ASLR RVAs, ARM Thumb Vtables & Classes**: [firmware-types-and-vtables.md](./references/firmware-types-and-vtables.md)
- **Batch Mutation Schemas, Assembler Patches, Microcode (`0..7`), `ctree` & Live Debugging**: [debugging-microcode-and-batch.md](./references/debugging-microcode-and-batch.md)
