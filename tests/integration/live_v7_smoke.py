"""Live v7.0.0 smoke test against a real IDA 9.x installation (headless idalib or idat).

Copies the compiled fixture into a disposable directory, opens it through the
supervisor, exercises the v7 REST surface and the MCP tools, then closes the
session with save=false and checks that the process exited and unregistered.

    python tests/integration/live_v7_smoke.py --fixture v7_fixture.exe --mode idalib --report idalib.json
"""
import argparse
import asyncio
import json
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core import headless  # noqa: E402
from core.client import BridgeClient  # noqa: E402

results = []


def check(name, condition, detail=None):
    results.append({"check": name, "success": bool(condition), **({"detail": detail} if detail is not None else {})})
    return bool(condition)


def run_rest(port):
    client = headless._client_for(port, timeout=120)
    with client:
        ping = client.ping()
        check("ping_version_and_managed", ping.get("version") == "7.1.0" and ping.get("managed_session") is True, ping)
        first = client.get("/api/functions-page", limit=5)
        second = client.get("/api/functions-page", limit=5)
        check("functions_page_cached_second_call", first.get("cached") is False and second.get("cached") is True)
        gen0 = client.get("/api/cache").get("generation")
        search = client.get("/api/search-insn", pattern="xor *, *; ret", limit=10)
        check("search_insn_xor_ret", search.get("returned", 0) >= 1 and not search.get("error"),
              {k: search.get(k) for k in ("returned", "scanned_heads", "timed_out")})
        regex = client.get("/api/search-insn", pattern=r"^mov eax, \[", regex="1", limit=5)
        check("search_insn_regex", regex.get("returned", 0) >= 1)
        bad = client.get("/api/search-insn", pattern="(a+)+$", regex="1")
        check("search_insn_rejects_nested_quantifier", bad.get("success") is False)
        bq = client.post("/api/batch-query", {"operations": [
            {"op": "decompile", "ea": "v7_get_b"}, {"op": "callers", "ea": "v7_get_b"},
            {"op": "get_basic_blocks", "ea": "main"}, {"op": "nope", "ea": "0"}]})
        oks = [r["ok"] for r in bq.get("results", [])]
        check("batch_query_isolation", oks == [True, True, True, False], oks)
        created = client.post("/api/struct/create", {"definition": "struct v7_obj { int a; int b; long long c; };"})
        check("struct_create", created.get("success") is True, created)
        sx = client.get("/api/struct-field-xrefs", struct="v7_obj", field="b")
        check("struct_field_xrefs_contract", sx.get("field") == "b" and sx.get("field_offset") == "0x4"
              and isinstance(sx.get("xrefs"), list), {k: sx.get(k) for k in ("field", "field_offset", "total")})
        missing = client.get("/api/struct-field-xrefs", struct="v7_obj", field="zzz")
        check("struct_field_xrefs_missing_lists_fields", missing.get("fields") == ["a", "b", "c"])
        gen1 = client.get("/api/cache").get("generation")
        check("cache_invalidated_by_write", gen1 > gen0, {"before": gen0, "after": gen1})
        dry = client.post("/api/patch-asm", {"ea": "v7_zero", "assembly": "mov eax, 0x1337; ret",
                                             "nop_pad": True, "dry_run": True})
        check("patch_asm_dry_run", dry.get("success") is True and dry.get("dry_run") is True, dry.get("new_bytes"))
        before = client.get(f"/api/bytes/{dry['ea']}/{dry['size']}")
        real = client.post("/api/patch-asm", {"ea": "v7_zero", "assembly": "mov eax, 0x1337; ret", "nop_pad": True})
        after = client.get(f"/api/bytes/{dry['ea']}/{dry['size']}")
        check("patch_asm_write_and_readback", real.get("success") is True and real.get("function_preserved") is True
              and json.dumps(after) != json.dumps(before), real.get("new_disasm"))
        patches = client.get("/api/patches")
        check("patch_listed", patches.get("count", 0) >= 1)
        fn = client.get("/api/function/v7_zero/details")
        check("function_survives_patch", not fn.get("error"), fn.get("name"))
        preview = client.post("/api/batch", {"mutations": [
            {"op": "patch-asm", "ea": "v7_get_b", "assembly": "nop; nop", "nop_pad": True},
            {"op": "comment", "ea": "v7_get_b", "comment": "v7 smoke"}], "dry_run": True})
        check("batch_patch_asm_preview", preview.get("status") == "preview", preview.get("plan"))
        overlap = client.post("/api/batch", {"mutations": [
            {"op": "patch-bytes", "ea": "v7_get_b", "bytes": "9090"},
            {"op": "patch-bytes", "ea": "v7_get_b", "bytes": "90"}]})
        check("batch_rejects_overlapping_patches", overlap.get("phase") == "validation")
        no_ea = client.post("/api/patch-asm", {"assembly": "nop"})
        check("patch_asm_requires_ea", no_ea.get("success") is False)
        session = client.get("/api/session")
        check("session_info", session.get("managed") is True and bool(session.get("nonce")), session.get("mode"))


async def run_mcp(binary):
    import mcp_server
    from fastmcp import Client

    async with Client(mcp_server.mcp) as mcp:
        opened = json.loads((await mcp.call_tool("open_headless_session", {"binary_path": str(binary)})).content[0].text)
        check("mcp_open_reuses_session", opened.get("reused") is True and opened.get("selected") is True)
        dec = json.loads((await mcp.call_tool("decompile", {"ea": "v7_get_b"})).content[0].text)
        check("mcp_decompile", "return" in (dec.get("pseudocode") or ""))
        bq = json.loads((await mcp.call_tool("batch_query", {"operations_json": json.dumps(
            [{"op": "get_xrefs_to", "ea": "v7_get_b"}, {"op": "get_instruction", "ea": "v7_get_b"}])})).content[0].text)
        check("mcp_batch_query", bq.get("ok_count") == 2)
        conv = json.loads((await mcp.call_tool("int_convert", {"values": ["0xfffffffe", "de ad be ef"]})).content[0].text)
        check("mcp_int_convert", conv["results"][0]["signed_32"] == -2
              and conv["results"][1]["big_endian_value"]["hex"] == "0xdeadbeef")
        found = json.loads((await mcp.call_tool("search_instructions", {"pattern": "xor *, *; ret"})).content[0].text)
        check("mcp_search_instructions", found.get("returned", 0) >= 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--mode", choices=("idalib", "idat", "gui"), default="idalib")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="ph4ntom-v7-live-"))
    binary = work / args.fixture.name
    shutil.copyfile(args.fixture, binary)
    port = None
    try:
        started = time.time()
        opened = headless.open_session(str(binary), mode=args.mode, idle_timeout_sec=900)
        check("open_session", opened.get("success") is True and opened.get("mode") == args.mode,
              {k: opened.get(k) for k in ("mode", "port", "pid", "startup_sec", "error", "log_tail")})
        if opened.get("success"):
            port = opened["port"]
            run_rest(port)
            reuse = headless.open_session(str(binary), mode=args.mode)
            check("transparent_reuse", reuse.get("reused") is True)
            asyncio.run(run_mcp(binary))
            closed = headless.close_session(str(port), save=False)
            check("close_session_graceful", closed.get("success") is True and closed.get("graceful") is True, closed)
            gone = all(item.get("port") != port for item in headless.list_live_instances())
            check("registry_entry_removed", gone)
            check("process_exited", not BridgeClient._is_pid_alive(opened["pid"]))
        check("elapsed_sec", True, round(time.time() - started, 1))
    except Exception:
        results.append({"check": "exception", "success": False, "error": traceback.format_exc()})
        if port is not None:
            try:
                headless.close_session(str(port), save=False, force=True, timeout=30)
            except Exception:
                pass
    finally:
        shutil.rmtree(work, ignore_errors=True)
    report = {"mode": args.mode, "success": all(r["success"] for r in results),
              "passed": sum(r["success"] for r in results), "total": len(results), "results": results}
    if args.report:
        args.report.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(json.dumps(report, indent=2, default=str))
    raise SystemExit(0 if report["success"] else 1)


if __name__ == "__main__":
    main()
