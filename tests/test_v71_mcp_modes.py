"""TDD tests for v7.1.0 MCP context modes (full / static / compact), toolsets, compact JSON, and mcp_config defaults."""
import asyncio
import json

import pytest
from fastmcp import Client

import cli
import mcp_server
from core import mcp_config


def test_v71_default_bare_server_keeps_full_138_tools_and_complete_toolset_partition():
    assert mcp_server.__version__ == "7.1.0"
    tools = asyncio.run(mcp_server.mcp.list_tools())
    resources = asyncio.run(mcp_server.mcp.list_resources())
    names = {t.name for t in tools}
    assert len(tools) == 138
    assert len(resources) == 2
    assert all(t.annotations is not None for t in tools)

    # Every one of the 138 tools must belong to exactly one named toolset (no orphans, no duplicates)
    seen = set()
    for ts_name, members in mcp_server.TOOLSETS.items():
        overlap = seen & set(members)
        assert not overlap, f"Duplicate tools in toolset {ts_name}: {overlap}"
        seen |= set(members)
    assert seen == names
    assert len(mcp_server.TOOLSETS["debugger"]) == 43


def test_v71_compact_mode_slashes_tools_list_payload_and_supports_bm25_discovery_and_proxy_execution(monkeypatch):
    full_srv = mcp_server.create_mcp_server(mode="full")
    compact_srv = mcp_server.create_mcp_server(mode="compact")

    called = []
    monkeypatch.setattr(
        mcp_server.client,
        "call_api",
        lambda method, path, payload=None, timeout=None: (
            called.append((method, path, payload))
            or {"ea": "0x1000", "maturity": 0, "lines": ["mov eax, 1"], "pseudocode": "int f() { return 1; }"}
        ),
    )

    async def run():
        async with Client(full_srv) as cf, Client(compact_srv) as cc:
            full_tools = await cf.list_tools()
            compact_tools = await cc.list_tools()

            full_bytes = len(json.dumps([t.model_dump(exclude_none=True) for t in full_tools], ensure_ascii=False))
            compact_bytes = len(json.dumps([t.model_dump(exclude_none=True) for t in compact_tools], ensure_ascii=False))

            compact_names = {t.name for t in compact_tools}
            assert "search_tools" in compact_names and "call_tool" in compact_names
            assert set(mcp_server.COMPACT_ALWAYS_VISIBLE).issubset(compact_names)
            assert len(compact_tools) == len(mcp_server.COMPACT_ALWAYS_VISIBLE) + 2
            assert all(t.annotations is not None for t in compact_tools)

            # Compact schema payload must cut >80% of tools/list size (< 18 KB vs ~103.5 KB)
            assert full_bytes > 90_000
            assert compact_bytes < 18_000

            # Hidden tools are absent from upfront list_tools()
            assert "get_microcode" not in compact_names
            assert "dbg_set_breakpoint" not in compact_names

            # Pinned tools execute directly in 1 step
            direct_res = await cc.call_tool("decompile", {"ea": "0x1000"})
            assert not direct_res.is_error
            assert json.loads(direct_res.content[0].text)["pseudocode"] == "int f() { return 1; }"

            # Hidden tools are discoverable via search_tools and callable via call_tool
            search_mc = await cc.call_tool("search_tools", {"query": "microcode IR maturity deobfuscation"})
            assert not search_mc.is_error
            found_mc = json.loads(search_mc.content[0].text)
            assert any(item["name"] == "get_microcode" for item in found_mc)
            assert "\n  " not in search_mc.content[0].text

            search_bp = await cc.call_tool("search_tools", {"query": "hardware breakpoint condition"})
            found_bp = json.loads(search_bp.content[0].text)
            assert any(item["name"] == "dbg_set_breakpoint" for item in found_bp)

            proxy_mc = await cc.call_tool(
                "call_tool",
                {"name": "get_microcode", "arguments": {"ea": "0x1000", "maturity": 0}},
            )
            assert not proxy_mc.is_error
            assert json.loads(proxy_mc.content[0].text)["maturity"] == 0

            proxy_local = await cc.call_tool(
                "call_tool",
                {"name": "int_convert", "arguments": {"values": "0x41"}},
            )
            assert not proxy_local.is_error
            assert json.loads(proxy_local.content[0].text)["results"][0]["unsigned_dec"] == 65

    asyncio.run(run())
    assert ("GET", "/api/function/0x1000/pseudocode", {}) in called
    assert ("GET", "/api/function/0x1000/microcode", {"maturity": 0}) in called


def test_v71_static_mode_and_toolsets_filter_out_debugger_even_through_compact_proxy():
    static_srv = mcp_server.create_mcp_server(mode="static")
    static_tools = asyncio.run(static_srv.list_tools())
    static_names = {t.name for t in static_tools}
    assert len(static_tools) == 95
    assert not any(n.startswith("dbg_") for n in static_names)
    assert "capture_evidence" not in static_names
    assert {"decompile", "get_microcode", "get_ctree", "patch_asm", "open_headless_session", "batch_query"}.issubset(static_names)

    subset_srv = mcp_server.create_mcp_server(mode="full", toolsets="sessions,decompiler")
    subset_names = {t.name for t in asyncio.run(subset_srv.list_tools())}
    assert subset_names == set(mcp_server.TOOLSETS["sessions"]) | set(mcp_server.TOOLSETS["decompiler"])

    # Combining compact + static toolset hides debugger tools from search_tools AND blocks call_tool proxy
    compact_static = mcp_server.create_mcp_server(mode="compact", toolsets="static")

    async def verify_blocked():
        async with Client(compact_static) as c:
            s_res = await c.call_tool("search_tools", {"query": "dbg_set_breakpoint watchpoint debugger"})
            found_names = {item["name"] for item in json.loads(s_res.content[0].text)}
            assert not (found_names & set(mcp_server.TOOLSETS["debugger"]))

            err_res = await c.call_tool(
                "call_tool",
                {"name": "dbg_get_status", "arguments": {}},
                raise_on_error=False,
            )
            assert err_res.is_error

    asyncio.run(verify_blocked())

    with pytest.raises(ValueError, match="mode"):
        mcp_server.create_mcp_server(mode="invalid_mode")
    with pytest.raises(ValueError, match="toolset"):
        mcp_server.create_mcp_server(mode="full", toolsets="sessions,nonexistent_set")


def test_v71_compact_json_utf8_default_and_pretty_json_env_override(monkeypatch):
    monkeypatch.delenv("IDA_BRIDGE_PRETTY_JSON", raising=False)
    monkeypatch.setattr(
        mcp_server.client,
        "call_api",
        lambda method, path, payload=None, timeout=None: {"name": "функция_проверки", "ea": "0x140001000", "items": [1, 2, 3]},
    )

    compact_out = mcp_server.get_binary_info()
    assert compact_out == '{"name":"функция_проверки","ea":"0x140001000","items":[1,2,3]}'
    assert "\\u04" not in compact_out and "\n" not in compact_out

    res_info = mcp_server.binary_info()
    assert res_info == compact_out

    monkeypatch.setenv("IDA_BRIDGE_PRETTY_JSON", "1")
    pretty_out = mcp_server.get_binary_info()
    assert "\n  " in pretty_out and "функция_проверки" in pretty_out


def test_v71_mcp_config_defaults_to_compact_and_cli_supports_mode_and_cline(tmp_path, capsys):
    # 1. mcp_config defaults to --mode compact for IDE clients (JSON and Codex TOML, plus Cline)
    cfg_cursor = tmp_path / "cursor_mcp.json"
    res_def = mcp_config.configure("cursor", install=True, config_path=str(cfg_cursor))
    assert res_def["success"] is True and res_def["mode"] == "compact"
    saved_cursor = json.loads(cfg_cursor.read_text(encoding="utf-8"))
    assert saved_cursor["mcpServers"]["ida-bridge"]["args"][-2:] == ["--mode", "compact"]

    # 2. Explicit --mode static / --mode full / --toolsets in CLI mcp-config
    cfg_cline = tmp_path / "cline_mcp.json"
    rc_static = cli.main(["--compact", "mcp-config", "--client", "cline", "--mode", "static", "--install", "--config", str(cfg_cline)])
    out_static = json.loads(capsys.readouterr().out)
    assert rc_static == 0 and out_static["mode"] == "static"
    saved_cline = json.loads(cfg_cline.read_text(encoding="utf-8"))
    assert saved_cline["mcpServers"]["ida-bridge"]["args"][-2:] == ["--mode", "static"]

    cfg_codex = tmp_path / "codex.toml"
    rc_full = cli.main([
        "--compact", "mcp-config", "--client", "codex", "--mode", "full",
        "--toolsets", "sessions,decompiler", "--install", "--config", str(cfg_codex),
    ])
    out_full = json.loads(capsys.readouterr().out)
    assert rc_full == 0 and out_full["mode"] == "full"
    codex_txt = cfg_codex.read_text(encoding="utf-8")
    assert '"--mode", "full"' in codex_txt and '"--toolsets", "sessions,decompiler"' in codex_txt

    with pytest.raises(ValueError, match="mode"):
        mcp_config.configure("cursor", mode="bogus", config_path=str(cfg_cursor))


def test_v71_mcp_server_cli_arg_and_env_precedence(monkeypatch):
    monkeypatch.delenv("IDA_BRIDGE_MCP_MODE", raising=False)
    monkeypatch.delenv("IDA_BRIDGE_MCP_TOOLSETS", raising=False)

    # Bare startup defaults to full (138 tools for Glama / verify_mcp / check_package)
    opts_bare = mcp_server._resolve_runtime_options([])
    assert opts_bare["mode"] == "full" and opts_bare["toolsets"] is None

    # Env var sets mode when CLI flag omitted, and CLI flag overrides env var
    monkeypatch.setenv("IDA_BRIDGE_MCP_MODE", "compact")
    assert mcp_server._resolve_runtime_options([])["mode"] == "compact"
    assert mcp_server._resolve_runtime_options(["--mode", "full"])["mode"] == "full"
    assert mcp_server._resolve_runtime_options(["--no-debug"])["mode"] == "static"
