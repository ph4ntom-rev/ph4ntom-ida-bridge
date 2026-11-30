import json
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

import cli


def test_parser_exposes_documented_commands():
    parser = cli.build_parser()
    commands = next(action for action in parser._actions if action.dest == "command").choices
    assert {
        "ping",
        "info",
        "functions",
        "strings",
        "decompile",
        "xrefs",
        "exec",
        "api",
        "install-plugin",
        "launch",
    }.issubset(commands)


def test_parse_params_and_json_body():
    assert cli._parse_params(["depth=3", "name=a=b"]) == {"depth": "3", "name": "a=b"}
    assert cli._parse_json_object('{"name":"entry"}', "body") == {"name": "entry"}
    with pytest.raises(ValueError):
        cli._parse_params(["missing-separator"])
    with pytest.raises(ValueError):
        cli._parse_json_object("[]", "body")


def test_install_plugin_copies_plugin_and_schema(tmp_path):
    ida_dir = tmp_path / "ida"
    ida_dir.mkdir()
    ida_executable = ida_dir / "ida64.exe"
    ida_executable.write_bytes(b"")

    result = cli.install_plugin(str(ida_executable))

    assert result["success"] is True
    assert (ida_dir / "plugins" / "ph4ntom_ida_bridge.py").is_file()
    assert (ida_dir / "plugins" / "api_schema.json").is_file()


def test_install_plugin_requires_force_for_differing_file(tmp_path):
    ida_dir = tmp_path / "ida"
    plugin_dir = ida_dir / "plugins"
    plugin_dir.mkdir(parents=True)
    ida_executable = ida_dir / "ida64.exe"
    ida_executable.write_bytes(b"")
    destination = plugin_dir / "ph4ntom_ida_bridge.py"
    destination.write_text("custom", encoding="utf-8")

    result = cli.install_plugin(str(ida_executable))
    forced = cli.install_plugin(str(ida_executable), force=True)

    assert result["success"] is False
    assert forced["success"] is True
    assert Path(str(destination) + ".bak").read_text(encoding="utf-8") == "custom"


def test_main_dispatches_decompile(capsys):
    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=None)
    client.decompile.return_value = {"success": True, "ea": "0x1000"}

    with patch("cli.BridgeClient", return_value=client):
        exit_code = cli.main(["decompile", "0x1000"])

    assert exit_code == 0
    assert json.loads(capsys.readouterr().out)["ea"] == "0x1000"
    client.decompile.assert_called_once_with("0x1000")


def test_mcp_config_codex_single_quoted_inline_and_preserved_servers(tmp_path):
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib
    from core import mcp_config

    # 1. Single-quoted table header [mcp_servers.'ida-bridge']
    cfg1 = tmp_path / "single.toml"
    cfg1.write_text("[mcp_servers.'ida-bridge']\ncommand = 'old'\nargs = []\n", encoding="utf-8")
    res1 = mcp_config.configure("codex", install=True, config_path=str(cfg1))
    assert res1["success"] is True and res1["replaced_existing"] is True
    assert res1["preserved_servers"] == []
    assert "ida-bridge" in tomllib.loads(cfg1.read_text(encoding="utf-8"))["mcp_servers"]

    # 2. Inline table inside [mcp_servers]
    cfg2 = tmp_path / "inline.toml"
    cfg2.write_text('[mcp_servers]\nida-bridge = { command = "old", args = [] }\nother = { command = "x", args = [] }\n', encoding="utf-8")
    res2 = mcp_config.configure("codex", install=True, config_path=str(cfg2))
    assert res2["success"] is True and res2["replaced_existing"] is True
    assert res2["preserved_servers"] == ["other"]
    parsed2 = tomllib.loads(cfg2.read_text(encoding="utf-8"))
    assert "other" in parsed2["mcp_servers"] and "ida-bridge" in parsed2["mcp_servers"]

    # 3. Sub-table [mcp_servers.ida-bridge.env] must not list 'ida-bridge' in preserved_servers
    cfg3 = tmp_path / "subtable.toml"
    cfg3.write_text('[mcp_servers.ida-bridge]\ncommand = "old"\nargs = []\n\n[mcp_servers.ida-bridge.env]\nFOO = "1"\n', encoding="utf-8")
    res3 = mcp_config.configure("codex", install=True, config_path=str(cfg3))
    assert res3["success"] is True and res3["preserved_servers"] == []
    assert tomllib.loads(cfg3.read_text(encoding="utf-8"))["mcp_servers"]["ida-bridge"]["env"]["FOO"] == "1"


def test_cli_int_convert_accepts_negative_non_decimal_literals(capsys):
    rc = cli.main(["--compact", "int-convert", "-inf", "-DEADh", "-0b101"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["success"] is True and out["errors"] == 0
    assert out["results"][1]["signed_64"] == -0xDEAD
    assert out["results"][2]["signed_64"] == -5


def test_round4_int_convert_trailing_size_and_other_subcommand_filter(capsys):
    rc1 = cli.main(["--compact", "int-convert", "-1", "--size", "4"])
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 0 and out1["success"] is True
    assert out1["results"][0]["width_bytes"] == 4 and out1["results"][0]["hex"] == "0xffffffff"

    rc2 = cli.main(["--compact", "int-convert", "0x100", "--size", "1"])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 1 and out2["success"] is False and out2["errors"] == 1
    assert "does not fit" in out2["results"][0]["error"]

    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=None)
    client.strings.return_value = {"strings": [], "count": 0}
    with patch("cli.BridgeClient", return_value=client):
        rc3 = cli.main(["--compact", "strings", "--filter", "int-convert", "--limit", "5"])
    out3 = json.loads(capsys.readouterr().out)
    assert rc3 == 0 and out3["count"] == 0
    client.strings.assert_called_once_with("int-convert", limit=5, offset=0)



