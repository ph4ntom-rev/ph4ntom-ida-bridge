"""TDD regression tests for Stage 2 deep audit findings across core, CLI, MCP, and IDA 9.5 plugin."""
import json
import os
import sys
import types

import pytest
import requests

import cli
import mcp_server
from core import headless, mcp_config, secure_fs
from core.client import BridgeClient
from core.int_convert import convert_one, convert_values
from tests.test_v7_features import FakeCode, _Served, _load_v7


@pytest.fixture
def plugin(monkeypatch, tmp_path):
    return _load_v7(monkeypatch, tmp_path)


@pytest.fixture
def served(plugin):
    bridge = _Served(plugin)
    try:
        yield bridge
    finally:
        bridge.close()


def test_ntfs_short_83_names_trailing_dots_spaces_and_reserved_devices_blocked(plugin, tmp_path, monkeypatch):
    # 1. Trailing dots and trailing spaces on ordinary (non-credential) path components must be rejected
    out_dir = tmp_path / "exports"
    out_dir.mkdir()
    plugin.ALLOWED_EXPORT_ROOTS = (str(out_dir.resolve()),)

    trailing_bad = [
        str(out_dir / "report.json..."),
        str(out_dir / "report.c . "),
        str(tmp_path / "dir..." / "report.json"),
    ]
    for raw in trailing_bad:
        with pytest.raises(ValueError):
            secure_fs.validate_user_file_path(raw)
        with pytest.raises((ValueError, PermissionError)):
            plugin._validate_trusted_file_path(raw, write=True, roots=[str(tmp_path)])
        with pytest.raises(headless.HeadlessError):
            headless.validate_binary_path(raw)

    # 2. Windows reserved DOS device names (NUL, CON.json, COM1.txt, LPT1) must be rejected on Windows
    if os.name == "nt":
        for dev in ("NUL", str(out_dir / "CON.json"), str(out_dir / "COM1.txt"), str(out_dir / "LPT1")):
            with pytest.raises(ValueError):
                secure_fs.validate_user_file_path(dev)
            with pytest.raises((ValueError, PermissionError)):
                plugin._validate_trusted_file_path(dev, write=True, roots=[str(tmp_path)])
            with pytest.raises(headless.HeadlessError):
                headless.validate_binary_path(dev)

        # 3. 8.3 short name expansion via GetLongPathNameW even when child file does not exist yet
        real_sessions = tmp_path / ".ph4ntom_ida_sessions"
        real_sessions.mkdir()
        short_alias = str(tmp_path / "PH4NTO~1" / "nonexistent_sub" / "out.json")
        monkeypatch.setattr(
            secure_fs,
            "_expand_win32_long_path",
            lambda p: str(real_sessions / "nonexistent_sub" / "out.json") if "PH4NTO~1" in str(p) else str(p),
            raising=False,
        )
        with pytest.raises(ValueError, match="credential|registry"):
            secure_fs.validate_user_file_path(short_alias)

    # 4. Symlink refusal in cli.install_plugin and mcp_config default path
    if hasattr(os, "symlink"):
        real_dir = tmp_path / "real_target"
        real_dir.mkdir()
        link_dir = tmp_path / "linked_codex"
        try:
            os.symlink(real_dir, link_dir, target_is_directory=True)
        except OSError:
            link_dir = None
        if link_dir is not None:
            monkeypatch.setenv("CODEX_HOME", str(link_dir))
            with pytest.raises(ValueError, match="[Ss]ymlink|junction"):
                mcp_config.configure("codex", install=True)
            inst_res = cli.install_plugin("", force=True, plugin_dir_override=link_dir)
            assert inst_res["success"] is False


def test_select_instance_rejects_unregistered_unreachable_numeric_targets_and_unicode_digits(tmp_path, monkeypatch):
    reg = tmp_path / "instances.json"
    tok = tmp_path / ".ph4ntom_ida_bridge_token"
    tok.write_text("active_tok_13370", encoding="utf-8")
    monkeypatch.setenv("IDA_BRIDGE_INSTANCES_FILE", str(reg))
    monkeypatch.setenv("IDA_BRIDGE_TOKEN_FILE", str(tok))
    reg.write_text(
        json.dumps({
            "13370": {
                "port": 13370,
                "url": "http://127.0.0.1:13370",
                "pid": os.getpid(),
                "filename": "v7_fixture.exe",
                "token_path": str(tok),
            },
            "²": {"port": 13371, "url": "http://127.0.0.1:13371", "pid": os.getpid(), "filename": "sup.exe"},
        }),
        encoding="utf-8",
    )

    c = BridgeClient("http://127.0.0.1:13370", token="sticky_tok")
    try:
        # Unicode superscript digits must not raise ValueError in int(...)
        assert c.select_instance("²")["success"] is False
        assert headless.resolve_instance("²") is None

        # Nonexistent PID / port where no bridge responds must fail and preserve base_url + token!
        monkeypatch.setattr(
            "core.client.requests.Session.request",
            lambda *_a, **_kw: (_ for _ in ()).throw(requests.ConnectionError("closed")),
        )
        res_dead = c.select_instance("59999")
        assert res_dead["success"] is False
        assert c.base_url == "http://127.0.0.1:13370"
        assert c.session.headers.get("Authorization") == "Bearer sticky_tok"
    finally:
        c.close()


def test_int_convert_rejects_boolean_size_and_mcp_clamps_huge_timeout(monkeypatch):
    with pytest.raises(ValueError):
        convert_one(42, size=True)
    with pytest.raises(ValueError):
        convert_values([42], size=True)
    with pytest.raises(ValueError):
        convert_values([42], size=False)

    monkeypatch.setattr(
        mcp_server.client,
        "call_api",
        lambda method, path, payload=None, timeout=None: {"success": True, "timed_out": True},
    )
    out = json.loads(mcp_server.dbg_wait_event(timeout=10 ** 400))
    assert out["timed_out"] is True


def test_get_routes_require_explicit_ea_and_strict_query_params(served, monkeypatch):
    p = served.plugin
    called_eas = []
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    monkeypatch.setattr(p, "get_analyze_context", lambda ea: called_eas.append(("ctx", ea)) or {"ea": hex(ea)})
    monkeypatch.setattr(
        p, "get_disasm_range", lambda ea, end_ea=None, count=100: called_eas.append(("dis", ea)) or {"start_ea": hex(ea)}
    )
    monkeypatch.setattr(p, "HAS_HEXRAYS", True)

    assert served.get("/api/macro/analyze_context").status_code == 400
    assert served.get("/api/disasm-range").status_code == 400
    assert called_eas == []

    # Explicit 0 / 0x0 must still succeed for 0x0-based firmware
    assert served.get("/api/macro/analyze_context", ea="0x0").status_code == 200
    assert served.get("/api/disasm-range", start="0").status_code == 200
    assert called_eas == [("ctx", 0), ("dis", 0)]

    for path, params in (
        ("/api/function/0x1000/microcode", {"maturity": "-1"}),
        ("/api/function/0x1000/microcode", {"maturity": "99"}),
        ("/api/function/0x1000/microcode", {"maturity": str(10 ** 30)}),
        ("/api/dbg/regs", {"tid": "-1"}),
        ("/api/dbg/regs", {"tid": str(10 ** 20)}),
        ("/api/dbg/memory/0x1000/4/extra", {}),
        ("/api/search-bytes/ZZZZ", {}),
        ("/api/search-text/%20%20", {}),
        ("/api/search-insn", {"pattern": "nop", "regex": "maybe"}),
        ("/api/strings", {"refresh": "invalid"}),
    ):
        r = served.get(path, **params)
        assert r.status_code == 400, (path, params, r.status_code, r.text)


def test_post_routes_reject_omitted_comment_value_timeout_and_empty_trace_config_without_mutating(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    monkeypatch.setattr(p, "HAS_HEXRAYS", True)

    def forbid(*_a, **_kw):
        raise AssertionError("SDK mutator must not run when required field is omitted")

    monkeypatch.setattr(p.idc, "set_func_cmt", forbid, raising=False)
    monkeypatch.setattr(p.idc, "set_cmt", forbid, raising=False)
    monkeypatch.setattr(p.idc, "add_enum_member", forbid, raising=False)
    monkeypatch.setattr(p.ida_hexrays, "decompile", forbid, raising=False)
    monkeypatch.setattr(p.ida_hexrays, "set_decompiler_timeout", forbid, raising=False)

    dbg_mod = types.ModuleType("ida_dbg")
    dbg_mod.enable_insn_trace = forbid
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for path, body in (
        ("/api/function/0x1000/comment", {}),
        ("/api/function/0x1000/comment", {"repeatable": True}),
        ("/api/address/0x1000/comment", {}),
        ("/api/function/0x1000/lvar-comment", {"var": "v1"}),
        ("/api/enum/add-member", {"enum": "KeepEnum", "member": "M0"}),
        ("/api/decompiler/timeout", {}),
        ("/api/decompiler/timeout", {"seconds": None}),
        ("/api/dbg/trace/configure", {}),
    ):
        r = served.post(path, body)
        assert r.status_code == 400, (path, body, r.status_code, r.text)


def test_whitespace_and_invalid_identifiers_rejected_in_set_name_rename_batch_and_types(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p.ida_bytes, "is_mapped", lambda ea: ea == 0x1000, raising=False)
    monkeypatch.setattr(p.ida_funcs, "get_func", lambda ea: types.SimpleNamespace(start_ea=0x1000), raising=False)
    # Reproduce IDA 9.5 behavior: validate_name("   ", VNT_IDENT) returns "   "!
    monkeypatch.setattr(p.ida_name, "VNT_IDENT", 0, raising=False)
    monkeypatch.setattr(p.ida_name, "SN_NOWARN", 0x100, raising=False)
    monkeypatch.setattr(p.ida_name, "validate_name", lambda s, k: s, raising=False)
    monkeypatch.setattr(
        p.ida_name,
        "set_name",
        lambda ea, name, fl=0: (_ for _ in ()).throw(AssertionError(f"set_name called with {name!r}")),
        raising=False,
    )

    for bad_ident in ("   ", "a b", "foo\nbar", "foo\tbar"):
        assert served.post("/api/set-name", {"ea": "0x1000", "name": bad_ident}).status_code == 400
        assert served.post("/api/function/0x1000/rename", {"name": bad_ident}).status_code == 400
        b_res = served.post("/api/batch", {"mutations": [{"op": "rename-func", "ea": "0x1000", "name": bad_ident}]}).json()
        assert b_res["success"] is False and b_res["phase"] == "validation"
        assert served.post("/api/enum/create", {"name": bad_ident}).status_code == 400
        assert served.post("/api/enum/add-member", {"enum": "KeepEnum", "member": bad_ident, "value": 1}).status_code == 400
        assert served.post("/api/struct/add-member", {"struct": "KeepStruct", "member": bad_ident, "size": 4}).status_code == 400


def test_create_segment_rejects_overlapping_or_duplicate_segments_before_add_segm_ex(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    text_seg = types.SimpleNamespace(start_ea=0x1000, end_ea=0x3000)
    monkeypatch.setattr(
        p.ida_segment,
        "getseg",
        lambda ea: text_seg if 0x1000 <= ea < 0x3000 else None,
        raising=False,
    )
    monkeypatch.setattr(
        p.ida_segment,
        "get_next_seg",
        lambda ea: text_seg if ea < 0x1000 else None,
        raising=False,
    )
    monkeypatch.setattr(
        p.ida_segment,
        "get_segm_by_name",
        lambda name: text_seg if name == ".text" else None,
        raising=False,
    )
    monkeypatch.setattr(
        p.ida_segment,
        "add_segm_ex",
        lambda *_a: (_ for _ in ()).throw(AssertionError("add_segm_ex must not run on overlapping/duplicate segment")),
        raising=False,
    )

    for start, end, name in (
        ("0x1010", "0x1050", ".inside"),
        ("0x0800", "0x1010", ".head_overlap"),
        ("0x2ff0", "0x3100", ".tail_overlap"),
        ("0x0800", "0x3100", ".enclosing"),
        ("0x5000", "0x6000", ".text"),
    ):
        r = served.post("/api/segment/create", {"start": start, "end": end, "name": name})
        assert r.status_code == 400, (start, end, name, r.status_code, r.text)


def test_patch_bytes_segment_bounds_set_func_type_guard_and_mid_func_rollback_metadata(plugin, monkeypatch):
    code = FakeCode(plugin, monkeypatch)
    code.func.end_ea = 0x1009

    # 1. patch_bytes crossing segment end (0x100e + 4 > 0x1010) must raise ValueError before patching
    with pytest.raises(ValueError, match="segment"):
        plugin.patch_bytes_at(0x100E, "90 90 90 90")
    assert code.patches == []

    rb_seg = plugin.execute_batch([{"op": "patch-bytes", "ea": "0x100E", "bytes": "90909090"}])
    assert rb_seg["success"] is False and rb_seg["phase"] == "validation"

    # 2. set_func_type and set_function_comment must reject non-function-start addresses
    plugin.idc.SetType = lambda *_a: (_ for _ in ()).throw(AssertionError("SetType must not run on non-func-start"))
    plugin.idc.set_func_cmt = lambda *_a: (_ for _ in ()).throw(AssertionError("set_func_cmt must not run on non-func-start"))
    assert plugin.set_func_type(0x1005, "int __fastcall f(void)").get("error")
    assert plugin.set_function_comment(0x1005, "bad").get("error")

    # 3. Mid-function patch-asm ('ret' at 0x1006) shrinking func.end_ea during reanalyze must restore end_ea on rollback
    end_sets = []
    monkeypatch.setattr(plugin.ida_funcs, "set_func_end", lambda s, e: setattr(code.func, "end_ea", e) or end_sets.append(e) or True, raising=False)

    def shrinking_reanalyze(f):
        # Simulate IDA shrinking func.end_ea when early 'ret' is patched at 0x1006
        if bytes(code.mem[6:7]) == b"\xc3":
            f.end_ea = 0x1007

    monkeypatch.setattr(plugin.ida_funcs, "reanalyze_function", shrinking_reanalyze, raising=False)
    rb_mid = plugin.execute_batch([
        {"op": "patch-asm", "ea": "0x1006", "assembly": "ret", "nop_pad": True},
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert rb_mid["rollback_complete"] is True
    assert code.func.end_ea == 0x1009


def test_debugger_routes_reject_invalid_mode_action_elang_and_unmapped_bp(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    monkeypatch.setattr(p.ida_bytes, "is_mapped", lambda ea: ea == 0x1000, raising=False)

    dbg_mod = types.ModuleType("ida_dbg")
    dbg_mod.is_debugger_on = lambda: False
    dbg_mod.add_bpt = lambda *_a: (_ for _ in ()).throw(AssertionError("add_bpt must not run on invalid debugger args"))
    dbg_mod.update_bpt = lambda *_a: (_ for _ in ()).throw(AssertionError("update_bpt must not run on invalid debugger args"))
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for path, body in (
        ("/api/dbg/breakpoint", {"ea": "0x1000", "mode": "GARBAGE"}),
        ("/api/dbg/breakpoint", {"ea": "0x1000", "action": "GARBAGE"}),
        ("/api/dbg/breakpoint", {"ea": "0x1000", "elang": "Ruby"}),
        ("/api/dbg/breakpoint", {"ea": "0x9999"}),
        ("/api/dbg/watchpoint", {"ea": "0x1000", "mode": "soft"}),
        ("/api/dbg/watchpoint", {"ea": "0x1000", "mode": "GARBAGE"}),
        ("/api/dbg/update-breakpoint", {"ea": "0x1000", "mode": "GARBAGE"}),
        ("/api/dbg/update-breakpoint", {"ea": "0x1000", "action": "GARBAGE"}),
        ("/api/dbg/update-breakpoint", {"ea": "0x1000", "elang": "Ruby"}),
    ):
        r = served.post(path, body)
        assert r.status_code == 400, (path, body, r.status_code, r.text)


def test_create_struct_and_type_clean_up_orphan_ordinals_on_parse_decls_error(plugin, monkeypatch):
    # Simulate IDA 9.5 C parser creating an orphan stub ordinal ('Broken') even when parse_decls returns error count > 0
    ordinals = {1: "KeepStruct"}
    monkeypatch.setattr(plugin.idc, "PT_TYP", 1, raising=False)
    monkeypatch.setattr(plugin.idc, "PT_REPLACE", 0x80, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_idati", lambda: "TIL", raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_ordinal_limit", lambda til: max(ordinals, default=0) + 1, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_numbered_type_name", lambda til, o: ordinals.get(o), raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "del_numbered_type", lambda til, o: ordinals.pop(o, None) is not None, raising=False)

    def leaky_parse_decls(decl, flags):
        nxt = max(ordinals, default=0) + 1
        ordinals[nxt] = "Broken"
        return 1  # non-zero parse error count!

    monkeypatch.setattr(plugin.idc, "parse_decls", leaky_parse_decls, raising=False)

    r1 = plugin.create_struct("struct Broken {{{ int ;", replace=False)
    assert r1.get("success") is False
    assert ordinals == {1: "KeepStruct"}

    r2 = plugin.create_type_from_c("struct Broken {{{ int ;")
    assert r2.get("success") is False
    assert ordinals == {1: "KeepStruct"}


def test_redecode_patch_re_adds_function_if_reanalyze_function_drops_it(plugin, monkeypatch):
    code = FakeCode(plugin, monkeypatch)
    code.func.end_ea = 0x1009
    fcmts = {(0x1000, True): "KeepRepFuncCmt"}
    monkeypatch.setattr(plugin.idc, "get_func_cmt", lambda ea, rep: fcmts.get((ea, rep), ""), raising=False)
    monkeypatch.setattr(plugin.idc, "set_func_cmt", lambda ea, c, rep: fcmts.__setitem__((ea, rep), c) or True, raising=False)
    monkeypatch.setattr(plugin.ida_funcs, "set_func_end", lambda s, e: setattr(code.func, "end_ea", e) or True, raising=False)

    def dropping_reanalyze(f):
        # Simulate IDA 9.5 dropping function during reanalyze_function when patched bytes alter control flow
        code.func_lost = True
        fcmts.clear()

    monkeypatch.setattr(plugin.ida_funcs, "reanalyze_function", dropping_reanalyze, raising=False)

    res = plugin.patch_bytes_at(0x1001, "90")
    assert res["success"] is True
    assert code.func_lost is False
    assert code.func.end_ea == 0x1009
    assert fcmts.get((0x1000, True)) == "KeepRepFuncCmt"


def test_rename_function_set_name_and_batch_reject_c_cpp_reserved_keywords(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p.ida_bytes, "is_mapped", lambda ea: ea == 0x1000, raising=False)
    monkeypatch.setattr(p.ida_funcs, "get_func", lambda ea: types.SimpleNamespace(start_ea=0x1000), raising=False)
    monkeypatch.setattr(p.ida_name, "VNT_IDENT", 0, raising=False)
    monkeypatch.setattr(p.ida_name, "SN_NOWARN", 0x100, raising=False)
    monkeypatch.setattr(p.ida_name, "validate_name", lambda s, k: s, raising=False)
    monkeypatch.setattr(p.ida_name, "get_name_ea", lambda _f, _n: p.ida_idaapi.BADADDR, raising=False)
    monkeypatch.setattr(
        p.ida_name,
        "set_name",
        lambda ea, name, fl=0: (_ for _ in ()).throw(AssertionError(f"set_name must not run on keyword {name!r}")),
        raising=False,
    )

    for kw in ("return", "class", "struct", "void", "while"):
        assert served.post("/api/function/0x1000/rename", {"name": kw}).status_code == 400
        assert served.post("/api/set-name", {"ea": "0x1000", "name": kw}).status_code == 400
        b_res = served.post("/api/batch", {"mutations": [{"op": "rename-func", "ea": "0x1000", "name": kw}]}).json()
        assert b_res["success"] is False and b_res["phase"] == "validation"


def test_redecode_patch_restores_inline_repeatable_comment_after_add_func_clears_it(plugin, monkeypatch):
    code = FakeCode(plugin, monkeypatch)
    code.drop_function_on_delete = True
    code.comments[(0x1000, False)] = "KeepInlineReg"
    code.comments[(0x1000, True)] = "KeepInlineRep"
    orig_add_func = code.add_func

    def ida95_add_func(ea):
        # Real IDA 9.5 add_func(start_ea) consumes/clears any item repeatable comment at start_ea!
        code.comments.pop((ea, True), None)
        return orig_add_func(ea)

    monkeypatch.setattr(plugin.ida_funcs, "add_func", ida95_add_func, raising=False)
    res = plugin.patch_asm_api(0x1000, "xor eax, eax", nop_pad=True)
    assert res["success"] is True
    assert code.comments.get((0x1000, False)) == "KeepInlineReg"
    assert code.comments.get((0x1000, True)) == "KeepInlineRep"


def test_round1_search_bytes_splits_contiguous_hex_tokens_into_byte_pairs(plugin, monkeypatch):
    captured_patterns = []

    def fake_find_bytes(pat, cur, range_end=0, flags=0, radix=16):
        captured_patterns.append(pat)
        return plugin.idc.BADADDR

    monkeypatch.setattr(plugin.idc, "BADADDR", plugin.ida_idaapi.BADADDR, raising=False)
    monkeypatch.setattr(plugin.ida_bytes, "BIN_SEARCH_FORWARD", 1, raising=False)
    monkeypatch.setattr(plugin.ida_bytes, "BIN_SEARCH_NOSHOW", 2, raising=False)
    monkeypatch.setattr(plugin.ida_bytes, "find_bytes", fake_find_bytes, raising=False)

    plugin.search_bytes("8B4104C3")
    plugin.search_bytes("8b4104 ?? 9090")
    assert captured_patterns == ["8B 41 04 C3", "8B 41 04 ? 90 90"]


def test_round1_add_struct_member_appends_at_zero_on_empty_one_byte_udt(plugin, monkeypatch):
    added_udms = []

    class FakeTif:
        def __init__(self, btf=None):
            self.btf = btf

        def get_named_type(self, til, name):
            return name == "AuditEmpty"

        def is_struct(self):
            return True

        def is_union(self):
            return False

        def is_empty_udt(self):
            return len(added_udms) == 0

        def get_udt_nmembers(self):
            return len(added_udms)

        def get_size(self):
            # IDA 9.5 empty struct placeholder size is 1 byte even when nmembers == 0!
            return 1 if not added_udms else sum(sz for _, _, sz in added_udms)

        def add_udm(self, mname, mtype, bit_offset):
            added_udms.append((mname, bit_offset // 8, 4))
            return 0

    monkeypatch.setattr(plugin.ida_typeinf, "get_idati", lambda: "TIL", raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "tinfo_t", FakeTif, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "BTF_UINT8", 1, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "BTF_UINT16", 2, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "BTF_UINT32", 4, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "BTF_UINT64", 8, raising=False)
    monkeypatch.setattr(
        plugin,
        "get_struct_details",
        lambda sname: {"members": [{"name": n, "offset_dec": off, "size": sz} for n, off, sz in added_udms]},
    )

    r1 = plugin.add_struct_member_api("AuditEmpty", "first_field", -1, 4)
    assert r1["success"] is True and r1["offset"] == "0x0"
    r2 = plugin.add_struct_member_api("AuditEmpty", "second_field", -1, 4)
    assert r2["success"] is True and r2["offset"] == "0x4"


def test_round1_badsize_normalized_to_none_in_types_and_rejected_in_apply_struct(plugin, monkeypatch):
    badsize = (1 << 64) - 1

    class BadSizeTif:
        def get_numbered_type(self, til, ordinal):
            return ordinal == 1

        def get_named_type(self, til, name):
            return name == "OpaqueFwd"

        def get_type_name(self):
            return "OpaqueFwd"

        def get_size(self):
            return badsize

        def is_struct(self):
            return True

        def is_union(self):
            return False

        def is_enum(self):
            return False

        def is_ptr(self):
            return False

        def is_func(self):
            return False

        def is_array(self):
            return False

        def get_udt_details(self, udt):
            return False

    monkeypatch.setattr(plugin.ida_typeinf, "BADSIZE", badsize, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_idati", lambda: "TIL", raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_ordinal_limit", lambda til: 2, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_numbered_type_name", lambda til, o: "OpaqueFwd" if o == 1 else None, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_type_ordinal", lambda til, n: 1, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "tinfo_t", BadSizeTif, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "udt_type_data_t", lambda: [], raising=False)

    lt = plugin.get_local_types()
    assert lt["types"][0]["size"] is None
    td = plugin.get_type_by_name("OpaqueFwd")
    assert td["size"] is None
    st = plugin.get_structs()
    assert st["structs"][0]["size"] is None
    sd = plugin.get_struct_details("OpaqueFwd")
    assert sd["size"] is None

    monkeypatch.setattr(plugin.idc, "BADADDR", plugin.ida_idaapi.BADADDR, raising=False)
    monkeypatch.setattr(plugin.idc, "get_struc_id", lambda n: 1, raising=False)
    monkeypatch.setattr(plugin.idc, "get_struc_size", lambda sid: badsize, raising=False)
    monkeypatch.setattr(plugin.idc, "del_items", lambda *_a: (_ for _ in ()).throw(AssertionError("del_items called with BADSIZE")), raising=False)
    ap = plugin.apply_struct_at(0x1000, "OpaqueFwd")
    assert ap.get("error")


def test_round1_get_disasm_rejects_zero_count_instead_of_coercing_to_200(served, monkeypatch):
    monkeypatch.setattr(served.plugin, "parse_ea", lambda raw: int(str(raw), 0))
    r = served.get("/api/function/0x1000/disasm", count="0")
    assert r.status_code == 400
    assert "count" in r.json().get("error", "")


def test_round2_execute_batch_single_undo_point_and_rollback_unwinds_undo(plugin, monkeypatch):
    from tests.test_v7_features import FakeCode

    code = FakeCode(plugin, monkeypatch)
    undo_stack = []
    undo_mod = sys.modules["ida_undo"]
    undo_mod.create_undo_point = lambda action, label: undo_stack.append((action, label)) or True
    undo_mod.get_undo_action_label = lambda: undo_stack[-1][1] if undo_stack else None
    undo_mod.perform_undo = lambda: bool(undo_stack.pop()) if undo_stack else False

    # 1. Clean pre-batch standalone patch_asm pushes 1 undo point
    p1 = plugin.patch_asm_api(0x1000, "xor eax, eax", nop_pad=True)
    assert p1["success"] is True
    assert len(undo_stack) == 1 and undo_stack[0][0] == "ph4ntom.patch_asm"
    after_clean = bytes(code.mem)

    # 2. Failing rollback batch with multiple patches must NOT leave mid-batch undo points
    rb = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
        {"op": "patch-asm", "ea": "0x1008", "assembly": "nop"},
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert rb["success"] is False and rb["rollback_complete"] is True
    assert bytes(code.mem) == after_clean
    # Batch undo point was unwound; pre-batch patch_asm undo point remains on top!
    assert len(undo_stack) == 1 and undo_stack[0][0] == "ph4ntom.patch_asm"

    # 3. If item 0 fails before IDA commits the batch undo label, pre-batch undo point is NOT popped
    committed_stack = [("ph4ntom.patch_asm", "ph4ntom: patch_asm @ 0x1000")]
    undo_mod.create_undo_point = lambda action, label: True  # simulates uncommitted empty undo point
    undo_mod.get_undo_action_label = lambda: committed_stack[-1][1] if committed_stack else None
    undo_mod.perform_undo = lambda: bool(committed_stack.pop()) if committed_stack else False
    rb_empty = plugin.execute_batch([
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert rb_empty["success"] is False
    assert len(committed_stack) == 1 and committed_stack[0][0] == "ph4ntom.patch_asm"

    # 4. Succeeded multi-op batch creates a SINGLE ph4ntom.batch undo point
    ok_stack = []
    undo_mod.create_undo_point = lambda action, label: ok_stack.append((action, label)) or True
    undo_mod.get_undo_action_label = lambda: ok_stack[-1][1] if ok_stack else None
    undo_mod.perform_undo = lambda: bool(ok_stack.pop()) if ok_stack else False
    ok_res = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
        {"op": "patch-asm", "ea": "0x1008", "assembly": "nop"},
    ])
    assert ok_res["success"] is True
    assert [a for a, _ in ok_stack] == ["ph4ntom.batch"]


def test_round2_get_classes_preserves_regex_and_anchors_escapes_globs(served, monkeypatch):
    plugin = served.plugin
    monkeypatch.setattr(
        plugin,
        "get_structs",
        lambda: {
            "structs": [
                {"name": "S_", "is_union": False, "size": 4},
                {"name": "v7_obj", "is_union": False, "size": 8},
                {"name": "_IMAGE_DOS_HEADER", "is_union": False, "size": 64},
                {"name": "IMAGE_TLS_DIRECTORY", "is_union": False, "size": 40},
                {"name": "_IMAGE_IMPORT_DESCRIPTOR::$6AD513163D7E1ED317197F815B889A38", "is_union": True, "size": 4},
            ]
        },
    )

    assert [c["name"] for c in plugin.get_classes_api(filter_pattern="^S_.*")["classes"]] == ["S_"]
    noncap = [c["name"] for c in plugin.get_classes_api(filter_pattern="(?:v7_obj|S_)")["classes"]]
    assert "v7_obj" in noncap and "S_" in noncap
    assert [c["name"] for c in plugin.get_classes_api(filter_pattern="^(?:v7_obj|S_)$")["classes"]] == ["S_", "v7_obj"]
    assert [c["name"] for c in plugin.get_classes_api(filter_pattern="v7_obj_?")["classes"]] == ["v7_obj"]
    assert [c["name"] for c in plugin.get_classes_api(filter_pattern="S_*")["classes"]] == ["S_"]
    assert [c["name"] for c in plugin.get_classes_api(filter_pattern="_IMAGE_IMPORT_DESCRIPTOR::$*")["classes"]] == [
        "_IMAGE_IMPORT_DESCRIPTOR::$6AD513163D7E1ED317197F815B889A38"
    ]

    bad = served.get("/api/classes", filter="bad\x00filt")
    assert bad.status_code == 400


def test_round2_set_segment_attrs_validates_identifiers_duplicates_and_sdk_return_values(served, monkeypatch):
    import types as _types

    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    monkeypatch.setattr(p.ida_segment, "SEGPERM_READ", 4, raising=False)
    monkeypatch.setattr(p.ida_segment, "SEGPERM_WRITE", 2, raising=False)
    monkeypatch.setattr(p.ida_segment, "SEGPERM_EXEC", 1, raising=False)

    seg_text = _types.SimpleNamespace(start_ea=0x1000, end_ea=0x2000, name=".text", sclass="CODE", perm=5)
    seg_data = _types.SimpleNamespace(start_ea=0x3000, end_ea=0x4000, name=".data", sclass="DATA", perm=6)
    segs = {0x1000: seg_text, 0x3000: seg_data}
    seg_text.update = lambda: True
    seg_data.update = lambda: True

    monkeypatch.setattr(p.ida_segment, "getseg", lambda ea: segs.get(ea), raising=False)
    monkeypatch.setattr(
        p.ida_segment,
        "get_segm_by_name",
        lambda n: next((s for s in segs.values() if s.name == n), None),
        raising=False,
    )
    monkeypatch.setattr(p.ida_segment, "get_segm_name", lambda s, *a: s.name, raising=False)
    monkeypatch.setattr(p.ida_segment, "get_segm_class", lambda s: s.sclass, raising=False)
    monkeypatch.setattr(p.ida_segment, "set_segm_name", lambda s, n: setattr(s, "name", n) or 1, raising=False)
    monkeypatch.setattr(p.ida_segment, "set_segm_class", lambda s, c: setattr(s, "sclass", c) or 1, raising=False)

    # Empty attributes, whitespace/control chars, and duplicate segment names must return HTTP 400 without mutating
    for bad_payload in (
        {"ea": "0x1000"},
        {"ea": "0x1000", "name": "bad seg\nname"},
        {"ea": "0x1000", "name": " .text "},
        {"ea": "0x1000", "class": "BAD CLASS"},
        {"ea": "0x1000", "name": ".data", "perm": "rw-"},
    ):
        r = served.post("/api/segment/set-attrs", bad_payload)
        assert r.status_code == 400, (bad_payload, r.status_code, r.text)
        assert seg_text.name == ".text" and seg_text.sclass == "CODE" and seg_text.perm == 5

    # Idempotent self-rename (.text -> .text) must succeed
    r_self = served.post("/api/segment/set-attrs", {"ea": "0x1000", "name": ".text"})
    assert r_self.status_code == 200 and r_self.json()["success"] is True

    # SDK silent mangling or failure must roll back and refuse success: True
    monkeypatch.setattr(p.ida_segment, "set_segm_name", lambda s, n: setattr(s, "name", n.replace("/", "_")) or 1, raising=False)
    r_mangle = served.post("/api/segment/set-attrs", {"ea": "0x1000", "name": "bad/seg", "perm": "rw-"})
    assert r_mangle.status_code == 400 or r_mangle.json().get("success") is False
    assert seg_text.name == ".text" and seg_text.perm == 5


def test_round2_import_c_header_rolls_back_orphan_ordinals_on_parse_error(plugin, monkeypatch, tmp_path):
    hdr = tmp_path / "broken.h"
    hdr.write_text("struct OrphanHdr { int x; ??? };", encoding="utf-8")
    monkeypatch.setattr(plugin, "ALLOWED_IMPORT_ROOTS", [str(tmp_path)])

    ordinals = {1: "ExistingType"}
    monkeypatch.setattr(plugin.ida_typeinf, "get_idati", lambda: "TIL", raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_ordinal_limit", lambda til: max(ordinals.keys(), default=0) + 1, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "get_numbered_type_name", lambda til, o: ordinals.get(o), raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "del_numbered_type", lambda til, o: bool(ordinals.pop(o, None)), raising=False)

    def fake_parse_decls(path_or_decl, flags):
        ordinals[2] = "OrphanHdr"
        return 1

    monkeypatch.setattr(plugin.idc, "parse_decls", fake_parse_decls, raising=False)
    res = plugin.import_c_header(str(hdr))
    assert res["success"] is False and res["parse_errors"] == 1
    assert 2 not in ordinals


def test_round3_load_til_blocks_untrusted_paths_traversal_and_unc_unless_allowed_roots(served, monkeypatch, tmp_path):
    p = served.plugin
    monkeypatch.setattr(p, "ALLOWED_IMPORT_ROOTS", [])
    calls = []
    monkeypatch.setattr(p.ida_typeinf, "ADDTIL_SILENT", 2, raising=False)
    monkeypatch.setattr(p.ida_typeinf, "ADDTIL_OK", 1, raising=False)
    monkeypatch.setattr(p.ida_typeinf, "ADDTIL_COMP", 2, raising=False)
    monkeypatch.setattr(p.ida_typeinf, "ADDTIL_ABORTED", 3, raising=False)
    monkeypatch.setattr(p.ida_typeinf, "add_til", lambda n, fl: calls.append((n, fl)) or 1, raising=False)

    # Untrusted paths, traversal, UNC, and NTFS ADS must be blocked with HTTP 403 when ALLOWED_IMPORT_ROOTS is unset
    for forbidden_name in (
        str(tmp_path / "custom_ext.til"),
        "../arm/android_arm",
        "..\\arm\\android_arm",
        r"\\attacker\share\probe.til",
        "mssdk:ads",
    ):
        r = served.post("/api/type-library/load", {"name": forbidden_name})
        assert r.status_code == 403, (forbidden_name, r.status_code, r.text)
    assert calls == []

    # Invalid bare identifiers (whitespace, Win32 reserved device names) must be rejected with HTTP 400
    for invalid_name in ("bad til name", "CON", "NUL.til", "trailing."):
        r = served.post("/api/type-library/load", {"name": invalid_name})
        assert r.status_code == 400, (invalid_name, r.status_code, r.text)
    assert calls == []

    # Built-in bare TIL names continue to work without ALLOWED_IMPORT_ROOTS
    r_ok = served.post("/api/type-library/load", {"name": "gnulnx_x64"})
    assert r_ok.status_code == 200 and r_ok.json()["success"] is True
    assert calls == [("gnulnx_x64", 2)]

    # With ALLOWED_IMPORT_ROOTS set, an existing .til inside the allowed root is permitted, while non-.til or outside root fails
    allowed_dir = tmp_path / "allowed_tils"
    allowed_dir.mkdir()
    good_til = allowed_dir / "custom_ok.til"
    good_til.write_bytes(b"TIL")
    not_til = allowed_dir / "notes.txt"
    not_til.write_text("hi", encoding="utf-8")
    outside_til = tmp_path / "outside.til"
    outside_til.write_bytes(b"TIL")

    monkeypatch.setattr(p, "ALLOWED_IMPORT_ROOTS", [str(allowed_dir)])
    r_good_ext = served.post("/api/type-library/load", {"name": str(good_til)})
    assert r_good_ext.status_code == 200 and r_good_ext.json()["success"] is True
    r_outside = served.post("/api/type-library/load", {"name": str(outside_til)})
    assert r_outside.status_code == 403
    r_bad_ext = served.post("/api/type-library/load", {"name": str(not_til)})
    assert r_bad_ext.status_code == 400


def test_round3_load_til_uses_addtil_silent_and_rejects_addtil_aborted(plugin, monkeypatch):
    seen_flags = []
    monkeypatch.setattr(plugin.ida_typeinf, "ADDTIL_DEFAULT", 0, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "ADDTIL_SILENT", 2, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "ADDTIL_FAILED", 0, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "ADDTIL_OK", 1, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "ADDTIL_COMP", 2, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "ADDTIL_ABORTED", 3, raising=False)

    monkeypatch.setattr(plugin.ida_typeinf, "add_til", lambda n, fl: seen_flags.append(fl) or 3, raising=False)
    aborted = plugin.load_til_api("bc31")
    assert seen_flags == [2]
    assert aborted["success"] is False and "error" in aborted

    monkeypatch.setattr(plugin.ida_typeinf, "add_til", lambda n, fl: 2, raising=False)
    comp_ok = plugin.load_til_api("gnulnx_x64")
    assert comp_ok["success"] is True


def test_round3_dbg_load_rejects_path_traversal_and_batch_fixture_avoids_mingw_data_start_collision(served, monkeypatch):
    from pathlib import Path

    p = served.plugin
    monkeypatch.setattr(p, "ALLOW_DBG_START", False)
    for bad_dbg in ("../../evil_dbg", r"\\attacker\share\dbg", r"C:\temp\dbg.dll", "win32 extra"):
        r = served.post("/api/dbg/load", {"name": bad_dbg, "remote": True, "host": "127.0.0.1", "port": 23946})
        assert r.status_code == 400, (bad_dbg, r.status_code, r.text)

    fixture_src = (Path(__file__).resolve().parent / "fixtures" / "batch_fixture.c").read_text(encoding="utf-8")
    anchor_pos = fixture_src.find("fixture_data_anchor")
    target_pos = fixture_src.find("fixture_patch_target")
    assert 0 <= anchor_pos < target_pos


