"""v7.0.0 plugin features exercised with stubbed IDA modules and real loopback sockets."""
import sys
import threading
import time
import types

import pytest
import requests

from tests.test_plugin_runtime import _Hook, _load_plugin


def _load_v7(monkeypatch, tmp_path):
    ida_idp = types.ModuleType("ida_idp")
    ida_idp.IDB_Hooks = _Hook
    monkeypatch.setitem(sys.modules, "ida_idp", ida_idp)
    plugin, _ = _load_plugin(monkeypatch, tmp_path)
    return plugin


class _Served:
    def __init__(self, plugin):
        self.plugin = plugin
        self.server = plugin.BridgeHTTPServer(("127.0.0.1", 0), plugin.BridgeHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.headers = {"Authorization": "Bearer " + self.server.auth_token}

    def get(self, path, auth=True, **params):
        return requests.get(self.base + path, params=params, headers=self.headers if auth else {}, timeout=5)

    def post(self, path, body=None, auth=True):
        return requests.post(self.base + path, json={} if body is None else body,
                             headers=self.headers if auth else {}, timeout=5)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)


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


# ─── Fake code database used by patch_asm / execute_batch tests ──────────────

ORIGINAL = bytes.fromhex("b801000000" "c3" "31c0" "c3" + "cc" * 7)  # 0x1000..0x1010
ASM_TABLE = {
    "xor eax, eax": b"\x31\xc0",
    "ret": b"\xc3",
    "nop": b"\x90",
    "mov eax, 10h": b"\xb8\x10\x00\x00\x00",
    "mov eax, 0ABh": b"\xb8\xab\x00\x00\x00",
}


class FakeCode:
    base, end = 0x1000, 0x1010

    def __init__(self, plugin, monkeypatch):
        self.mem = bytearray(ORIGINAL)
        self.items = {0x1000: 5, 0x1005: 1, 0x1006: 2, 0x1008: 1}
        self.code = set(self.items)
        self.assembled = []
        self.patches = []
        self.deleted = []
        self.planned = []
        self.undo_points = []
        self.comments = {}
        self.corrupt_next_patch = False
        self.func = types.SimpleNamespace(start_ea=self.base)
        self.func_lost = False
        self.drop_function_on_delete = False
        self.add_ok = True
        self.added = []
        self.reanalyzed = []
        self.seg = types.SimpleNamespace(start_ea=self.base, end_ea=self.end, bitness=2, perm=1, type=2)
        b = plugin.ida_bytes
        b.is_mapped = lambda ea: self.base <= ea < self.end
        b.get_item_head = lambda ea: max(s for s in list(self.items) + list(range(0x1009, 0x1010)) if s <= ea)
        b.get_item_size = lambda ea: self.items.get(ea, 1)
        b.get_bytes = self.get_bytes
        b.patch_bytes = self.patch_bytes
        b.get_flags = lambda ea: ea
        b.is_code = lambda flags: flags in self.code
        b.del_items = self.del_items
        f = plugin.ida_funcs
        f.get_func = lambda ea: None if self.func_lost or not (self.base <= ea < self.end) else self.func
        f.add_func = self.add_func
        f.reanalyze_function = lambda func: self.reanalyzed.append(func.start_ea)
        plugin.ida_segment.getseg = lambda ea: self.seg if self.base <= ea < self.end else None
        plugin.idautils.Assemble = self.assemble
        plugin.idc.generate_disasm_line = lambda ea, flags: f"insn_{ea:x}"
        plugin.idc.create_insn = lambda ea: 0
        plugin.idc.get_cmt = lambda ea, rep: self.comments.get((ea, rep), "")
        plugin.idc.set_cmt = self.set_cmt
        plugin.ida_lines.tag_remove = lambda text: text
        plugin.ida_auto.plan_range = lambda start, end: self.planned.append((start, end))
        undo = types.ModuleType("ida_undo")
        undo.create_undo_point = lambda action, label: self.undo_points.append(action) or True
        monkeypatch.setitem(sys.modules, "ida_undo", undo)
        monkeypatch.setitem(sys.modules, "keystone", None)  # import keystone -> ImportError

    def del_items(self, ea, flags, size):
        self.deleted.append((ea, flags, size))
        if self.drop_function_on_delete:
            self.func_lost = True
        return True

    def add_func(self, ea):
        self.added.append(ea)
        if self.add_ok:
            self.func_lost = False
        return self.add_ok

    def get_bytes(self, ea, size):
        if not (self.base <= ea and ea + size <= self.end):
            return None
        return bytes(self.mem[ea - self.base:ea - self.base + size])

    def patch_bytes(self, ea, data):
        data = bytes(data)
        if self.corrupt_next_patch:
            self.corrupt_next_patch = False
            data = b"\xee" * len(data)
        self.patches.append((ea, data))
        self.mem[ea - self.base:ea - self.base + len(data)] = data
        return True

    def assemble(self, ea, line):
        self.assembled.append((ea, line))
        data = ASM_TABLE.get(line)
        return (True, data) if data else (False, "syntax error")

    def set_cmt(self, ea, value, repeatable):
        if value == "fail":
            return False
        self.comments[ea, repeatable] = value
        return True


@pytest.fixture
def code(plugin, monkeypatch):
    return FakeCode(plugin, monkeypatch)


@pytest.mark.parametrize("line,expected", [
    ("mov eax, 0x10", "mov eax, 10h"),
    ("mov eax, 0xAB", "mov eax, 0ABh"),
    ("mov eax, [rcx+0x4]", "mov eax, [rcx+4h]"),
    ("add rsp, 0X28", "add rsp, 28h"),
    ("jmp loc_0x10", "jmp loc_0x10"),
    ("mov eax, $0x10", "mov eax, $0x10"),
    ("mov eax, 16", "mov eax, 16"),
])
def test_ida_hex_literal_rewriting(plugin, line, expected):
    assert plugin._ida_hex_literals(line) == expected


def test_asm_line_splitting_and_caps(plugin):
    assert plugin._split_asm_lines("xor eax, eax; ret") == ["xor eax, eax", "ret"]
    assert plugin._split_asm_lines("  mov   eax,  1 \n\n ret ;") == ["mov eax, 1", "ret"]
    assert plugin._split_asm_lines(["nop", "  ", "ret"]) == ["nop", "ret"]
    assert len(plugin._split_asm_lines(";".join(["nop"] * 64))) == 64
    for bad in ("", " ; ", ";".join(["nop"] * 65), "nop\x00", "n" * 257, ["nop", 5], 42, None):
        with pytest.raises(ValueError):
            plugin._split_asm_lines(bad)


def test_patch_asm_dry_run_reports_leftover_and_never_writes(plugin, code):
    generation = plugin.get_cache_stats()["generation"]
    result = plugin.patch_asm_api(0x1000, "xor eax, eax", dry_run=True)
    assert result["success"] is True and result["dry_run"] is True
    assert result["assembled_size"] == result["size"] == 2
    assert result["overwritten_span"] == 5
    assert result["leftover_partial_bytes"] == 3
    assert "nop_pad" in result["warning"]
    assert result["new_bytes"] == "31c0" and result["old_bytes"] == "b801"
    assert result["engine"] == ["ida"]
    assert result["old_disasm"] == [{"ea": "0x1000", "text": "insn_1000"}]
    assert bytes(code.mem) == ORIGINAL and code.patches == [] and code.undo_points == []
    assert code.deleted == [] and "function_preserved" not in result
    assert plugin.get_cache_stats()["generation"] == generation


def test_patch_asm_nop_pad_writes_verifies_and_reanalyzes(plugin, code):
    generation = plugin.get_cache_stats()["generation"]
    result = plugin.patch_asm_api(0x1000, "xor eax, eax", nop_pad=True)
    assert result["success"] is True and result["dry_run"] is False
    assert result["new_bytes"] == "31c0909090"
    assert result["nop_padding"] == 3 and result["leftover_partial_bytes"] == 0
    assert "warning" not in result
    assert bytes(code.mem[:5]) == bytes.fromhex("31c0909090") and bytes(code.mem[5:]) == ORIGINAL[5:]
    assert code.undo_points == ["ph4ntom.patch_asm"]
    # DELIT_NOTRUNC keeps the owning function while allowing instructions at func.start_ea to be re-created.
    assert code.deleted == [(0x1000, 0x4, 5)] and code.planned == [(0x1000, 0x1005)]
    assert result["function_preserved"] is True and code.reanalyzed == [0x1000] and code.added == []
    assert "new_disasm" in result
    assert plugin.get_cache_stats()["generation"] > generation


@pytest.mark.parametrize("add_ok", [True, False])
def test_patch_asm_re_adds_function_dropped_by_ida(plugin, code, add_ok):
    code.drop_function_on_delete = True
    code.add_ok = add_ok
    result = plugin.patch_asm_api(0x1006, "xor eax, eax")
    assert result["success"] is True
    assert code.added == [0x1000]
    assert result["function_preserved"] is add_ok


def test_patch_asm_on_data_skips_redecode(plugin, code):
    result = plugin.patch_asm_api(0x1009, "nop")
    assert result["success"] is True and "function_preserved" not in result
    assert code.deleted == [] and code.planned == []


def test_patch_asm_multiline_rewrites_hex_and_assembles_sequentially(plugin, code):
    result = plugin.patch_asm_api(0x1000, "mov eax, 0x10; ret", dry_run=True)
    assert code.assembled == [(0x1000, "mov eax, 10h"), (0x1005, "ret")]
    assert result["size"] == 6 and result["overwritten_span"] == 6 and result["leftover_partial_bytes"] == 0
    assert result["assembly"] == ["mov eax, 0x10", "ret"]


def test_patch_asm_readback_mismatch_is_failure(plugin, code):
    code.corrupt_next_patch = True
    result = plugin.patch_asm_api(0x1006, "xor eax, eax")
    assert result["success"] is False and "Readback" in result["error"]


@pytest.mark.parametrize("ea,assembly,kwargs,message", [
    (0x5000, "nop", {}, "not mapped"),
    (0x1001, "nop", {}, "inside an existing item"),
    (0x100F, "mov eax, 0x10", {}, "cross the end"),
    (0x1000, "nop", {"nop_pad": "yes"}, "booleans"),
    (0x1000, "nop", {"dry_run": 1}, "booleans"),
    (0x1000, "bogus insn", {}, "install keystone-engine"),
])
def test_patch_asm_rejections(plugin, code, ea, assembly, kwargs, message):
    with pytest.raises(ValueError, match=message):
        plugin.patch_asm_api(ea, assembly, **kwargs)
    assert bytes(code.mem) == ORIGINAL


def test_patch_asm_keystone_fallback(plugin, code, monkeypatch):
    created = []

    class Ks:
        def __init__(self, arch, mode):
            created.append((arch, mode))

        def asm(self, line, ea):
            assert line == "ud2" and ea == 0x1006
            return [0x0F, 0x0B], 1

    keystone = types.ModuleType("keystone")
    keystone.KS_ARCH_X86, keystone.KS_MODE_16, keystone.KS_MODE_32, keystone.KS_MODE_64 = 1, 2, 4, 8
    keystone.KS_MODE_LITTLE_ENDIAN, keystone.KS_MODE_BIG_ENDIAN = 0, 1 << 30
    keystone.Ks = Ks
    ida_ida = types.ModuleType("ida_ida")
    ida_ida.inf_get_procname = lambda: "metapc"
    ida_ida.inf_is_64bit = lambda: True
    ida_ida.inf_is_be = lambda: False
    monkeypatch.setitem(sys.modules, "keystone", keystone)
    monkeypatch.setitem(sys.modules, "ida_ida", ida_ida)

    result = plugin.patch_asm_api(0x1006, "ud2", dry_run=True)
    assert result["engine"] == ["keystone"]
    assert result["new_bytes"] == "0f0b"
    assert created == [(1, 8)]
    assert plugin._keystone_available() is True


def test_patch_asm_http_route(served, code):
    ok = served.post("/api/patch-asm", {"ea": "0x1000", "assembly": "xor eax, eax", "dry_run": True})
    assert ok.status_code == 200 and ok.json()["new_bytes"] == "31c0"
    bad = served.post("/api/patch-asm", {"ea": "0x1000", "assembly": "nop", "nop_pad": "yes"})
    assert bad.status_code == 400
    assert bytes(code.mem) == ORIGINAL


def test_batch_patch_ops_roll_back_on_later_failure(plugin, code):
    result = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
        {"op": "patch-asm", "ea": "0x1008", "assembly": "nop"},
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert result["phase"] == "execution" and result["failed_at"] == 2
    assert result["rollback_complete"] is True and result["state"] == "restored_values"
    assert [entry["op"] for entry in result["completed_before_error"]] == ["patch-bytes", "patch-asm"]
    assert bytes(code.mem) == ORIGINAL
    assert code.undo_points == ["ph4ntom.batch"]
    # Both patch-bytes and patch-asm over code re-decode on apply and again after rollback restores bytes.
    assert [entry[0] for entry in code.deleted] == [0x1006, 0x1008, 0x1008, 0x1006]


def test_batch_patch_readback_failure_rolls_back_earlier_patch(plugin, code):
    original_patch = code.patch_bytes
    calls = []

    def patch(ea, data):
        calls.append(ea)
        if len(calls) == 2:
            code.corrupt_next_patch = True
        return original_patch(ea, data)

    plugin.ida_bytes.patch_bytes = patch
    result = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
        {"op": "patch-asm", "ea": "0x1000", "assembly": "xor eax, eax", "nop_pad": True},
    ])
    assert result["failed_at"] == 1 and result["rollback_complete"] is True
    assert bytes(code.mem) == ORIGINAL


def test_batch_patch_success_preview_and_validation(plugin, code):
    preview = plugin.execute_batch([{"op": "patch-asm", "ea": "0x1000", "assembly": "xor eax, eax",
                                     "nop_pad": True}], dry_run=True)
    assert preview["status"] == "preview" and preview["plan"][0]["new_bytes"] == "31c0909090"
    assert bytes(code.mem) == ORIGINAL

    for invalid in (
        [{"op": "patch-bytes", "ea": "0x1006", "bytes": "zz"}],
        [{"op": "patch-bytes", "ea": "0x1006", "bytes": "90"}, {"op": "patch-asm", "ea": "0x1006", "assembly": "nop"}],
        [{"op": "patch-asm", "ea": "0x1000", "assembly": "nop", "bogus": 1}],
        [{"op": "patch-asm", "ea": "0x1000", "assembly": "nop", "nop_pad": "yes"}],
        [{"op": "patch-bytes", "ea": "0x5000", "bytes": "90"}],
    ):
        assert plugin.execute_batch(invalid)["phase"] == "validation"
    assert code.patches == []

    done = plugin.execute_batch([{"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
                                 {"op": "patch-asm", "ea": "0x1008", "assembly": "nop"}])
    assert done["status"] == "ok" and done["count"] == 2
    assert bytes(code.mem[6:9]) == b"\x90\x90\x90"


# ─── batch_query ─────────────────────────────────────────────────────────────

@pytest.fixture
def readers(plugin, monkeypatch):
    calls = []
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: calls.append(("decompile", ea)) or
                        {"ea": hex(ea), "pseudocode": "int f() { return 0; }"})
    monkeypatch.setattr(plugin, "get_callers", lambda ea: calls.append(("callers", ea)) or {"callers": []})
    monkeypatch.setattr(plugin, "read_bytes", lambda ea, size: calls.append(("bytes", ea, size)) or {"hex": "90"})
    monkeypatch.setattr(plugin, "get_callees", lambda ea: {"error": f"No function at {hex(ea)}"})

    def explode(ea):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin, "get_basic_blocks", explode)
    return calls


def test_batch_query_aliases_and_per_op_isolation(plugin, readers):
    result = plugin.batch_query([
        {"op": "pseudocode", "ea": "0x1000"},
        {"op": "callers", "ea": 0x2000},
        {"op": "bytes", "ea": "0x3000", "size": 8},
        {"op": "nonsense", "ea": "0x1000"},
        {"op": "decompile", "ea": "0x1000", "bogus": True},
        {"op": "decompile"},
        {"op": "get_callees", "ea": "0x4000"},
        {"op": "basic-blocks", "ea": "0x1000"},
        "not-an-object",
        {"op": "decompile", "ea": "no_such_symbol"},
        {"op": "bytes", "ea": "0x3000", "size": 99999},
    ])
    entries = result["results"]
    assert [e["index"] for e in entries] == list(range(11))
    assert entries[0]["op"] == "decompile" and entries[0]["ok"] and entries[0]["data"]["ea"] == "0x1000"
    assert entries[1]["op"] == "get_callers" and entries[1]["ok"]
    assert entries[2]["op"] == "read_bytes" and entries[2]["ok"]
    assert "Unsupported op 'nonsense'" in entries[3]["error"]
    assert "Unexpected fields for decompile: bogus" == entries[4]["error"]
    assert entries[5]["error"] == "ea is required"
    assert entries[6]["error"] == "No function at 0x4000" and entries[6]["ok"] is False
    assert entries[7]["error"] == "Internal error (RuntimeError)"
    assert entries[8]["error"] == "Each operation must be an object" and entries[8]["ea"] is None
    assert "Cannot resolve" in entries[9]["error"]
    assert "size must be between" in entries[10]["error"]
    assert result["count"] == 11 and result["ok_count"] == 3 and result["error_count"] == 8
    assert result["truncated"] is False
    assert readers == [("decompile", 0x1000), ("callers", 0x2000), ("bytes", 0x3000, 8)]


@pytest.mark.parametrize("operations,budget", [
    (None, 262144), ([], 262144), ([{"op": "decompile", "ea": "0x1"}] * 65, 262144),
    ({"op": "decompile"}, 262144), ([{"op": "decompile", "ea": "0x1"}], 1024),
    ([{"op": "decompile", "ea": "0x1"}], True),
])
def test_batch_query_request_validation(plugin, readers, operations, budget):
    with pytest.raises(ValueError):
        plugin.batch_query(operations, max_response_bytes=budget)


def test_batch_query_accepts_64_ops(plugin, readers):
    assert plugin.batch_query([{"op": "callers", "ea": "0x1"}] * 64)["ok_count"] == 64


def test_batch_query_response_budget_truncates_then_skips(plugin, monkeypatch):
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: {"pseudocode": "x" * 1500})
    result = plugin.batch_query([{"op": "decompile", "ea": hex(0x1000 + i)} for i in range(16)],
                                max_response_bytes=4096)
    entries = result["results"]
    assert entries[0]["ok"] and entries[1]["ok"]
    assert entries[2]["truncated"] is True and entries[2]["data"] is None
    assert "response budget exceeded" in entries[2]["error"]
    assert entries[-1].get("skipped") is True and "budget exhausted" in entries[-1]["error"]
    assert result["truncated"] is True and result["ok_count"] == 2
    assert len(entries) == 16
    # The cap is enforced per entry; the overshoot is bounded by one error entry.
    assert result["response_bytes"] < 4096 + 512


def test_batch_query_single_oversized_op_is_truncated_not_skipped(plugin, monkeypatch):
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: {"pseudocode": "y" * 10000})
    result = plugin.batch_query([{"op": "decompile", "ea": "0x1"}], max_response_bytes=4096)
    assert result["results"][0]["truncated"] is True and "skipped" not in result["results"][0]


def test_batch_query_http_and_read_only_policy(served, readers, monkeypatch, code):
    monkeypatch.setattr(served.plugin, "READ_ONLY", True)
    ok = served.post("/api/batch-query", {"operations": [{"op": "decompile", "ea": "0x1000"}]})
    assert ok.status_code == 200 and ok.json()["ok_count"] == 1
    missing = served.post("/api/batch-query", {})
    assert missing.status_code == 400
    blocked = served.post("/api/patch-asm", {"ea": "0x1000", "assembly": "nop"})
    assert blocked.status_code == 403 and "read-only" in blocked.json()["error"]
    assert served.post("/api/cache/clear").status_code == 200
    assert bytes(code.mem) == ORIGINAL


# ─── struct field xrefs ──────────────────────────────────────────────────────

MEMBERS = [("a", 0, 4, "int"), ("b", 4, 4, "int"), ("c", 8, 8, "__int64")]
TIDS = [0xFF000100, 0xFF000101, 0xFF000102]


@pytest.fixture
def typeinfo(plugin):
    t = plugin.ida_typeinf
    t.STRMEM_OFFSET, t.STRMEM_NAME = 1, 2

    class Udm:
        def __init__(self):
            self.name, self.offset, self.size, self.type = "", 0, 0, ""

    class Details(list):
        pass

    class Tinfo:
        tid_override = None

        def __init__(self):
            self.name = None

        def get_named_type(self, til, name):
            assert til == "til"
            if name in ("v7_obj", "v7_union", "v7_int"):
                self.name = name
                return True
            return False

        def is_struct(self):
            return self.name == "v7_obj"

        def is_union(self):
            return self.name == "v7_union"

        def find_udm(self, udm, mode):
            for index, (name, off, size, typ) in enumerate(MEMBERS):
                if (mode == t.STRMEM_NAME and udm.name == name) or (mode == t.STRMEM_OFFSET and udm.offset == off * 8):
                    udm.name, udm.offset, udm.size, udm.type = name, off * 8, size * 8, typ
                    return index
            return -1

        def get_udm_tid(self, index):
            return Tinfo.tid_override if Tinfo.tid_override is not None else TIDS[index]

        def get_udt_details(self, details):
            for name, *_ in MEMBERS:
                member = Udm()
                member.name = name
                details.append(member)
            return True

        def get_type_name(self):
            return self.name

    xrefs = {TIDS[1]: [types.SimpleNamespace(frm=0x1010 + 0x10 * i, type=3 if i != 1 else 2) for i in range(3)],
             TIDS[2]: [types.SimpleNamespace(frm=0x1040, type=1)]}
    t.get_idati = lambda: "til"
    t.tinfo_t, t.udm_t, t.udt_type_data_t = Tinfo, Udm, Details
    plugin.idautils.XrefsTo = lambda tid, *args: iter(xrefs.get(tid, []))
    plugin.ida_funcs.get_func = lambda ea: types.SimpleNamespace(start_ea=0x1000)
    plugin.ida_funcs.get_func_name = lambda ea: "v7_get_b"
    plugin.ida_bytes.get_flags = lambda ea: ea
    plugin.ida_bytes.is_code = lambda flags: True
    plugin.ida_lines.tag_remove = lambda text: text
    plugin.idc.generate_disasm_line = lambda ea, flags: "mov eax, [rcx+4]"
    return Tinfo


def test_struct_field_xrefs_by_name_and_pagination(plugin, typeinfo):
    full = plugin.get_struct_field_xrefs("v7_obj", "b")
    assert full["struct"] == "v7_obj" and full["field"] == "b"
    assert full["field_offset"] == "0x4" and full["field_size"] == 4 and full["field_type"] == "int"
    assert full["tid"] == hex(TIDS[1]) and full["total"] == 3 and full["has_more"] is False
    assert full["pending_reanalysis"] == 0
    assert [x["access"] for x in full["xrefs"]] == ["read", "write", "read"]
    assert full["xrefs"][0] == {"ea": "0x1010", "module_rva": "0x1010", "func": "v7_get_b", "func_ea": "0x1000",
                                "type": "Data_Read", "access": "read", "is_code": True,
                                "disasm": "mov eax, [rcx+4]"}
    page1 = plugin.get_struct_field_xrefs("v7_obj", "b", limit=2, offset=0)
    page2 = plugin.get_struct_field_xrefs("v7_obj", "b", limit="2", offset="2")
    assert page1["returned"] == 2 and page1["has_more"] is True
    assert page2["returned"] == 1 and page2["has_more"] is False and page2["xrefs"][0]["ea"] == "0x1030"


@pytest.mark.parametrize("field,name", [("0x8", "c"), ("4", "b"), ("0", "a")])
def test_struct_field_xrefs_by_offset(plugin, typeinfo, field, name):
    assert plugin.get_struct_field_xrefs("v7_obj", field)["field"] == name


def test_struct_field_xrefs_not_found_contracts(plugin, typeinfo):
    missing_field = plugin.get_struct_field_xrefs("v7_obj", "zz")
    assert "not found" in missing_field["error"] and missing_field["fields"] == ["a", "b", "c"]
    assert "Structure not found" in plugin.get_struct_field_xrefs("nope", "a")["error"]
    assert "Structure not found" in plugin.get_struct_field_xrefs("v7_int", "a")["error"]
    assert plugin.get_struct_field_xrefs("v7_union", "a")["total"] == 0
    typeinfo.tid_override = plugin.ida_idaapi.BADADDR
    assert "type id" in plugin.get_struct_field_xrefs("v7_obj", "a")["error"]
    for args in (("", "a"), ("v7_obj", ""), ("v7_obj", "a\x00"), (None, "a")):
        with pytest.raises(ValueError):
            plugin.get_struct_field_xrefs(*args)
    with pytest.raises(ValueError):
        plugin.get_struct_field_xrefs("v7_obj", "a", limit=0)


def test_struct_field_xrefs_pending_reanalysis_fallback(plugin, typeinfo, monkeypatch):
    struct_tid = 0xFF000000
    typeinfo.get_tid = lambda self: struct_tid
    xrefs = {struct_tid: [types.SimpleNamespace(frm=0x1050, type=1), types.SimpleNamespace(frm=0x1060, type=1),
                          types.SimpleNamespace(frm=0x1070, type=1)]}
    plugin.idautils.XrefsTo = lambda tid, *args: iter(xrefs.get(tid, []))
    ida_ua = types.ModuleType("ida_ua")
    ida_ua.o_void, ida_ua.o_reg, ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ = 0, 1, 2, 3, 4
    operands = {0x1050: [(1, 0), (4, 8)], 0x1060: [(1, 0), (4, 4)], 0x1070: [(1, 8)]}

    class Insn:
        ops = ()

    def decode(insn, ea):
        insn.ops = [types.SimpleNamespace(type=t, addr=a) for t, a in operands[ea]] + \
                   [types.SimpleNamespace(type=0, addr=0)] * 6
        return 4

    ida_ua.insn_t, ida_ua.decode_insn = Insn, decode
    monkeypatch.setitem(sys.modules, "ida_ua", ida_ua)
    result = plugin.get_struct_field_xrefs("v7_obj", "c")
    assert result["total"] == 1 and result["pending_reanalysis"] == 1
    assert result["xrefs"][0]["ea"] == "0x1050" and result["xrefs"][0]["pending_reanalysis"] is True
    # A member that already has real xrefs never mixes in pending struct-id references.
    xrefs[TIDS[1]] = [types.SimpleNamespace(frm=0x1010, type=3)]
    real = plugin.get_struct_field_xrefs("v7_obj", "b")
    assert real["pending_reanalysis"] == 0 and "pending_reanalysis" not in real["xrefs"][0]


def test_struct_field_xrefs_http_route(served, typeinfo):
    response = served.get("/api/struct-field-xrefs", struct="v7_obj", field="c")
    assert response.status_code == 200
    body = response.json()
    assert body["field"] == "c" and body["xrefs"][0]["access"] == "offset"
    assert served.get("/api/struct-field-xrefs", struct="v7_obj").status_code == 400


# ─── search_instructions ─────────────────────────────────────────────────────

HEADS = {
    0x1000: "push rbp", 0x1001: "xor eax, eax", 0x1003: "retn", 0x1004: "xor ecx, ecx", 0x1006: "retn",
    0x1007: None, 0x1008: "xor edx, edx", 0x100A: "retn", 0x100B: "mov eax, [rcx+4]",
    0x2000: "xor eax, eax", 0x2002: "retn",  # non-executable data segment
}


@pytest.fixture
def heads(plugin):
    segs = [types.SimpleNamespace(start_ea=0x1000, end_ea=0x1010, perm=1, type=2),
            types.SimpleNamespace(start_ea=0x2000, end_ea=0x2010, perm=4, type=3)]
    s = plugin.ida_segment
    s.SEGPERM_EXEC, s.SEG_CODE = 1, 2
    s.get_first_seg = lambda: segs[0]
    s.get_next_seg = lambda ea: next((seg for seg in segs if seg.start_ea > ea), None)
    ordered = sorted(HEADS)
    plugin.idc.next_head = lambda ea, hi: next((h for h in ordered if ea < h < hi), plugin.ida_idaapi.BADADDR)
    plugin.idc.print_insn_mnem = lambda ea: HEADS[ea].split(" ", 1)[0]

    def operand(ea, n):
        parts = HEADS[ea].split(" ", 1)
        ops = parts[1].split(", ") if len(parts) > 1 else []
        return ops[n] if n < len(ops) else ""

    plugin.idc.print_operand = operand
    b = plugin.ida_bytes
    b.get_flags = lambda ea: ea
    b.is_head = lambda flags: flags in HEADS
    b.is_code = lambda flags: HEADS.get(flags) is not None
    b.get_item_size = lambda ea: next((h for h in ordered if h > ea), ea + 1) - ea
    plugin.ida_funcs.get_func = lambda ea: types.SimpleNamespace(start_ea=0x1000)
    plugin.ida_funcs.get_func_name = lambda ea: "f"
    plugin.ida_lines.tag_remove = lambda text: text


def test_insn_matcher_compilation(plugin):
    elements, matchers = plugin._compile_insn_matchers("xor *, *; ret", False)
    assert elements == ["xor *, *", "ret"]
    assert matchers[0]("xor eax, eax") and not matchers[0]("xorps xmm0, xmm0")
    assert not matchers[1]("retn") and any(matchers[1](c) for c in plugin._insn_candidates("retn"))
    assert plugin._insn_candidates("retn 8") == ("retn 8", "ret 8")
    _, (single,) = plugin._compile_insn_matchers("MOV EAX,[RCX+?]", False)
    assert single("mov eax, [rcx+4]")
    _, (rx,) = plugin._compile_insn_matchers(r"^call\s+.*alloc", True)
    assert rx("call malloc") and not rx("jmp malloc")
    assert len(plugin._compile_insn_matchers(";".join(["nop"] * 16), False)[1]) == 16
    for pattern, regex in (("(", True), ("", False), ("  ;  ", False), (";".join(["nop"] * 17), False),
                           ("n" * 2049, False), (None, False), ("nop\x00", False)):
        with pytest.raises(ValueError):
            plugin._compile_insn_matchers(pattern, regex)


def test_search_instructions_scan_and_pagination(plugin, heads):
    result = plugin.search_instructions("xor *, *; ret")
    assert [m["ea"] for m in result["matches"]] == ["0x1001", "0x1004", "0x1008"]
    first = result["matches"][0]
    assert first["end_ea"] == "0x1004" and first["func"] == "f"
    assert first["instructions"] == [{"ea": "0x1001", "text": "xor eax, eax"}, {"ea": "0x1003", "text": "retn"}]
    assert result["has_more"] is False and result["timed_out"] is False and result["resume_start_ea"] is None

    page1 = plugin.search_instructions("xor *, *; ret", limit=2)
    assert page1["returned"] == 2 and page1["has_more"] is True and page1["timed_out"] is False
    page2 = plugin.search_instructions("xor *, *; ret", limit=2, offset=2)
    assert [m["ea"] for m in page2["matches"]] == ["0x1008"]
    assert page2["has_more"] is False and page2["matched_so_far"] == 3

    ranged = plugin.search_instructions("xor *, *; ret", start_ea=0x1004)
    assert [m["ea"] for m in ranged["matches"]] == ["0x1004", "0x1008"]
    bounded = plugin.search_instructions("xor *, *; ret", end_ea=0x1008)
    assert [m["ea"] for m in bounded["matches"]] == ["0x1001", "0x1004"]
    regex = plugin.search_instructions(r"^xor e[ad]x;^ret", regex=True)
    assert [m["ea"] for m in regex["matches"]] == ["0x1001", "0x1008"]
    assert plugin.search_instructions("mov eax, [rcx+?]")["matches"][0]["ea"] == "0x100b"


def test_search_instructions_time_budget_and_validation(plugin, heads, monkeypatch):
    class FakeClock:
        def __init__(self):
            self.now = 0.0

        def monotonic(self):
            self.now += 1.0
            return self.now

        def sleep(self, seconds):
            pass

    monkeypatch.setattr(plugin, "_time", FakeClock())
    result = plugin.search_instructions("xor *, *; ret", time_budget=2.5)
    assert result["timed_out"] is True and result["has_more"] is True
    # Resume points at the start of the partially matched window, so straddling sequences are kept.
    assert result["resume_start_ea"] is not None and int(result["resume_start_ea"], 16) >= 0x1000
    for kwargs in ({"time_budget": 0.4}, {"time_budget": 61}, {"time_budget": "abc"}, {"regex": "1"},
                   {"limit": 0}, {"offset": -1}):
        with pytest.raises(ValueError):
            plugin.search_instructions("nop", **kwargs)


def test_search_insn_http_route(served, heads):
    response = served.get("/api/search-insn", pattern="xor *, *; ret", limit=1, budget=5)
    assert response.status_code == 200
    body = response.json()
    assert body["returned"] == 1 and body["has_more"] is True
    regex = served.get("/api/search-insn", pattern="^xor;^ret", regex="1", start="0x1004")
    assert [m["ea"] for m in regex.json()["matches"]] == ["0x1004", "0x1008"]
    assert served.get("/api/search-insn", pattern="(", regex="true").status_code == 400


# ─── Scan cache ──────────────────────────────────────────────────────────────

@pytest.fixture
def functions(plugin):
    calls = []
    names = {0x1000: "main", 0x2000: "helper"}

    def enumerate_functions(*args):
        calls.append(1)
        return iter(sorted(names))

    plugin.idautils.Functions = enumerate_functions
    plugin.ida_funcs.get_func = lambda ea: types.SimpleNamespace(start_ea=ea, size=lambda: 0x10)
    plugin.ida_funcs.get_func_name = lambda ea: names.get(ea, "")
    return calls, names


def test_function_snapshot_reuse_and_invalidation(plugin, functions):
    calls, names = functions
    first = plugin.get_functions()
    second = plugin.get_functions_paginated(0, 10)
    assert first["cached"] is False and second["cached"] is True
    assert [f["name"] for f in second["functions"]] == ["main", "helper"]
    assert len(calls) == 1
    stats = plugin.get_cache_stats()
    assert stats["hits"] == 1 and stats["misses"] == 1 and stats["entries"] == {"functions": 2}

    generation = stats["generation"]
    plugin._bump_db_generation("unit")
    assert plugin.get_cache_stats()["last_invalidation"] == "unit"
    assert plugin.get_cache_stats()["generation"] == generation + 1
    assert plugin.get_functions()["cached"] is False and len(calls) == 2

    names[0x3000] = "added"
    assert plugin.get_functions()["cached"] is True  # stale until a write or hook says otherwise
    plugin.safe_write(lambda: None)
    refreshed = plugin.get_functions()
    assert refreshed["cached"] is False and refreshed["total"] == 3
    assert plugin.get_cache_stats()["last_invalidation"] == "bridge_write"
    plugin.safe_read(lambda: None)
    assert plugin.get_functions()["cached"] is True


def test_failed_write_still_invalidates_cache(plugin, functions):
    plugin.get_functions()

    def failing():
        raise ValueError("rejected")

    with pytest.raises(ValueError):
        plugin.safe_write(failing)
    assert plugin.get_functions()["cached"] is False


def test_store_is_skipped_when_generation_changes_mid_scan(plugin, functions):
    calls, _ = functions

    def racing(*args):
        calls.append(1)
        plugin._bump_db_generation("hook_during_scan")
        return iter([0x1000])

    plugin.idautils.Functions = racing
    assert plugin.get_functions()["cached"] is False
    assert plugin.get_cache_stats()["entries"] == {}


HOOK_METHODS = ("renamed", "func_added", "deleting_func", "func_deleted", "set_func_start", "set_func_end",
                "segm_added", "deleting_segm", "segm_deleted", "segm_start_changed", "segm_end_changed",
                "segm_moved", "byte_patched", "closebase")


def test_idb_hooks_invalidate_cache(plugin, functions):
    assert plugin.idb_hooks is not None and isinstance(plugin.idb_hooks, plugin.Ph4ntomIDBHooks)
    for method in HOOK_METHODS:
        plugin.get_functions()
        assert plugin.get_functions()["cached"] is True
        before = plugin.get_cache_stats()["generation"]
        assert getattr(plugin.idb_hooks, method)(0x1000, "x", 0) == 0
        assert plugin.get_cache_stats()["generation"] == before + 1
        assert plugin.get_functions()["cached"] is False


def test_idb_hooks_are_hooked_with_server(plugin):
    hooked = []
    plugin.idb_hooks.hook = lambda: hooked.append("hook") or True
    plugin.idb_hooks.unhook = lambda: hooked.append("unhook") or True
    plugin._hook_events()
    plugin._unhook_events()
    assert hooked == ["hook", "unhook"]


def test_plugin_without_idb_hooks_support_still_loads(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "ida_idp", types.ModuleType("ida_idp"))
    plugin, _ = _load_plugin(monkeypatch, tmp_path)
    assert plugin.idb_hooks is None


@pytest.fixture
def strings(plugin, monkeypatch):
    state = {"qty": 2, "builds": 0}
    module = types.ModuleType("ida_strlist")

    class Info:
        ea, length, type = 0, 0, 0

    def build():
        state["builds"] += 1

    def item(info, index):
        info.ea, info.length, info.type = 0x3000 + 0x10 * index, 5, 0
        return True

    module.get_strlist_qty = lambda: state["qty"]
    module.build_strlist = build
    module.string_info_t = Info
    module.get_strlist_item = item
    monkeypatch.setitem(sys.modules, "ida_strlist", module)
    plugin.ida_bytes.get_strlit_contents = lambda ea, length, kind: b"hello"
    return state


def test_strings_cache_and_refresh(plugin, strings):
    first = plugin.get_strings()
    assert first["cached"] is False and first["total"] == 2 and strings["builds"] == 0
    assert plugin.get_strings()["cached"] is True
    refreshed = plugin.get_strings(refresh=True)
    assert refreshed["cached"] is False and strings["builds"] == 1
    assert plugin.get_cache_stats()["last_invalidation"] == "strings_refresh"
    assert plugin.get_strings()["cached"] is True


def test_strings_list_is_built_when_empty(plugin, strings):
    strings["qty"] = 0
    original_build = sys.modules["ida_strlist"].build_strlist

    def build():
        original_build()
        strings["qty"] = 1

    sys.modules["ida_strlist"].build_strlist = build
    assert plugin.get_strings()["total"] == 1 and strings["builds"] == 1


def test_cache_routes(served, functions, strings):
    # refresh=1 rebuilds IDA's string list and deliberately invalidates every cached scan.
    assert served.get("/api/strings", refresh="1").json()["cached"] is False
    assert served.get("/api/functions-page", limit=10).json()["cached"] is False
    assert served.get("/api/functions-page", limit=10).json()["cached"] is True
    assert served.get("/api/strings").json()["cached"] is True
    stats = served.get("/api/cache").json()
    assert stats["entries"] == {"functions": 2, "strings": 2} and stats["hits"] >= 1
    cleared = served.post("/api/cache/clear").json()
    assert cleared["success"] is True and cleared["generation"] == stats["generation"] + 1
    assert cleared["entries"] == {} and cleared["last_invalidation"] == "manual_clear"
    assert served.get("/api/functions-page", limit=10).json()["cached"] is False


# ─── Managed sessions & idle watchdog ────────────────────────────────────────

class _ExitRecorder:
    def __init__(self):
        self.calls = []
        self.event = threading.Event()

    def __call__(self, save=True):
        self.calls.append(save)
        self.event.set()


@pytest.fixture
def managed(plugin, monkeypatch):
    recorder = _ExitRecorder()
    monkeypatch.setattr(plugin, "MANAGED_SESSION", True)
    monkeypatch.setattr(plugin, "SESSION_MODE", "idalib")
    monkeypatch.setattr(plugin, "HEADLESS_SESSION", True)
    monkeypatch.setattr(plugin, "_SESSION_EXIT_HOOK", recorder)
    saves = []
    monkeypatch.setattr(plugin, "save_database", lambda: saves.append(1) or {"success": True})
    yield recorder, saves
    plugin._session_exit_started.set()  # stop any watchdog thread a failing test left running


def test_session_close_refused_when_not_managed(served):
    info = served.get("/api/session").json()
    assert info["managed"] is False and info["mode"] is None and info["inflight_requests"] == 1
    response = served.post("/api/session/close", {"save": False})
    assert response.status_code == 403 and "open_headless_session" in response.json()["error"]
    assert served.get("/api/ping").json()["managed_session"] is False


def test_managed_close_calls_exit_hook_without_save(served, managed):
    recorder, saves = managed
    response = served.post("/api/session/close", {"save": False})
    body = response.json()
    assert response.status_code == 200 and body["success"] is True and body["closing"] is True
    assert body["saved"] is False and body["mode"] == "idalib"
    assert recorder.event.wait(3) and recorder.calls == [False] and saves == []
    again = served.post("/api/session/close", {"save": False}).json()
    assert again["already_closing"] is True
    assert served.get("/api/session").json()["closing"] is True


def test_managed_close_with_save_defers_single_save_to_exit_path(plugin, managed):
    # The exit path (idalib close_database / idat save+qexit / GUI save-on-exit) writes the
    # database exactly once; the HTTP handler must not save a second time.
    recorder, saves = managed
    result = plugin.close_session_api(save=True)
    assert result["success"] is True and result["saved"] == "on_exit"
    assert recorder.event.wait(3) and recorder.calls == [True]
    time.sleep(0.1)
    assert saves == []


def test_managed_close_is_idempotent_and_exit_starts_once(plugin, managed):
    recorder, saves = managed
    first = plugin.close_session_api(save=False)
    second = plugin.close_session_api(save=True)
    assert first["already_closing"] is False and second["already_closing"] is True
    assert recorder.event.wait(3)
    time.sleep(0.4)
    assert recorder.calls == [False] and saves == []


def test_read_only_managed_session_refuses_save_true(served, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(served.plugin, "READ_ONLY", True)
    assert served.post("/api/session/close", {"save": True}).status_code == 403
    assert served.post("/api/session/close").status_code == 403  # default save=true
    assert served.post("/api/session/close", {"save": "no"}).status_code == 400
    assert not served.plugin._session_exit_started.is_set()
    assert served.post("/api/session/close", {"save": False}).status_code == 200
    assert recorder.event.wait(3) and recorder.calls == [False]


def test_watchdog_not_started_for_unmanaged_or_disabled(plugin, monkeypatch):
    plugin._start_idle_watchdog()
    assert plugin._idle_thread is None
    monkeypatch.setattr(plugin, "MANAGED_SESSION", True)
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0)
    plugin._start_idle_watchdog()
    assert plugin._idle_thread is None


def test_idle_watchdog_exits_when_idle(plugin, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(plugin, "_server", object())  # watchdog only expires a reachable server
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0.5)
    monkeypatch.setattr(plugin, "IDLE_SAVE", False)
    monkeypatch.setattr(plugin, "_last_activity", plugin._time.monotonic() - 10)
    thread = threading.Thread(target=plugin._idle_watchdog_loop, daemon=True)
    thread.start()
    assert recorder.event.wait(4) and recorder.calls == [False]
    thread.join(2)
    assert not thread.is_alive()


def test_idle_watchdog_waits_for_inflight_request(plugin, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(plugin, "_server", object())
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0.5)
    plugin._note_request_begin()
    monkeypatch.setattr(plugin, "_last_activity", plugin._time.monotonic() - 10)
    thread = threading.Thread(target=plugin._idle_watchdog_loop, daemon=True)
    thread.start()
    assert not recorder.event.wait(1.8)
    plugin._note_request_end()
    assert recorder.event.wait(4) and recorder.calls == [True]
    thread.join(2)


def test_idle_watchdog_never_expires_when_server_is_stopped(plugin, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(plugin, "_server", None)
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0.5)
    monkeypatch.setattr(plugin, "_last_activity", plugin._time.monotonic() - 10)
    thread = threading.Thread(target=plugin._idle_watchdog_loop, daemon=True)
    thread.start()
    assert not recorder.event.wait(2.5)
    plugin._session_exit_started.set()
    thread.join(3)


def test_request_session_exit_is_noop_when_not_managed(plugin):
    assert plugin._request_session_exit(False, "test") is False
    assert not plugin._session_exit_started.is_set()


# ─── Auth on every new route ─────────────────────────────────────────────────

@pytest.mark.parametrize("method,path", [
    ("GET", "/api/struct-field-xrefs"), ("GET", "/api/search-insn"), ("GET", "/api/cache"),
    ("GET", "/api/session"), ("POST", "/api/patch-asm"), ("POST", "/api/batch-query"),
    ("POST", "/api/cache/clear"), ("POST", "/api/session/close"),
])
def test_new_routes_require_bearer_token(served, method, path):
    if method == "GET":
        response = served.get(path, auth=False)
    else:
        response = served.post(path, {"save": False}, auth=False)
    assert response.status_code == 401
    wrong = requests.request(method, served.base + path, headers={"Authorization": "Bearer wrong"},
                             json={} if method == "POST" else None, timeout=5)
    assert wrong.status_code == 401


def test_new_routes_are_registered(plugin):
    def routed(routes, path):
        return any(pattern.fullmatch(path) for pattern, _ in routes)

    for path in ("/api/struct-field-xrefs", "/api/search-insn", "/api/cache", "/api/session"):
        assert routed(plugin.GET_ROUTES, path), path
    for path in ("/api/patch-asm", "/api/batch-query", "/api/cache/clear", "/api/session/close"):
        assert routed(plugin.POST_ROUTES, path), path
    assert plugin.BRIDGE_VERSION == "7.0.0"


def test_managed_session_environment_parsing(monkeypatch, tmp_path):
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "1")
    monkeypatch.setenv("IDA_BRIDGE_SESSION_MODE", "IDAT")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "999999999")
    plugin = _load_v7(monkeypatch, tmp_path)
    assert plugin.MANAGED_SESSION is True and plugin.SESSION_MODE == "idat" and plugin.HEADLESS_SESSION is True
    assert plugin.IDLE_TIMEOUT_SEC == 7 * 86400
    # Managed variables are consumed (removed from os.environ) so IDA children never inherit them.
    import os
    assert "IDA_BRIDGE_MANAGED_SESSION" not in os.environ and "IDA_BRIDGE_IDLE_TIMEOUT" not in os.environ
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "1")
    monkeypatch.setenv("IDA_BRIDGE_SESSION_MODE", "weird")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "abc")
    plugin = _load_v7(monkeypatch, tmp_path / "second")
    assert plugin.SESSION_MODE == "gui" and plugin.HEADLESS_SESSION is False and plugin.IDLE_TIMEOUT_SEC == 0
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "0")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "60")
    plugin = _load_v7(monkeypatch, tmp_path / "third")
    assert plugin.MANAGED_SESSION is False and plugin.SESSION_MODE is None and plugin.IDLE_TIMEOUT_SEC == 0


def test_managed_session_survives_idapython_double_plugin_import(monkeypatch, tmp_path):
    import importlib.util
    import os
    import uuid
    from tests.test_plugin_runtime import PLUGIN_PATH

    monkeypatch.delattr(sys, "_ph4ntom_managed_process_env", raising=False)
    _load_v7(monkeypatch, tmp_path / "prime")

    # 1. GUI two-pass load (__plugins__* -> __plugins__*)
    mod_name = "__plugins__ph4ntom_double_" + uuid.uuid4().hex
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "1")
    monkeypatch.setenv("IDA_BRIDGE_SESSION_MODE", "gui")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "180")
    monkeypatch.setenv("IDA_BRIDGE_SESSION_NONCE", "deadbeefcafe1234")
    monkeypatch.setenv("IDA_BRIDGE_PLUGIN_PATH", str(PLUGIN_PATH))

    spec1 = importlib.util.spec_from_file_location(mod_name, PLUGIN_PATH)
    first = importlib.util.module_from_spec(spec1)
    spec1.loader.exec_module(first)
    assert "IDA_BRIDGE_MANAGED_SESSION" not in os.environ
    assert "IDA_BRIDGE_SESSION_NONCE" not in os.environ
    # Auto-loaded __plugins__ copy leaves IDA_BRIDGE_PLUGIN_PATH intact for idat session_worker.
    assert os.environ.get("IDA_BRIDGE_PLUGIN_PATH") == str(PLUGIN_PATH)

    spec2 = importlib.util.spec_from_file_location(mod_name, PLUGIN_PATH)
    second = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(second)
    assert second.MANAGED_SESSION is True
    assert second.SESSION_MODE == "gui"
    assert second.IDLE_TIMEOUT_SEC == 180
    assert second.SESSION_NONCE == "deadbeefcafe1234"

    # 2. idalib/idat cross-module load (__plugins__* -> ph4ntom_ida_bridge_session)
    spec3 = importlib.util.spec_from_file_location("ph4ntom_ida_bridge_session", PLUGIN_PATH)
    worker_mod = importlib.util.module_from_spec(spec3)
    spec3.loader.exec_module(worker_mod)
    assert worker_mod.MANAGED_SESSION is True
    assert worker_mod.SESSION_NONCE == "deadbeefcafe1234"
    assert "IDA_BRIDGE_PLUGIN_PATH" not in os.environ


def test_early_post_auth_and_host_errors_drain_body_without_reset(served):
    import socket as _socket

    host, port = "127.0.0.1", served.server.server_port
    body = b'{"pad":"' + (b"x" * 4096) + b'"}'
    cases = [
        (f"Host: {host}:{port}\r\n", b"401"),
        (f"Host: {host}:{port}\r\nAuthorization: Bearer wrong\r\n", b"401"),
        ("Host: evil.example:13370\r\n", b"403"),
    ]
    for extra_headers, expected_code in cases:
        for _ in range(8):
            raw_headers = (
                f"POST /api/session/close HTTP/1.1\r\n"
                f"{extra_headers}"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            with _socket.create_connection((host, port), timeout=5) as sock:
                sock.sendall(raw_headers)
                time.sleep(0.005)
                try:
                    sock.sendall(body)
                except OSError:
                    pass
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            resp = b"".join(chunks)
            assert resp.startswith(b"HTTP/1.0 " + expected_code), resp[:120]


def test_round1_malformed_types_and_overflows_return_400_not_500(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p, "get_vtable", lambda ea, max_entries=256: {"entries": [{"index": 0, "name": "f0"}]})
    monkeypatch.setattr(p, "HAS_HEXRAYS", True)
    p.ida_hexrays.decompile = lambda ea: types.SimpleNamespace(
        entry_ea=ea, lvars=[types.SimpleNamespace(name="o", location=1, defea=ea)]
    )
    p.ida_hexrays.lvar_saved_info_t = lambda: types.SimpleNamespace()
    p.ida_hexrays.lvar_locator_t = lambda loc, defea: (loc, defea)
    p.ida_typeinf.get_idati = lambda: "til"
    p.ida_typeinf.tinfo_t = lambda *a: types.SimpleNamespace(
        get_named_type=lambda til, n: True, is_struct=lambda: True, is_union=lambda: False
    )

    bad_requests = [
        ("/api/function/0x1000/lvar-set-type", {"var": "o", "type": 123}),
        ("/api/struct/add-member", {"struct": "v7_obj", "member": "d", "size": 4, "type": 123}),
        ("/api/vtable/create-struct", {"ea": "0x1000", "name": 123}),
        ("/api/dbg/breakpoint", {"ea": "0x1000", "action": 123}),
        ("/api/dbg/thread-action", {"tid": 1, "action": 123}),
        ("/api/decompiler/timeout", {"seconds": 10 ** 400}),
        ("/api/set-color", {"ea": "0x1000", "color": -1}),
        ("/api/add-bookmark", {"ea": "0x1000", "slot": 10 ** 30}),
        ("/api/enum/add-member", {"enum": "E", "member": "M", "value": 10 ** 30}),
        ("/api/segment/create", {"start": "0x2000", "end": "0x3000", "bitness": 10 ** 20}),
        ("/api/dbg/exceptions", {"code": 10 ** 30}),
        ("/api/decompile-batch", {"addresses": "140001480"}),
    ]
    for path, payload in bad_requests:
        resp = served.post(path, payload)
        assert resp.status_code == 400, f"{path} returned {resp.status_code}: {resp.text}"


def test_search_instructions_last_chunk_deadline_and_no_duplicate_on_resume(plugin, monkeypatch):
    seg = types.SimpleNamespace(start_ea=0x1000, end_ea=0x1006, perm=4, type=2)
    plugin.ida_segment.SEGPERM_EXEC = 4
    plugin.ida_segment.get_first_seg = lambda: seg
    plugin.ida_segment.get_next_seg = lambda ea: None
    plugin.ida_bytes.get_flags = lambda ea: 1
    plugin.ida_bytes.is_head = lambda f: True
    plugin.ida_bytes.is_code = lambda f: True
    plugin.ida_bytes.get_item_size = lambda ea: 1
    plugin.idc.next_head = lambda ea, hi: ea + 1 if ea + 1 < hi else plugin.ida_idaapi.BADADDR
    plugin.ida_funcs.get_func = lambda ea: None
    monkeypatch.setattr(plugin, "_insn_text_inner", lambda ea: "nop")
    monkeypatch.setattr(plugin, "_format_module_rva_inner", lambda ea: hex(ea))

    # Simulate clock ticking past deadline right after matching the second head (0x1001)
    # inside a single chunk that already reached state["done"] == True (0x1000..0x1005).
    calls = {"n": 0}

    def fake_clock():
        calls["n"] += 1
        # Calls 1..9 are setup + _chunk() collecting all 6 heads; call 10 is after 0x1000,
        # call 11 is right after matching (0x1000, 0x1001) -> triggers deadline mid-chunk!
        return 0.0 if calls["n"] <= 10 else 10.0

    monkeypatch.setattr(plugin._time, "monotonic", fake_clock)
    page1 = plugin.search_instructions("nop; nop", time_budget=0.5)
    assert page1["timed_out"] is True
    assert page1["has_more"] is True
    assert [m["ea"] for m in page1["matches"]] == ["0x1000"]
    assert page1["resume_start_ea"] == "0x1001"

    monkeypatch.setattr(plugin._time, "monotonic", time.monotonic)
    page2 = plugin.search_instructions("nop; nop", start_ea=int(page1["resume_start_ea"], 16), time_budget=5.0)
    combined = [m["ea"] for m in page1["matches"]] + [m["ea"] for m in page2["matches"]]
    assert combined == ["0x1000", "0x1001", "0x1002", "0x1003", "0x1004"]


def test_batch_query_64_ops_and_utf8_respect_max_response_bytes(plugin, monkeypatch):
    import json as _json
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: {"pseudocode": "функция_" + ("я" * 160)})
    res = plugin.batch_query([{"op": "decompile", "ea": "0x1000"}] * 64, max_response_bytes=4096)
    actual_utf8_len = len(_json.dumps(res, ensure_ascii=False, default=str).encode("utf-8"))
    assert res["response_bytes"] == actual_utf8_len
    assert actual_utf8_len <= 4096 + 512


def test_struct_field_xrefs_hexrays_ctree_memptr_fallback(plugin, typeinfo, monkeypatch):
    plugin.idautils.XrefsTo = lambda tid, *args: iter([])
    typeinfo.get_tid = lambda self: 0xFF009999
    monkeypatch.setattr(plugin, "HAS_HEXRAYS", True)
    monkeypatch.setattr(plugin, "_format_module_rva_inner", lambda ea: hex(ea))

    hx = plugin.ida_hexrays
    hx.CV_PARENTS = 1
    hx.cot_memptr = 55
    hx.cot_memref = 56
    hx.cot_asg = 2

    class BaseVisitor:
        def __init__(self, flags=0):
            self._parent = None

        def parent_expr(self):
            return self._parent

        def apply_to(self, body, parent):
            for expr, p in body:
                self._parent = p
                self.visit_expr(expr)

    hx.ctree_visitor_t = BaseVisitor
    pointed = types.SimpleNamespace(get_type_name=lambda: "v7_obj")
    ptr_type = types.SimpleNamespace(get_pointed_object=lambda: pointed, get_type_name=lambda: "v7_obj *")
    read_expr = types.SimpleNamespace(op=hx.cot_memptr, ea=0x1480, m=4, x=types.SimpleNamespace(type=ptr_type))
    hx.decompile = lambda ea: types.SimpleNamespace(entry_ea=0x1480, body=[(read_expr, None)])
    plugin.ida_funcs.get_func_qty = lambda: 1
    plugin.ida_funcs.getn_func = lambda idx: types.SimpleNamespace(start_ea=0x1480)
    plugin.ida_nalt.get_tinfo = lambda tif, ea: False

    res = plugin.get_struct_field_xrefs("v7_obj", "b")
    assert res["total"] == 1
    assert res["xrefs"][0]["ea"] == "0x1480"
    assert res["xrefs"][0]["access"] == "read"


def test_closebase_hook_unregisters_active_server_port(plugin, tmp_path, monkeypatch):
    import json as _json
    reg = tmp_path / "instances.json"
    monkeypatch.setenv("IDA_BRIDGE_INSTANCES_FILE", str(reg))
    reg.write_text(_json.dumps({"13379": {"port": 13379, "pid": 12345}}), encoding="utf-8")
    monkeypatch.setattr(plugin, "_server", types.SimpleNamespace(server_port=13379))
    assert plugin.idb_hooks is not None
    plugin.idb_hooks.closebase()
    assert _json.loads(reg.read_text(encoding="utf-8")) == {}


def test_round2_bookmarks_avoid_empty_comment_interr_1312_and_require_ea(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    p.ida_bytes.is_mapped = lambda ea: ea == 0x1000
    slots = {}

    def get_bm(slot):
        return slots.get(slot, p.idc.BADADDR)

    def put_bm(ea, c1, c2, c3, slot, desc):
        if not desc or ea == p.idc.BADADDR:
            if slot not in slots:
                raise RuntimeError("Internal error 1312")
            slots.pop(slot, None)
        else:
            slots[slot] = (ea, desc)

    p.idc.BADADDR = (1 << 64) - 1
    p.idc.get_bookmark = get_bm
    p.idc.put_bookmark = put_bm

    assert served.post("/api/add-bookmark", {}).status_code == 400
    assert served.post("/api/add-bookmark", {"ea": "0x9999"}).status_code == 400
    r_add = served.post("/api/add-bookmark", {"ea": "0x1000"})
    assert r_add.status_code == 200 and r_add.json()["success"] is True
    assert slots[0][1] != ""

    r_del_empty = served.post("/api/delete-bookmark", {"slot": 55})
    assert r_del_empty.status_code == 200 and r_del_empty.json()["success"] is True
    assert r_del_empty.json().get("deleted") is False

    r_del_existing = served.post("/api/delete-bookmark", {"slot": 0})
    assert r_del_existing.status_code == 200 and r_del_existing.json().get("deleted") is True


def test_round2_blank_or_semicolon_c_declarations_return_400_not_interr_984(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    p.idc.SetType = lambda ea, s: (_ for _ in ()).throw(RuntimeError("Internal error 984"))
    p.idc.parse_decls = lambda s, f=0: (_ for _ in ()).throw(RuntimeError("Internal error 984"))

    for blank in ("   ", ";", " ; \n\t ; "):
        assert served.post("/api/function/0x1000/set-type", {"type": blank}).status_code == 400
        assert served.post("/api/struct/create", {"definition": blank}).status_code == 400
        assert served.post("/api/type/create", {"definition": blank}).status_code == 400
        assert served.post("/api/function/0x1000/lvar-set-type", {"var": "o", "type": blank}).status_code == 400
        batch_res = served.post("/api/batch", {
            "mode": "best_effort",
            "mutations": [{"op": "set-type", "ea": "0x1000", "type": blank}],
        })
        assert batch_res.json()["success"] is False and batch_res.json()["phase"] == "validation"


def test_round2_watchpoint_and_update_bp_non_string_mode_return_400(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    for bad_mode in (123, True, ["rw"]):
        assert served.post("/api/dbg/watchpoint", {"ea": "0x1000", "mode": bad_mode}).status_code == 400
        assert served.post("/api/dbg/update-breakpoint", {"ea": "0x1000", "mode": bad_mode}).status_code == 400
    assert served.post("/api/dbg/update-breakpoint", {"ea": "0x1000", "elang": 123}).status_code == 400


def test_round2_segment_create_and_reanalyze_require_bounds_and_reject_huge_ranges(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    p.idc.plan_and_wait = lambda s, e: (_ for _ in ()).throw(AssertionError("must not call plan_and_wait"))
    p.ida_segment.add_segm_ex = lambda *a: (_ for _ in ()).throw(AssertionError("must not call add_segm_ex"))

    for path in ("/api/segment/create", "/api/reanalyze"):
        assert served.post(path, {"end": "0x140001480"}).status_code == 400
        assert served.post(path, {"start": "0x140001000"}).status_code == 400
        assert served.post(path, {"start": "0x140002000", "end": "0x140001000"}).status_code == 400
        assert served.post(path, {"start": "0x0", "end": "0x140001480"}).status_code == 400


def test_round3_redecode_patch_at_func_start_recreates_all_insns_and_dirties_hexrays(plugin, code, monkeypatch):
    dirty_eas = []
    monkeypatch.setattr(plugin, "HAS_HEXRAYS", True)
    monkeypatch.setattr(plugin.ida_hexrays, "mark_cfunc_dirty", lambda ea, close_views=False: dirty_eas.append(ea), raising=False)

    def ida95_del_items(ea, flags, size):
        code.deleted.append((ea, flags, size))
        for addr in list(code.items):
            if ea <= addr < ea + size:
                # IDA 9.5 DELIT_KEEPFUNC (0x20) leaves the item at func.start_ea intact!
                if (flags & 0x20) and addr == code.func.start_ea:
                    continue
                del code.items[addr]
        return True

    insn_sizes = {0x31: 2, 0xC3: 1, 0x90: 1}

    def ida95_create_insn(ea):
        # In IDA 9.5, create_insn fails (returns 0) inside the tail of an undeleted multi-byte item.
        for head, sz in code.items.items():
            if head < ea < head + sz:
                return 0
        opcode = code.mem[ea - code.base]
        sz = insn_sizes.get(opcode, 0)
        if sz:
            code.items[ea] = sz
            code.code.add(ea)
        return sz

    code.del_items = ida95_del_items
    plugin.ida_bytes.del_items = ida95_del_items
    plugin.idc.create_insn = ida95_create_insn

    res = plugin.patch_asm_api(0x1000, "xor eax, eax; ret", nop_pad=True)
    assert res["success"] is True
    assert [code.items.get(ea) for ea in (0x1000, 0x1002, 0x1003, 0x1004)] == [2, 1, 1, 1]
    assert [row["ea"] for row in res["new_disasm"]] == ["0x1000", "0x1002", "0x1003", "0x1004"]
    assert dirty_eas == [0x1000]


def test_round4_patch_bytes_redecodes_code_instructions_and_dirties_hexrays(plugin, code, monkeypatch):
    dirty_eas = []
    monkeypatch.setattr(plugin, "HAS_HEXRAYS", True)
    monkeypatch.setattr(plugin.ida_hexrays, "mark_cfunc_dirty", lambda ea, close_views=False: dirty_eas.append(ea), raising=False)

    insn_sizes = {0xB8: 5, 0x90: 1}

    def ida95_del_items(ea, flags, size):
        code.deleted.append((ea, flags, size))
        for addr in list(code.items):
            if ea <= addr < ea + size:
                del code.items[addr]
        return True

    def ida95_create_insn(ea):
        for head, sz in code.items.items():
            if head < ea < head + sz:
                return 0
        sz = insn_sizes.get(code.mem[ea - code.base], 0)
        if sz:
            code.items[ea] = sz
            code.code.add(ea)
        return sz

    plugin.ida_bytes.del_items = ida95_del_items
    plugin.idc.create_insn = ida95_create_insn

    # 1. Batch patch-bytes over code re-decodes on apply and restores original 5-byte instruction on rollback
    rb = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1000", "bytes": "90"},
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert rb["rollback_complete"] is True
    assert code.items.get(0x1000) == 5

    # 2. Direct patch_bytes_at over 5-byte code instruction splits into 5 single-byte NOPs
    res = plugin.patch_bytes_at(0x1000, "90 90 90 90 90")
    assert res["success"] is True
    assert [code.items.get(ea) for ea in range(0x1000, 0x1005)] == [1, 1, 1, 1, 1]
    assert 0x1000 in dirty_eas

    # 3. Direct patch_bytes_at on data (0x1009) does NOT re-decode as code
    del_count_before = len(code.deleted)
    res_data = plugin.patch_bytes_at(0x1009, "41")
    assert res_data["success"] is True
    assert len(code.deleted) == del_count_before


def test_round4_patch_asm_rejects_crossing_function_or_adjacent_function_boundary(plugin, code, monkeypatch):
    # 4-byte function 0x1000..0x1004 followed immediately by another function at 0x1004
    code.items = {0x1000: 3, 0x1003: 1, 0x1004: 5}
    code.code = set(code.items)
    code.func.end_ea = 0x1004
    monkeypatch.setattr(plugin.ida_funcs, "get_fchunk", lambda ea: code.func if 0x1000 <= ea < 0x1004 else None, raising=False)

    for dry in (True, False):
        with pytest.raises(ValueError, match="current function"):
            plugin.patch_asm_api(0x1000, "mov eax, 0x10; ret", nop_pad=True, dry_run=dry)
    batch = plugin.execute_batch([{"op": "patch-asm", "ea": "0x1000", "assembly": "mov eax, 0x10; ret", "nop_pad": True}])
    assert batch["success"] is False and batch["phase"] == "validation"

    # Non-function code before an adjacent function at 0x1004 must also reject overwriting 0x1004
    adj = types.SimpleNamespace(start_ea=0x1004, end_ea=0x1009)
    monkeypatch.setattr(plugin.ida_funcs, "get_fchunk", lambda ea: None, raising=False)
    monkeypatch.setattr(plugin.ida_funcs, "get_func", lambda ea: None, raising=False)
    monkeypatch.setattr(plugin.ida_funcs, "get_next_fchunk", lambda ea: adj if ea < 0x1004 else None, raising=False)
    with pytest.raises(ValueError, match="adjacent function"):
        plugin.patch_asm_api(0x1000, "mov eax, 0x10; ret", nop_pad=True, dry_run=True)


def test_round4_undo_and_redo_use_ida_undo_kernel_and_clear_hexrays_cache(plugin, monkeypatch):
    cleared = []
    calls = []
    monkeypatch.setattr(plugin, "HAS_HEXRAYS", True)
    monkeypatch.setattr(plugin.ida_hexrays, "clear_cached_cfuncs", lambda: cleared.append(True), raising=False)
    monkeypatch.setattr(plugin.ida_kernwin, "process_ui_action", lambda name: False, raising=False)

    undo_mod = types.ModuleType("ida_undo")
    undo_mod.perform_undo = lambda: calls.append("undo") or True
    undo_mod.perform_redo = lambda: calls.append("redo") or True
    monkeypatch.setitem(sys.modules, "ida_undo", undo_mod)

    g0 = plugin.get_cache_stats()["generation"]
    assert plugin.undo_action() == {"success": True}
    assert plugin.redo_action() == {"success": True}
    assert calls == ["undo", "redo"]
    assert len(cleared) == 2
    assert plugin.get_cache_stats()["generation"] >= g0 + 2


def test_round5_delete_bookmark_clears_slot_in_place_via_badaddr_without_shifting_sparse_slots(plugin, monkeypatch):
    bad = (1 << 64) - 1
    slots = {}
    monkeypatch.setattr(plugin.idc, "BADADDR", bad, raising=False)
    monkeypatch.setattr(plugin.ida_bytes, "is_mapped", lambda ea: True, raising=False)
    monkeypatch.setattr(plugin.idc, "get_bookmark", lambda s: slots.get(s, (bad, ""))[0], raising=False)
    monkeypatch.setattr(plugin.idc, "get_bookmark_desc", lambda s: slots.get(s, (bad, ""))[1], raising=False)

    def ida95_put_bookmark(ea, c1, c2, c3, slot, desc):
        # IDA 9.5: put_bookmark(0, ..., "") shifts/corrupts sparse slots; only (BADADDR, ..., None) clears in-place.
        if desc == "":
            raise RuntimeError("Internal error 1312 / sparse compaction")
        if ea == bad and desc is None:
            slots.pop(slot, None)
            return True
        slots[slot] = (ea, desc)
        return True

    monkeypatch.setattr(plugin.idc, "put_bookmark", ida95_put_bookmark, raising=False)
    assert plugin.add_bookmark_api(0x1000, "Main", slot=0)["success"] is True
    assert plugin.add_bookmark_api(0x1010, "Mid", slot=5)["success"] is True
    assert plugin.add_bookmark_api(0x1020, "Tail", slot=10)["success"] is True

    d0 = plugin.delete_bookmark_api(0)
    assert d0 == {"success": True, "slot": 0, "deleted": True}
    remaining = plugin.get_bookmarks()["bookmarks"]
    assert [(b["slot"], b["description"]) for b in remaining] == [(5, "Mid"), (10, "Tail")]

    d10 = plugin.delete_bookmark_api(10)
    assert d10 == {"success": True, "slot": 10, "deleted": True}
    assert [(b["slot"], b["description"]) for b in plugin.get_bookmarks()["bookmarks"]] == [(5, "Mid")]
    assert plugin.delete_bookmark_api(0) == {"success": True, "slot": 0, "deleted": False}


def test_round5_create_vtable_struct_avoids_cpp_this_and_keyword_identifiers(plugin, monkeypatch):
    import re as _re

    monkeypatch.setattr(plugin.idc, "PT_TYP", 1, raising=False)
    monkeypatch.setattr(plugin.idc, "PT_REPLACE", 0x80, raising=False)

    def ida95_parse_decls(c_decl, flags=0):
        # IDA 9.5 rejects C++ reserved words such as 'this' or 'delete' in struct/function-pointer declarations.
        if _re.search(r"\b(?:this|delete|class|operator)\b", c_decl):
            return 1
        return 0

    monkeypatch.setattr(plugin.idc, "parse_decls", ida95_parse_decls, raising=False)
    monkeypatch.setattr(
        plugin,
        "get_vtable",
        lambda ea, max_entries=256: {
            "entries": [
                {"index": 0, "name": "sub_140001000", "prototype": None},
                {"index": 1, "name": "v7_zero", "prototype": "int __fastcall()"},
                {"index": 2, "name": "Widget_Run", "prototype": "int __thiscall(void *this, int count)"},
                {"index": 3, "name": "delete", "prototype": "void __fastcall(void *this)"},
            ]
        },
    )

    res = plugin.create_vtable_struct_api(0x5000, name="QA5_Vtable")
    assert res["success"] is True and res.get("parse_errors", 0) == 0
    assert not _re.search(r"\bthis\b", res["c_declaration"])
    assert "fn_delete" in res["c_declaration"]


def test_round5_set_name_empty_string_clears_user_name_when_dummy_name_remains(plugin, monkeypatch):
    state = {"user_named": True}
    monkeypatch.setattr(plugin.ida_name, "SN_NOWARN", 0x100, raising=False)

    def fake_set_name(ea, name, flags=0):
        state["user_named"] = bool(name)
        return True

    # IDA 9.5 returns auto-generated dummy name ("dword_2000") even after user name is cleared!
    monkeypatch.setattr(plugin.ida_name, "set_name", fake_set_name, raising=False)
    monkeypatch.setattr(plugin.ida_name, "get_name", lambda ea: "g_var" if state["user_named"] else "dword_2000", raising=False)
    monkeypatch.setattr(plugin.ida_bytes, "get_flags", lambda ea: 1 if state["user_named"] else 0, raising=False)
    monkeypatch.setattr(plugin.ida_bytes, "has_user_name", lambda fl: bool(fl), raising=False)

    assert plugin.set_name_at(0x2000, "g_var") == {"success": True, "ea": "0x2000", "name": "g_var"}
    assert plugin.set_name_at(0x2000, "") == {"success": True, "ea": "0x2000", "name": ""}

    for bad_name in (123, None, "abc\x00def"):
        with pytest.raises(ValueError):
            plugin.set_name_at(0x2000, bad_name)


def test_round7_redecode_and_rollback_preserve_func_metadata_regvars_and_inline_comments(plugin, code, monkeypatch):
    func_cmts = {(0x1000, False): "fn_reg_cmt", (0x1000, True): "fn_rep_cmt"}
    restored_regvars = []
    applied_tinfo = []
    saved_lvars = []

    code.func.end_ea = 0x1009
    code.func.color = 0x112233
    code.func.regvarqty = 1
    code.func.regvars = [types.SimpleNamespace(start_ea=0x1000, end_ea=0x1009, canon="rcx", user="o", cmt="v7_obj *")]
    code.comments[(0x1000, False)] = "head0_cmt"
    code.comments[(0x1005, True)] = "head5_rep"

    monkeypatch.setattr(plugin, "HAS_HEXRAYS", True)
    monkeypatch.setattr(plugin.idc, "get_func_cmt", lambda ea, rep: func_cmts.get((ea, bool(rep)), ""), raising=False)
    monkeypatch.setattr(plugin.idc, "set_func_cmt", lambda ea, val, rep: func_cmts.__setitem__((ea, bool(rep)), val) or True, raising=False)

    frame_mod = types.ModuleType("ida_frame")
    frame_mod.add_func_regvar = lambda fn_ea, s, e, c, u, cmt: restored_regvars.append((fn_ea, s, e, c, u, cmt)) or 0
    monkeypatch.setitem(sys.modules, "ida_frame", frame_mod)

    monkeypatch.setattr(plugin.ida_typeinf, "tinfo_t", lambda: "TINFO_OBJ", raising=False)
    monkeypatch.setattr(plugin.ida_nalt, "get_tinfo", lambda tif, ea: ea == 0x1000, raising=False)
    monkeypatch.setattr(plugin.ida_typeinf, "apply_tinfo", lambda ea, tif, fl: applied_tinfo.append((ea, tif)) or True, raising=False)
    monkeypatch.setattr(plugin.ida_hexrays, "lvar_uservec_t", lambda: "LVAR_VEC", raising=False)
    monkeypatch.setattr(plugin.ida_hexrays, "restore_user_lvar_settings", lambda lv, ea: ea == 0x1000, raising=False)
    monkeypatch.setattr(plugin.ida_hexrays, "save_user_lvar_settings", lambda ea, lv: saved_lvars.append((ea, lv)) or True, raising=False)
    monkeypatch.setattr(plugin.ida_hexrays, "mark_cfunc_dirty", lambda ea, close_views=False: None, raising=False)

    insn_sizes = {0xB8: 5, 0x31: 2, 0xC3: 1, 0x90: 1}

    def ida95_get_cmt(ea, rep):
        head = code.items and max(s for s in list(code.items) + list(range(0x1009, 0x1010)) if s <= ea)
        return code.comments.get((head, bool(rep)), "")

    def ida95_del_items(ea, flags, size):
        code.deleted.append((ea, flags, size))
        # IDA 9.5 without DELIT_KEEPFUNC drops func_t (and its comments/regvars/tinfo/lvars) when deleting func.start_ea,
        # and del_items clears inline comments across deleted item heads.
        if ea == code.func.start_ea and not (flags & 0x20):
            code.func_lost = True
            func_cmts.clear()
            code.func = types.SimpleNamespace(start_ea=0x1000, end_ea=0x1005, color=0xFFFFFFFF, regvarqty=0, regvars=[])
        for addr in list(code.items):
            if ea <= addr < ea + size:
                if (flags & 0x20) and addr == 0x1000:
                    continue
                del code.items[addr]
                code.comments.pop((addr, False), None)
                code.comments.pop((addr, True), None)
        return True

    def ida95_create_insn(ea):
        for head, sz in code.items.items():
            if head < ea < head + sz:
                return 0
        sz = insn_sizes.get(code.mem[ea - code.base], 0)
        if sz:
            code.items[ea] = sz
            code.code.add(ea)
        return sz

    plugin.idc.get_cmt = ida95_get_cmt
    plugin.ida_bytes.del_items = ida95_del_items
    plugin.idc.create_insn = ida95_create_insn

    # 1. Batch coalescing 0x1000 (5B) + 0x1005 (1B) via 6-byte mov eax, 0x10; ret then failing on op 1 must restore everything
    rb = plugin.execute_batch([
        {"op": "patch-asm", "ea": "0x1000", "assembly": "mov eax, 0x10; ret", "nop_pad": True},
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert rb["rollback_complete"] is True
    assert func_cmts == {(0x1000, False): "fn_reg_cmt", (0x1000, True): "fn_rep_cmt"}
    assert code.comments.get((0x1000, False)) == "head0_cmt"
    assert code.comments.get((0x1005, True)) == "head5_rep"
    assert restored_regvars[-1] == (0x1000, 0x1000, 0x1009, "rcx", "o", "v7_obj *")
    assert applied_tinfo[-1] == (0x1000, "TINFO_OBJ")
    assert saved_lvars[-1] == (0x1000, "LVAR_VEC")

    # 2. Direct patch_asm at func.start_ea decodes all 4 insns AND keeps comments only on head 0x1000 (no tail duplication)
    res = plugin.patch_asm_api(0x1000, "xor eax, eax; ret", nop_pad=True)
    assert res["success"] is True
    assert [code.items.get(ea) for ea in (0x1000, 0x1002, 0x1003, 0x1004)] == [2, 1, 1, 1]
    assert func_cmts == {(0x1000, False): "fn_reg_cmt", (0x1000, True): "fn_rep_cmt"}
    assert code.comments.get((0x1000, False)) == "head0_cmt"
    assert (0x1002, False) not in code.comments and (0x1003, False) not in code.comments


def test_round8_set_segment_attrs_validates_all_fields_before_mutating_live_segment(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p.ida_segment, "SEGPERM_READ", 4, raising=False)
    monkeypatch.setattr(p.ida_segment, "SEGPERM_WRITE", 2, raising=False)
    monkeypatch.setattr(p.ida_segment, "SEGPERM_EXEC", 1, raising=False)

    seg_names, seg_classes = [], []
    seg = types.SimpleNamespace(perm=5, updated=0)
    seg.update = lambda: setattr(seg, "updated", seg.updated + 1)
    monkeypatch.setattr(p.ida_segment, "getseg", lambda ea: seg, raising=False)
    monkeypatch.setattr(p.ida_segment, "set_segm_name", lambda s, n: seg_names.append(n) or True, raising=False)
    monkeypatch.setattr(p.ida_segment, "set_segm_class", lambda s, c: seg_classes.append(c) or True, raising=False)

    for bad_payload in (
        {"ea": "0x1000", "perm": None},
        {"ea": "0x1000", "perm": 123},
        {"ea": "0x1000", "perm": True},
        {"ea": "0x1000", "perm": ["r"]},
        {"ea": "0x1000", "perm": {"r": False}},
        {"ea": "0x1000", "perm": ""},
        {"ea": "0x1000", "perm": "rwxz"},
        {"ea": "0x1000", "name": ".text2", "perm": None},
        {"ea": "0x1000", "name": None},
        {"ea": "0x1000", "name": 123},
        {"ea": "0x1000", "class": None},
        {"ea": "0x1000", "class": 123},
    ):
        resp = served.post("/api/segment/set-attrs", bad_payload)
        assert resp.status_code == 400, (bad_payload, resp.status_code, resp.text)
        assert seg.perm == 5 and seg.updated == 0
        assert seg_names == [] and seg_classes == []

    ok = served.post("/api/segment/set-attrs", {"ea": "0x1000", "name": ".code", "class": "CODE", "perm": "rw-"})
    assert ok.status_code == 200 and ok.json()["success"] is True
    assert seg.perm == 6 and seg.updated == 1
    assert seg_names == [".code"] and seg_classes == ["CODE"]


def test_round8_verify_live_contract_matches_v7_version_and_tool_count():
    from pathlib import Path
    import mcp_server

    verify_live_src = (Path(__file__).resolve().parent / "integration" / "verify_live.py").read_text(encoding="utf-8")
    assert "len(tools) == 138" in verify_live_src
    assert f"ping['version'] == '{mcp_server.__version__}'" in verify_live_src


def test_round9_ntfs_ads_and_trailing_dots_blocked_on_sensitive_bridge_files(plugin, tmp_path):
    from unittest.mock import Mock, patch
    import cli
    import mcp_server
    from core import headless, mcp_config

    inst = tmp_path / ".ph4ntom_ida_instances.json"
    inst.write_text('{"orig": 1}', encoding="utf-8")
    tok = tmp_path / ".ph4ntom_ida_bridge_token"
    tok.write_text("secret_tok", encoding="utf-8")
    nonexist_inst = tmp_path / "sub" / ".ph4ntom_ida_instances.json"

    variants = [
        f"{inst}...",
        f"{inst} . ",
        f"{inst}::$DATA",
        f"{inst}:stream:$DATA",
        f"{nonexist_inst}::$DATA",
        f"{tok}...",
        f"{tok}:alt",
        f"{tok}:alt:$DATA",
    ]
    for raw in variants:
        with pytest.raises(ValueError, match="credential|registry|alternate data stream"):
            mcp_server._safe_client_file_path(raw)
        with pytest.raises(PermissionError, match="credential|registry|alternate data stream"):
            plugin._validate_trusted_file_path(raw, write=True, roots=[str(tmp_path)])
        with pytest.raises(headless.HeadlessError, match="credential|registry|alternate data stream"):
            headless.validate_binary_path(raw)
        with pytest.raises(ValueError, match="credential|registry|alternate data stream"):
            mcp_config.configure("cursor", install=True, config_path=raw)

    client = Mock()
    client.__enter__ = Mock(return_value=client)
    client.__exit__ = Mock(return_value=None)
    client.post.return_value = {"status": "ok"}
    with patch("cli.BridgeClient", return_value=client):
        rc = cli.main(["--compact", "evidence", "--save", str(tok)])
    assert rc == 1
    assert inst.read_text(encoding="utf-8") == '{"orig": 1}'
    assert tok.read_text(encoding="utf-8") == "secret_tok"


def test_round9_string_write_handlers_reject_nul_bytes_and_bad_types_before_mutating_idb(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p, "HAS_HEXRAYS", True)

    def boom(*_a, **_kw):
        raise AssertionError("SWIG mutator must not be called on NUL/non-str input")

    monkeypatch.setattr(p.ida_name, "set_name", boom, raising=False)
    monkeypatch.setattr(p.idc, "set_func_cmt", boom, raising=False)
    monkeypatch.setattr(p.idc, "set_cmt", boom, raising=False)
    monkeypatch.setattr(p.ida_hexrays, "decompile", boom, raising=False)
    monkeypatch.setattr(p.idc, "add_enum", boom, raising=False)
    monkeypatch.setattr(p.idc, "del_enum", boom, raising=False)
    monkeypatch.setattr(p.idc, "create_struct", boom, raising=False)
    monkeypatch.setattr(p.ida_typeinf, "del_numbered_type", boom, raising=False)
    monkeypatch.setattr(p.ida_typeinf, "add_til", boom, raising=False)

    cases = [
        ("/api/function/0x1000/rename", {"name": "bad\x00name"}),
        ("/api/function/0x1000/comment", {"comment": "trunc\x00tail"}),
        ("/api/function/0x1000/comment", {"comment": 123}),
        ("/api/address/0x1000/comment", {"comment": "trunc\x00tail"}),
        ("/api/address/0x1000/comment", {"comment": ["x"]}),
        ("/api/function/0x1000/lvar-rename", {"old": "o", "new": "lv\x00tail"}),
        ("/api/function/0x1000/lvar-rename", {"old": "o\x00x", "new": "lv"}),
        ("/api/function/0x1000/lvar-comment", {"var": "o", "comment": "bad\x00cmt"}),
        ("/api/enum/create", {"name": "en\x00tail", "width": 4}),
        ("/api/delete-struct", {"name": "KeepMeStruct\x00_other"}),
        ("/api/delete-enum", {"name": "KeepMeEnum\x00_other"}),
        ("/api/type/delete", {"name": "KeepMeType\x00_other"}),
        ("/api/apply-struct", {"ea": "0x1000", "struct": "KeepMeStruct\x00_other"}),
        ("/api/type-library/load", {"name": "mssdk\x00_other"}),
    ]
    for path, body in cases:
        resp = served.post(path, body)
        assert resp.status_code == 400, (path, body, resp.status_code, resp.text)


def test_round9_dbg_load_remote_true_requires_backend_name_and_never_loads_local_debugger(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "ALLOW_DBG_START", False)
    monkeypatch.setattr(p, "ALLOW_SCRIPT_EXECUTION", False)
    monkeypatch.setattr(p, "_auto_select_debugger", lambda *_a: (_ for _ in ()).throw(AssertionError("must not auto-select local debugger")))

    for payload in ({"remote": True}, {"name": "", "remote": True}, {"name": "   ", "remote": True}, {"name": 123, "remote": True}):
        resp = served.post("/api/dbg/load", payload)
        assert resp.status_code == 400, (payload, resp.status_code, resp.text)


def test_round9_add_enum_member_rejects_value_overflowing_enum_byte_width(served, monkeypatch):
    p = served.plugin
    added = []
    monkeypatch.setattr(p.idc, "BADADDR", (1 << 64) - 1, raising=False)
    monkeypatch.setattr(p.idc, "get_enum", lambda name: 42, raising=False)
    monkeypatch.setattr(p.idc, "get_enum_width", lambda eid: 1, raising=False)
    monkeypatch.setattr(p.idc, "add_enum_member", lambda eid, m, v: added.append((eid, m, v)) or 0, raising=False)

    bad_hi = served.post("/api/enum/add-member", {"enum": "AtomE", "member": "EM_OVERFLOW", "value": 74565})
    bad_lo = served.post("/api/enum/add-member", {"enum": "AtomE", "member": "EM_UNDERFLOW", "value": -129})
    assert bad_hi.status_code == 400 and bad_lo.status_code == 400
    assert added == []

    ok_hi = served.post("/api/enum/add-member", {"enum": "AtomE", "member": "EM_MAX", "value": 255})
    ok_lo = served.post("/api/enum/add-member", {"enum": "AtomE", "member": "EM_MIN", "value": -128})
    assert ok_hi.status_code == 200 and ok_hi.json()["success"] is True
    assert ok_lo.status_code == 200 and ok_lo.json()["success"] is True
    assert len(added) == 2


def test_round10_parse_ea_batch_and_url_reject_nul_bytes_without_mutating_idb(served, monkeypatch):
    p = served.plugin
    # Simulate SWIG C-string truncation at first NUL byte in symbol lookup!
    monkeypatch.setattr(p, "_lookup_named_base_ea_inner", lambda s: 0x1000 if s.split("\x00", 1)[0] == "v7_zero" else None)
    monkeypatch.setattr(p.ida_funcs, "del_func", lambda ea: (_ for _ in ()).throw(AssertionError("del_func must not run")), raising=False)

    for raw_ea in ("v7_zero\x00_ignored", "v7_zero%00_ignored", "0x1000\x00"):
        with pytest.raises(ValueError):
            p.parse_ea(raw_ea)
        r = served.post("/api/delete-func", {"ea": raw_ea})
        assert r.status_code == 400

    rb = served.post("/api/batch", {"mutations": [{"op": "comment-func", "ea": "v7_zero\x00_other", "comment": "x"}]})
    assert rb.json()["success"] is False and rb.json()["phase"] == "validation"

    r_get = served.get("/api/struct/v7_obj%00bogus")
    assert r_get.status_code == 400


def test_round10_add_struct_member_and_dbg_string_fields_reject_nul_and_bad_types(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p.ida_typeinf, "parse_decl", lambda *_a: (_ for _ in ()).throw(AssertionError("parse_decl must not run")), raising=False)

    for bad_type in ("int;\x00extra", ";", "   ", 123):
        r = served.post("/api/struct/add-member", {"struct": "KeepStruct", "member": "z", "size": 4, "type": bad_type})
        assert r.status_code == 400, (bad_type, r.status_code, r.text)

    for path, payload in (
        ("/api/dbg/exceptions", {"code": "0xC0000094", "name": "QA_EXC\x00_HIDDEN"}),
        ("/api/dbg/exceptions", {"code": "0xC0000094", "desc": "DESC\x00_HIDDEN"}),
        ("/api/dbg/exceptions", {"code": "0xC0000094", "name": 123}),
        ("/api/dbg/exceptions", {"code": "0xC0000094", "desc": 123}),
        ("/api/dbg/set-reg", {"reg": "rax\x00bad", "value": 1}),
        ("/api/dbg/breakpoint", {"ea": "0x1000", "elang": "Python\x00bad"}),
        ("/api/dbg/breakpoint", {"ea": "0x1000", "mode": "exec\x00bad"}),
        ("/api/dbg/breakpoint", {"ea": "0x1000", "action": "stop\x00bad"}),
        ("/api/dbg/update-breakpoint", {"ea": "0x1000", "elang": "Python\x00bad"}),
    ):
        r = served.post(path, payload)
        assert r.status_code == 400, (path, payload, r.status_code, r.text)


def test_round10_apply_struct_make_data_make_code_check_segment_end_before_del_items(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))
    monkeypatch.setattr(p.idc, "BADADDR", (1 << 64) - 1, raising=False)
    monkeypatch.setattr(p.idc, "get_struc_id", lambda name: 7, raising=False)
    monkeypatch.setattr(p.idc, "get_struc_size", lambda sid: 16, raising=False)
    seg = types.SimpleNamespace(start_ea=0x1000, end_ea=0x3000)
    monkeypatch.setattr(p.ida_segment, "getseg", lambda ea: seg if 0x1000 <= ea < 0x3000 else None, raising=False)
    deleted = []
    monkeypatch.setattr(p.idc, "del_items", lambda ea, fl, sz: deleted.append((ea, sz)), raising=False)

    for path, payload in (
        ("/api/apply-struct", {"ea": "0x2ffc", "struct": "Big16"}),
        ("/api/make-data", {"ea": "0x2ffc", "size": 16}),
        ("/api/make-code", {"ea": "0x2ffc", "size": 16}),
        ("/api/undefine", {"ea": "0x2ffc", "size": 16}),
        ("/api/apply-struct", {"ea": "0x9000", "struct": "Big16"}),
    ):
        r = served.post(path, payload)
        assert r.status_code == 400, (path, payload, r.status_code, r.text)
    assert deleted == []


def test_round10_large_unauthorized_and_chunked_posts_return_clean_json_without_connection_reset(served):
    import requests as _req

    big_payload = {"pad": "X" * (3 * 1024 * 1024)}
    r_401 = _req.post(f"{served.base}/api/patch-bytes", headers={"Authorization": "Bearer wrong"}, json=big_payload, timeout=5)
    assert r_401.status_code == 401 and r_401.json()["success"] is False

    r_403 = _req.post(
        f"{served.base}/api/patch-bytes",
        headers={**served.headers, "Origin": "https://evil.local"},
        json=big_payload,
        timeout=5,
    )
    assert r_403.status_code == 403 and r_403.json()["success"] is False

    r_chunked = _req.post(
        f"{served.base}/api/patch-bytes",
        headers={**served.headers, "Content-Type": "application/json"},
        data=(b"X" * 32768 for _ in range(32)),
        timeout=5,
    )
    assert r_chunked.status_code == 400 and r_chunked.json()["success"] is False


def test_round10_cli_launch_validates_binary_path_against_credentials_and_ads(tmp_path, capsys):
    import json
    from unittest.mock import patch
    import cli

    tok = tmp_path / ".ph4ntom_ida_bridge_token"
    tok.write_text("secret", encoding="utf-8")
    exe = tmp_path / "sample.exe"
    exe.write_bytes(b"MZ")

    with patch("cli.subprocess.Popen") as popen:
        for bad_bin in (str(tok), f"{tok}...", f"{exe}::$DATA"):
            rc = cli.main(["--compact", "launch", bad_bin])
            out = json.loads(capsys.readouterr().out)
            assert rc == 1 and out["success"] is False
        assert popen.call_count == 0


def test_round11_breakpoint_whitespace_condition_never_sets_python_elang_and_rejects_bad_types(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)
    monkeypatch.setattr(p, "ALLOW_SCRIPT_EXECUTION", False)

    dbg_mod = types.ModuleType("ida_dbg")

    class _FakeBpt:
        def __init__(self):
            self.ea = 0x1000
            self.condition = ""
            self.elang = ""
            self.pass_count = 0
            self.flags = 8
            self.size = 1
            self.type = 4

    stored = {}
    dbg_mod.bpt_t = _FakeBpt
    dbg_mod.add_bpt = lambda ea, *rest: stored.__setitem__(ea, _FakeBpt()) or True

    def ida95_get_bpt(ea, bp):
        if ea not in stored:
            return False
        src = stored[ea]
        bp.condition, bp.elang, bp.flags, bp.pass_count = src.condition, src.elang, src.flags, src.pass_count
        return True

    def ida95_update_bpt(bp):
        # IDA 9.5 crashes if update_bpt receives whitespace condition or Python elang without a non-empty condition!
        if bp.condition != bp.condition.strip() or (bp.elang and not bp.condition.strip()):
            raise RuntimeError("IDA 9.5 crash on whitespace/empty conditional Python breakpoint")
        stored[bp.ea] = bp
        return True

    dbg_mod.get_bpt = ida95_get_bpt
    dbg_mod.update_bpt = ida95_update_bpt
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for path, payload in (
        ("/api/dbg/breakpoint", {"ea": "0x1000", "condition": "   "}),
        ("/api/dbg/watchpoint", {"ea": "0x1000", "condition": "   "}),
        ("/api/dbg/breakpoints/import", {"breakpoints": [{"ea": "0x1000", "condition": "   "}]}),
        ("/api/dbg/update-breakpoint", {"ea": "0x1000", "condition": "   ", "elang": "Python"}),
        ("/api/dbg/update-breakpoint", {"ea": "0x1000", "elang": "Python"}),
    ):
        r = served.post(path, payload)
        assert r.status_code == 200 and r.json()["success"] is True, (path, payload, r.status_code, r.text)

    for bad_cond in (123, ["x"], "eax == 1\x00bad"):
        assert served.post("/api/dbg/breakpoint", {"ea": "0x1000", "condition": bad_cond}).status_code == 400
        assert served.post("/api/dbg/update-breakpoint", {"ea": "0x1000", "condition": bad_cond}).status_code == 400


def test_round11_breakpoint_falsy_invalid_pass_count_and_size_rejected_before_add_bpt(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)

    dbg_mod = types.ModuleType("ida_dbg")
    added = []
    dbg_mod.add_bpt = lambda *args: added.append(args) or True
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for bad_val in (None, False, "", [], {}):
        r1 = served.post("/api/dbg/breakpoint", {"ea": "0x1000", "pass_count": bad_val})
        r2 = served.post("/api/dbg/breakpoint", {"ea": "0x1000", "size": bad_val})
        r3 = served.post("/api/dbg/watchpoint", {"ea": "0x1000", "pass_count": bad_val})
        r4 = served.post("/api/dbg/watchpoint", {"ea": "0x1000", "size": bad_val})
        assert (r1.status_code, r2.status_code, r3.status_code, r4.status_code) == (400, 400, 400, 400)
    assert served.post("/api/dbg/breakpoint", {"ea": "0x1000", "log_regs": 123}).status_code == 400
    assert added == []


def test_round12_dbg_import_bps_validates_before_clearing_and_never_falls_back_to_zero(served, monkeypatch):
    p = served.plugin

    def fake_parse_ea(raw):
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
        s = str(raw).strip()
        if "\x00" in s or "%00" in s.lower():
            raise ValueError("NUL byte in ea")
        if s.startswith("0x") or s.isdigit():
            return int(s, 0)
        raise ValueError(f"Unresolved module+RVA: {s}")

    monkeypatch.setattr(p, "parse_ea", fake_parse_ea)
    monkeypatch.setattr(p, "ALLOW_SCRIPT_EXECUTION", False)

    dbg_mod = types.ModuleType("ida_dbg")

    class _FakeBpt:
        def __init__(self, ea=0):
            self.ea = ea
            self.size = 1
            self.type = 4
            self.flags = 8
            self.pass_count = 0
            self.condition = ""
            self.elang = ""

        def is_hwbpt(self):
            return False

    stored = {0x1000: _FakeBpt(0x1000)}
    dbg_mod.bpt_t = _FakeBpt
    dbg_mod.get_bpt_qty = lambda: len(stored)

    def getn_bpt(idx, bp):
        eas = sorted(stored)
        if not (0 <= idx < len(eas)):
            return False
        src = stored[eas[idx]]
        bp.ea, bp.size, bp.type, bp.flags = src.ea, src.size, src.type, src.flags
        return True

    dbg_mod.getn_bpt = getn_bpt
    dbg_mod.get_bpt = lambda ea, bp: ea in stored
    dbg_mod.update_bpt = lambda bp: True
    dbg_mod.add_bpt = lambda ea, *rest: stored.__setitem__(ea, _FakeBpt(ea)) or True
    dbg_mod.del_bpt = lambda ea: stored.pop(ea, None) is not None
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for bad_payload in (
        {"breakpoints": [], "clear_existing": "false"},
        {"breakpoints": [], "clear_existing": 1},
        {"breakpoints": [], "clear_existing": None},
        {"clear_existing": True, "breakpoints": ["not_a_dict"]},
        {"clear_existing": True, "breakpoints": [{}]},
        {"clear_existing": True, "breakpoints": [{"ea": "0x2000", "pass_count": False}]},
        {"clear_existing": True, "breakpoints": [{"ea": "0x2000", "mode": False}]},
        {"clear_existing": True, "breakpoints": [{"ea": "0x2000", "elang": 0}]},
        {"clear_existing": True, "breakpoints": [{"ea": "0x2000", "hardware": "false"}]},
        {"clear_existing": True, "breakpoints": [{"module_rva": "v7_zero\x00evil", "ea": "0x2000"}]},
        {"clear_existing": True, "breakpoints": [{"ea": "0x2000\x00evil"}]},
    ):
        r = served.post("/api/dbg/breakpoints/import", bad_payload)
        assert r.status_code == 400, (bad_payload, r.status_code, r.text)
        assert set(stored) == {0x1000}, f"Existing breakpoint was wiped on invalid payload {bad_payload}"

    # Unresolved module_rva without explicit ea must NOT fall back to 0x0!
    r_unres = served.post("/api/dbg/breakpoints/import", {
        "breakpoints": [{"module_rva": "nonexistent_ghost.dll+0x1234"}],
    })
    assert r_unres.status_code == 200
    body_unres = r_unres.json()
    assert body_unres["success"] is False
    assert body_unres["restored_count"] == 0
    assert len(body_unres["errors"]) == 1
    assert 0 not in stored and set(stored) == {0x1000}

    # Unresolved module_rva WITH explicit valid ea falls back to explicit ea cleanly
    r_fb = served.post("/api/dbg/breakpoints/import", {
        "clear_existing": True,
        "breakpoints": [{"module_rva": "nonexistent_ghost.dll+0x1234", "ea": "0x2000"}],
    })
    assert r_fb.status_code == 200 and r_fb.json()["success"] is True
    assert set(stored) == {0x2000}


def test_round12_write_post_routes_require_explicit_ea_slot_or_code_without_mutating_zero(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "ALLOW_DBG_START", True)
    monkeypatch.setattr(p, "ALLOW_SCRIPT_EXECUTION", True)
    monkeypatch.setattr(p, "parse_ea", lambda raw: int(str(raw), 0))

    mutated = []

    def forbid(*args, **kwargs):
        mutated.append((args, kwargs))
        raise AssertionError("Mutator must not be called when required address/slot/code is omitted")

    monkeypatch.setattr(p.ida_funcs, "add_func", forbid, raising=False)
    monkeypatch.setattr(p.ida_funcs, "del_func", forbid, raising=False)
    monkeypatch.setattr(p.idc, "set_color", forbid, raising=False)
    monkeypatch.setattr(p.ida_bytes, "patch_bytes", forbid, raising=False)
    monkeypatch.setattr(p.idc, "del_items", forbid, raising=False)
    monkeypatch.setattr(p.idc, "create_insn", forbid, raising=False)
    monkeypatch.setattr(p.ida_name, "set_name", forbid, raising=False)
    monkeypatch.setattr(p.idc, "put_bookmark", forbid, raising=False)
    monkeypatch.setattr(p.ida_segment, "del_segm", forbid, raising=False)
    monkeypatch.setattr(p.idc, "jumpto", forbid, raising=False)

    dbg_mod = types.ModuleType("ida_dbg")
    dbg_mod.add_bpt = forbid
    dbg_mod.del_bpt = forbid
    dbg_mod.enable_bpt = forbid
    dbg_mod.disable_bpt = forbid
    dbg_mod.update_bpt = forbid
    dbg_mod.run_to = forbid
    dbg_mod.attach_process = forbid
    dbg_mod.set_reg_val = forbid
    dbg_mod.select_thread = forbid
    dbg_mod.define_exception = forbid
    dbg_mod.is_debugger_on = lambda: True
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for path, payload in (
        ("/api/make-func", {}),
        ("/api/delete-func", {}),
        ("/api/set-color", {}),
        ("/api/set-color", {"ea": "0x1000"}),
        ("/api/vtable/create-struct", {}),
        ("/api/patch-bytes", {}),
        ("/api/patch-bytes", {"bytes": "90"}),
        ("/api/make-code", {}),
        ("/api/make-data", {}),
        ("/api/undefine", {}),
        ("/api/set-name", {}),
        ("/api/set-name", {"ea": "0x1000"}),
        ("/api/apply-struct", {}),
        ("/api/delete-bookmark", {}),
        ("/api/delete-bookmark", {"slot": None}),
        ("/api/delete-bookmark", {"slot": ""}),
        ("/api/segment/delete", {}),
        ("/api/segment/set-attrs", {}),
        ("/api/navigate", {}),
        ("/api/dbg/attach", {}),
        ("/api/dbg/breakpoint", {}),
        ("/api/dbg/breakpoint", {"ea": ""}),
        ("/api/dbg/breakpoint", {"ea": None}),
        ("/api/dbg/watchpoint", {}),
        ("/api/dbg/del-breakpoint", {}),
        ("/api/dbg/toggle-breakpoint", {}),
        ("/api/dbg/update-breakpoint", {}),
        ("/api/dbg/run-to", {}),
        ("/api/dbg/write-memory", {"bytes": "90"}),
        ("/api/dbg/set-reg", {}),
        ("/api/dbg/set-reg", {"reg": "rax"}),
        ("/api/dbg/thread-action", {}),
        ("/api/dbg/exceptions", {}),
        ("/api/dbg/appcall", {}),
    ):
        r = served.post(path, payload)
        assert r.status_code == 400, (path, payload, r.status_code, r.text)
    assert mutated == []

    # Explicit address 0 / slot 0 / code 0 must remain valid for 0-based firmware and slot 0!
    bp_zero = []
    dbg_mod.add_bpt = lambda ea, *rest: bp_zero.append(ea) or True
    r_bp0 = served.post("/api/dbg/breakpoint", {"ea": "0x0"})
    assert r_bp0.status_code == 200 and bp_zero == [0]


def test_round12_strict_booleans_reject_string_false_and_non_bools_across_routes(served, monkeypatch):
    p = served.plugin
    monkeypatch.setattr(p, "parse_ea", lambda raw: 0x1000)

    dbg_mod = types.ModuleType("ida_dbg")
    dbg_mod.is_debugger_on = lambda: False
    dbg_mod.add_bpt = lambda *_a: (_ for _ in ()).throw(AssertionError("add_bpt must not run on bad bool"))
    dbg_mod.enable_bpt = lambda *_a: (_ for _ in ()).throw(AssertionError("enable_bpt must not run on bad bool"))
    dbg_mod.define_exception = lambda *_a: (_ for _ in ()).throw(AssertionError("define_exception must not run on bad bool"))
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg_mod)

    for bad_bool in ("false", "true", 0, 1, [], {}):
        for path, payload in (
            ("/api/dbg/breakpoint", {"ea": "0x1000", "hardware": bad_bool}),
            ("/api/dbg/breakpoint", {"ea": "0x1000", "trace_only": bad_bool}),
            ("/api/dbg/breakpoint", {"ea": "0x1000", "enabled": bad_bool}),
            ("/api/dbg/breakpoint", {"ea": "0x1000", "auto_continue": bad_bool}),
            ("/api/dbg/breakpoint", {"ea": "0x1000", "delete": bad_bool}),
            ("/api/dbg/watchpoint", {"ea": "0x1000", "trace_only": bad_bool}),
            ("/api/dbg/watchpoint", {"ea": "0x1000", "enabled": bad_bool}),
            ("/api/dbg/watchpoint", {"ea": "0x1000", "auto_continue": bad_bool}),
            ("/api/dbg/toggle-breakpoint", {"ea": "0x1000", "enable": bad_bool}),
            ("/api/dbg/toggle-breakpoint", {"ea": "0x1000", "enabled": bad_bool}),
            ("/api/dbg/update-breakpoint", {"ea": "0x1000", "trace_only": bad_bool}),
            ("/api/dbg/update-breakpoint", {"ea": "0x1000", "enabled": bad_bool}),
            ("/api/dbg/update-breakpoint", {"ea": "0x1000", "auto_continue": bad_bool}),
            ("/api/dbg/step-into", {"wait": bad_bool}),
            ("/api/dbg/step-over", {"wait": bad_bool}),
            ("/api/dbg/step-out", {"wait": bad_bool}),
            ("/api/dbg/continue", {"wait": bad_bool}),
            ("/api/dbg/run-to", {"ea": "0x1000", "wait": bad_bool}),
            ("/api/dbg/wait", {"resume": bad_bool}),
            ("/api/dbg/wait", {"wait_for_suspend": bad_bool}),
            ("/api/dbg/wait", {"silent": bad_bool}),
            ("/api/dbg/evidence", {"include_stack": bad_bool}),
            ("/api/dbg/evidence", {"include_modules": bad_bool}),
            ("/api/dbg/evidence", {"include_breakpoints": bad_bool}),
            ("/api/dbg/trace/configure", {"insn": bad_bool}),
            ("/api/dbg/trace/configure", {"func": bad_bool}),
            ("/api/dbg/trace/configure", {"bblk": bad_bool}),
            ("/api/dbg/trace/configure", {"step": bad_bool}),
            ("/api/dbg/exceptions", {"code": "0xC0000005", "break": bad_bool}),
            ("/api/dbg/exceptions", {"code": "0xC0000005", "handle": bad_bool}),
            ("/api/dbg/exceptions", {"code": "0xC0000005", "msg": bad_bool}),
            ("/api/dbg/exceptions", {"code": "0xC0000005", "silent": bad_bool}),
            ("/api/dbg/exceptions", {"code": "0xC0000005", "save": bad_bool}),
            ("/api/function/0x1000/comment", {"comment": "hi", "repeatable": bad_bool}),
            ("/api/address/0x1000/comment", {"comment": "hi", "repeatable": bad_bool}),
            ("/api/struct/create", {"definition": "struct S { int x; };", "replace": bad_bool}),
        ):
            r = served.post(path, payload)
            assert r.status_code == 400, (path, payload, r.status_code, r.text)












