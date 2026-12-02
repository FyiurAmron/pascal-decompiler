"""Differential tests for S1a library twins (bottom leaves).

Same harness as the M1 tests (imported): corpus sweeps plus
hand hit/miss/edge batteries, calling Rust probes directly.
These twins serve the span engine internally - no `_accel`
shims exist or will exist for them (minimal-glue rule).
"""
import importlib

import pytest

pytestmark = pytest.mark.xdist_group("s1a")

from test_accel_m1 import (GAMES, check, image_of, ins, outcome,
                           positions, same_shape, view_of)
from capstone.x86_const import (X86_INS_CALL, X86_INS_JE, X86_INS_JMP,
                                   X86_INS_JNE, X86_INS_MOV)
from tpdecomp import _accel
from tpdecomp import disasm
from tpdecomp import unit_reconstruct as _unit_mod

# `tpdecomp.reconstruct` the attribute is the CLI function
# (package __init__ shadows the submodule); importlib gets the
# real module.
_reconstruct_mod = importlib.import_module("tpdecomp.reconstruct")

NEEDS_S1A = pytest.mark.skipif(
    _accel._rust is None or not hasattr(_accel._rust, "long_jcc"),
    reason="S1a probes not built")


@NEEDS_S1A
def test_long_jcc_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for want in (X86_INS_JE, X86_INS_JNE, X86_INS_JMP,
                       X86_INS_CALL, X86_INS_MOV):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._long_jcc(insns[p], want),
                  lambda p: _accel._rust.probe_long_jcc(view, p, want),
                  calls, "long_jcc %s" % want)
            checked += len(calls)
    assert checked > 50000


@NEEDS_S1A
def test_push_pop_acc_edges():
    tiny = [ins(b"\x52"), ins(b"\x53"), ins(b"\x50"),
            ins(b"\x59"), ins(b"\x5e"), ins(b"\x5f"),
            ins(b"\x90")]
    view = view_of(tiny)
    assert _unit_mod._push_acc(tiny, 0) is True
    assert _unit_mod._pop_arg(tiny, 3) is True
    for pos in range(-4, len(tiny) + 1):
        assert _accel._rust.push_acc(view, pos) == \
            _unit_mod._push_acc(tiny, pos)
        assert _accel._rust.pop_arg(view, pos) == \
            _unit_mod._pop_arg(tiny, pos)


@NEEDS_S1A
def test_push_pop_acc_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: _unit_mod._push_acc(insns, p),
              lambda p: _accel._rust.push_acc(view, p),
              calls, "push_acc")
        check(lambda p: _unit_mod._pop_arg(insns, p),
              lambda p: _accel._rust.pop_arg(view, p),
              calls, "pop_arg")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_bp_operands_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: _reconstruct_mod._bp_operands(insns[p]),
              lambda p: list(_accel._rust.bp_operands(view, p)),
              calls, "bp_operands")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_bp_operands_edges():
    def op(mnemonic, op_str):
        return ins(b"\x90", mnemonic=mnemonic, op_str=op_str)

    cases = [
        ("mov", "ax, [bp-4]"),
        ("mov", "ax, [bp+0x10]"),
        ("mov", "ax, [bp + 8]"),
        ("mov", "ax, [bp+di]"),
        ("mov", "ax, [bp]"),
        ("mov", "byte ptr [bp-4], al"),
        ("mov", "ax, word ptr [bp-4]"),
        ("mov", "ax, dword ptr [bp-4]"),
        ("lds", "si, [bp-4]"),
        ("mov", "al, [bp-4]"),
        ("mov", "ax, bx"),
        ("mov", "[bp-4], [bp+6]"),
        ("mov", "ax, [bp-0x10]"),
        ("mov", "ax, [bp - 0X10]"),
    ]
    tiny = [op(m, o) for m, o in cases]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        want = _reconstruct_mod._bp_operands(tiny[pos])
        got = list(_accel._rust.bp_operands(view, pos))
        assert same_shape(want, got), (cases[pos], want, got)


@NEEDS_S1A
def test_value_operand_battery():
    cases = [b"\xa1\x34\x12", b"\xb8\x05\x00", b"\xa1\x34",
             b"\xa1\x34\x12\x00", b"\xa0\x34\x12", b"",
             b"\xb8\xff\xff"]
    for raw in cases:
        assert same_shape(disasm._value_operand(bytes(raw)),
                          _accel._rust.value_operand(bytes(raw))), raw
    for path in GAMES:
        for insn in image_of(path)[::97]:
            assert same_shape(disasm._value_operand(insn.raw),
                              _accel._rust.value_operand(insn.raw))


@NEEDS_S1A
def test_array_element_battery():
    from tpdecomp.reconstruct import _array_element
    rs = _accel._rust.array_element
    assert rs([], 5) is None
    assert _array_element({}, 5) is None
    # Overlapping ranges: first in dict order wins.
    pairs = [(0, ("A", 10)), (5, ("B", 10))]
    maps = dict(pairs)
    for off in (0, 4, 5, 7, 9, 10, 14, 15, -1):
        assert same_shape(_array_element(maps, off),
                          rs(pairs, off)), off
    pairs = [(5, ("B", 10)), (0, ("A", 10))]
    maps = dict(pairs)
    for off in (5, 7, 9):
        assert same_shape(_array_element(maps, off),
                          rs(pairs, off)), off


@NEEDS_S1A
def test_long_imm_battery():
    cases = [
        (b"\x83\x7e\xfc\x05\x00", 9),
        (b"\x83\x7e\xfc\x05", 1),
        (b"\x83\x7e\xfc\xff", 1),
        (b"\x83\x7e\xfc\x80", 1),
        (b"\x81\x7e\xfc\x34\x12\x00", 9),
        (b"\x81\x7e\xfc\x34\x12", 2),
        (b"\x81\x7e\xfc\x00\x80", 2),
        (b"\x81\x7e\xfc\xff\x7f", 2),
        (b"\x90", 1),
        (b"", 2),
    ]
    for raw, width in cases:
        assert same_shape(disasm._long_imm(bytes(raw), width),
                          _accel._rust.long_imm(bytes(raw), width),
                          ), (raw, width)


@NEEDS_S1A
def test_param_slot_name_battery():
    from tpdecomp.reconstruct import param_slot_name
    for index in (0, 1, 25, 26, -1, 100, 10 ** 6):
        assert _accel._rust.param_slot_name(index) == \
            param_slot_name(index)


@NEEDS_S1A
def test_char_literal_battery():
    for byte in list(range(0x1E, 0x81)) + [0, 1, 255, 256,
                                           -1, 1000]:
        assert _accel._rust.char_literal(byte) == \
            disasm._char_literal(byte), byte


@NEEDS_S1A
def test_reg_zero_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: _unit_mod._reg_zero(insns[p]),
              lambda p: _accel._rust.reg_zero(view, p),
              calls, "reg_zero")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_reg_zero_edges():
    tiny = []
    for op in (0x29, 0x2B, 0x31, 0x33):
        for reg in range(8):
            tiny.append(ins(bytes((op, 0xC0 | reg << 3 | reg))))
    tiny += [ins(b"\x31\xc8"), ins(b"\x31\xc0\x00"),
             ins(b"\x31"), ins(b"\x29\xc0", reloc=True)]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        assert same_shape(_unit_mod._reg_zero(tiny[pos]),
                          _accel._rust.reg_zero(view, pos)), pos


@NEEDS_S1A
def test_wordmul_text_battery():
    from tpdecomp.reconstruct import _wordmul_text
    rs = _accel._rust.wordmul_text
    names = {1: ("G", "word"), 2: ("A", "integer"),
             3: ("B", "word"), 4: ("S", "string")}
    assert rs((1, 2, 3, 6, 9), names) == \
        _wordmul_text((1, 2, 3, 6, 9), names)
    assert rs((1, 2, 4, 6, 9), names) is None
    assert _wordmul_text((1, 2, 4, 6, 9), names) is None
    assert rs((1, 2, 99, 6, 9), names) is None
    assert _wordmul_text((1, 2, 99, 6, 9), names) is None


@NEEDS_S1A
def test_boolean_call_battery():
    from tpdecomp.helpers import HelperShape  # noqa: F401
    rs = _accel._rust.probe_boolean_call
    py = disasm.boolean_call
    sigs = {0x1000: {0x20: ("FB", True), 0x21: ("FX", False)},
            0x2000: {}}
    proxies = {}
    for seg, inner in sigs.items():
        proxies[seg] = {}
        for off, (name, boolean) in inner.items():
            shape = type("S", (), {})()
            shape.name = name
            shape.returns_bool = boolean
            proxies[seg][off] = shape
    cases = [(0x1000, 0x20), (0x1000, 0x21), (0x1000, 0x99),
             (0x2000, 0x20), (0x9999, 0x20)]
    for seg, off in cases:
        assert rs(sigs, seg, off) == py(proxies, seg, off), \
            (seg, off)


@NEEDS_S1A
def test_word_index_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in ("unit", "main", None):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._word_index_load(insns[p], scope),
                  lambda p: _accel._rust.probe_word_index_load(
                      view, p, scope),
                  calls, "word_index_load %r" % (scope,))
            checked += len(calls)
    assert checked > 30000


@NEEDS_S1A
def test_word_index_load_edges():
    tiny = [ins(b"\x8b\x7e\xf0"), ins(b"\x8b\x7e\x10"),
            ins(b"\x8b\x7e\x00"), ins(b"\x8b\x3e\x34\x12"),
            ins(b"\x8b\x7e\xf0\x00"), ins(b"\x90")]
    view = view_of(tiny)
    for scope in ("unit", "main", None, ""):
        for pos in range(len(tiny)):
            assert same_shape(
                disasm._word_index_load(tiny[pos], scope),
                _accel._rust.probe_word_index_load(view, pos, scope),
                ), (scope, pos)


@NEEDS_S1A
def test_real_prec_battery():
    cases = [
        ("a", 0, "+", "b", 0),
        ("a", 2, "+", "b", 2),
        ("a", 3, "+", "b", 1),
        ("a", 1, "*", "b", 1),
        ("a", 0, "*", "b", 2),
        ("a", 2, "-", "b", 2),
        ("a", 0, "*/", "b", 0),
        ("a", 0, "", "b", 0),
        ("a", 0, "x", "b", 0),
        ("a", 0, "**", "b", 0),
        ("a+b", 2, "*", "c", 0),
    ]
    for ltext, lprec, op, rtext, rprec in cases:
        assert same_shape(
            _unit_mod._real_prec(ltext, lprec, op, rtext, rprec),
            _accel._rust.real_prec(ltext, lprec, op, rtext, rprec),
            ), (ltext, lprec, op, rtext, rprec)


@NEEDS_S1A
def test_byte_const_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.byte_const_assign(insns[p]),
              lambda p: _accel._rust.probe_byte_const_assign(view, p),
              calls, "byte_const_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_const_assign_edges():
    tiny = [ins(b"\xc6\x06\x34\x12\x07"), ins(b"\xc6\x06\x34\x12"),
            ins(b"\xc6\x06\x34\x12\x07\x00"),
            ins(b"\xc7\x06\x34\x12\x07\x00"),
            ins(b"\xc6\x06\x34\x12\x07", reloc=True),
            ins(b"\xc6\x06\x34\x12\x07", mnemonic="add")]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        assert same_shape(disasm.byte_const_assign(tiny[pos]),
                          _accel._rust.probe_byte_const_assign(view, pos),
                          ), pos


@NEEDS_S1A
def test_byte_index_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in ("unit", "main", None):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._byte_index_load(insns[p], scope),
                  lambda p: _accel._rust.probe_byte_index_load(
                      view, p, scope),
                  calls, "byte_index_load %r" % (scope,))
            checked += len(calls)
    assert checked > 30000


@NEEDS_S1A
def test_byte_index_load_edges():
    tiny = [ins(b"\xa0\x34\x12"), ins(b"\x8a\x46\xf0"),
            ins(b"\x8a\x46\x10"), ins(b"\x8a\x86\x00\xf0"),
            ins(b"\x8a\x86\x10\x00"), ins(b"\x8b\x46\xf0"),
            ins(b"\xa0\x34\x12", mnemonic="add")]
    view = view_of(tiny)
    for scope in ("unit", "main", None):
        for pos in range(len(tiny)):
            assert same_shape(
                disasm._byte_index_load(tiny[pos], scope),
                _accel._rust.probe_byte_index_load(view, pos, scope),
                ), (scope, pos)


@NEEDS_S1A
def test_file_argument_battery(native_alignment):
    from tpdecomp.reconstruct import _file_argument
    rs = _accel._rust.file_argument
    for standard in (set(), {0x06A2, 0x07A2}, {1}, {0}):
        for name, off in (("F", 0x06A2), ("G", 1),
                          ("H", 0), ("I", 0xFFFF), ("", 5)):
            assert rs(set(standard), name, off) == (
                "" if off in standard else name + ", "), \
                (standard, name, off)
    real = set(_reconstruct_mod.STANDARD_FILES)
    cases = (("F", 0x06A2), ("G", 0x1234))
    expected = [_file_argument(name, off) for name, off in cases]
    assert [rs(real, name, off) for name, off in cases] == expected
    if native_alignment is not None:
        native_alignment(None, "s1b_help::native_render_helpers::file_argument_battery",
                         (sorted(real), expected))


@NEEDS_S1A
def test_ifield_mul_consumer_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_mul_consumer(insns, p, t),
              lambda p, t: _accel._rust.probe_ifield_mul_consumer(view, p, t),
              calls, "ifield_mul_consumer")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_ifield_mul_consumer_edges():
    hit = [ins(b"\xb8\x06\x00"), ins(b"\xf7\xa5\x10\x00")]
    tiny = hit + [ins(b"\xb8\x00\x00"), ins(b"\xf7\x65\x10"),
                  ins(b"\x90")]
    view = view_of(tiny)
    assert disasm._ifield_mul_consumer(tiny, 0, 5) == (6, 16, 2)
    calls = [(pos, 5) for pos in range(0, 6)]
    check(lambda p, t: disasm._ifield_mul_consumer(tiny, p, t),
          lambda p, t: _accel._rust.probe_ifield_mul_consumer(view, p, t),
          calls, "ifield_mul_consumer edges")
    with pytest.raises(ValueError):
        disasm._ifield_mul_consumer(tiny, -1, 5)
    with pytest.raises(BaseException):
        _accel._rust.probe_ifield_mul_consumer(view, -1, 5)


@NEEDS_S1A
def test_block_abs_ptr_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._block_abs_ptr(insns, p),
              lambda p: _accel._rust.probe_block_abs_ptr(view, p),
              calls, "block_abs_ptr")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_block_abs_ptr_edges():
    hit = [ins(b"\xbf\x34\x01"), ins(b"\xb8\x00\x20"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    view = view_of(hit)
    assert disasm._block_abs_ptr(hit, 0) == (0x2000, 0x134, 4)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm._block_abs_ptr(hit, p),
          lambda p: _accel._rust.probe_block_abs_ptr(view, p),
          calls, "block_abs_ptr edges")
    with pytest.raises(ValueError):
        disasm._block_abs_ptr(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_block_abs_ptr(view, -1)


@NEEDS_S1A
def test_leaf_prec_battery():
    from tpdecomp.unit_reconstruct import _leaf_prec
    rs = _accel._rust.leaf_prec
    cases = ["X", "20 * X", "G[i - 200]", "(a+b)*c", "a*(b+c)",
             "((x))", ")(", "", "*", "a/b/c", "a + b",
             "f(G[2 * i])", "20 * X + Y"]
    for text in cases:
        assert rs(text) == _leaf_prec(text), text


@NEEDS_S1A
def test_walk_stop_edges():
    tiny = [ins(b"\x90"), ins(b"\x90\x90"), ins(b"\x40")]
    view = view_of(tiny)
    calls = []
    for pos in (-2, -1, 0, 1, 2, 3, 4):
        for bytelen in (0, 1, 2, 3, 4, 5):
            calls.append((pos, bytelen))
    check(lambda p, b: _unit_mod._walk_stop(tiny, p, b),
          lambda p, b: _accel._rust.walk_stop(view, p, b),
          calls, "walk_stop edges")


@NEEDS_S1A
def test_far_slot_ptr_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.far_slot_ptr_load(insns, p),
              lambda p: _accel._rust.probe_far_slot_ptr_load(view, p),
              calls, "far_slot_ptr_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_far_slot_ptr_load_edges():
    tiny = [ins(b"\xc4\x7e\xf0", mnemonic="les"),
            ins(b"\xc4\xbe\x00\xf0", mnemonic="les"),
            ins(b"\xc4\x7e\xf0", mnemonic="mov"),
            ins(b"\xc4\x7e\xf0\x00", mnemonic="les")]
    view = view_of(tiny)
    assert disasm.far_slot_ptr_load(tiny, 0) == (0xF0, 3)
    assert disasm.far_slot_ptr_load(tiny, 1) == (0xF000, 4)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm.far_slot_ptr_load(tiny, p),
          lambda p: _accel._rust.probe_far_slot_ptr_load(view, p),
          calls, "far_slot_ptr_load edges")


@NEEDS_S1A
def test_wordsub_text_battery():
    from tpdecomp.reconstruct import _wordsub_text
    rs = _accel._rust.wordsub_text
    names = {1: ("G", "word"), 2: ("B", "byte"),
             3: ("S", "shortint"), 4: ("I", "integer")}
    assert rs((1, 2, True, 5, True, 9), names) == \
        _wordsub_text((1, 2, True, 5, True, 9), names)
    assert rs((1, 3, False, 5, False, 9), names) == \
        _wordsub_text((1, 3, False, 5, False, 9), names)
    for site in ((1, 4, True, 5, True, 9),
                 (9, 2, True, 5, True, 9),
                 (1, 9, True, 5, True, 9)):
        assert rs(site, names) is None
        assert _wordsub_text(site, names) is None


@NEEDS_S1A
def test_shortenable_jump_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.shortenable_jump(insns[p]),
              lambda p: _accel._rust.probe_shortenable_jump(view, p),
              calls, "shortenable_jump")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_shortenable_jump_edges():
    base = 0x1000
    tiny = [
        ins(b"\xe9\x00\x01", mnemonic="jmp", addr=base,
            branch_target=base + 3 + 0x100),
        ins(b"\xe9\x00\x01", mnemonic="jmp", addr=base,
            branch_target=base + 3 + 0x7F),
        ins(b"\x0f\x84\x00\x01", mnemonic="je", addr=base,
            branch_target=base + 4 + 0x100),
        ins(b"\x0f\x8f\x00\x01", mnemonic="jg", addr=base,
            branch_target=base + 4 - 0x100),
        ins(b"\xe9\x00\x01", mnemonic="jmp", addr=base,
            branch_target=None),
        ins(b"\xeb\x10", mnemonic="jmp", addr=base,
            branch_target=base + 2 + 0x10),
        ins(b"\x0f\x90\x00\x01", mnemonic="seto", addr=base,
            branch_target=base + 4 + 0x100),
    ]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        assert _accel._rust.probe_shortenable_jump(view, pos) == \
            disasm.shortenable_jump(tiny[pos]), pos


@NEEDS_S1A
def test_long_wordside_leaf_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_wordside_leaf(insns, p),
              lambda p: _accel._rust.long_wordside_leaf(view, p),
              calls, "long_wordside_leaf")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_wordside_leaf_edges():
    hit = [ins(b"\xa1\x34\x12"), ins(b"\x31\xd2", mnemonic="xor")]
    view = view_of(hit)
    assert disasm._long_wordside_leaf(hit, 0) == (0x1234, 5)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._long_wordside_leaf(hit, p),
          lambda p: _accel._rust.long_wordside_leaf(view, p),
          calls, "long_wordside_leaf edges")


@NEEDS_S1A
def test_byte_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: _unit_mod._byte_load(insns[p]),
              lambda p: _accel._rust.byte_load(view, p),
              calls, "byte_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_load_edges():
    tiny = [ins(b"\xa0\x34\x12"), ins(b"\x8a\x06\x34\x12"),
            ins(b"\x8a\x46\xf0"), ins(b"\x8a\x46\x10"),
            ins(b"\x8a\x86\x00\xf0"), ins(b"\x8a\x86\x10\x00"),
            ins(b"\x8a\x1e\x34\x12"), ins(b"\x8a\x46\xf0\x00")]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        assert same_shape(_unit_mod._byte_load(tiny[pos]),
                          _accel._rust.byte_load(view, pos)), pos


@NEEDS_S1A
def test_long_fold_side_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_fold_side(insns, p),
              lambda p: _accel._rust.probe_long_fold_side(view, p),
              calls, "long_fold_side")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_fold_side_edges():
    tiny = [ins(b"\x03\x06\x34\x12"), ins(b"\x2b\x06\x34\x12"),
            ins(b"\x03\x46\x34\x12"), ins(b"\x03\x06\x34"),
            ins(b"\x13\x06\x34\x12")]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        assert same_shape(disasm._long_fold_side(tiny, pos),
                          _accel._rust.probe_long_fold_side(view, pos),
                          ), pos


@NEEDS_S1A
def test_width_at_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._width_at(insns, p, t),
              lambda p, t: _accel._rust.width_at(view, p, t),
              calls, "width_at")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_width_at_edges():
    zero = [ins(b"\x31\xc0", mnemonic="xor"),
            ins(b"\x50", mnemonic="push")]
    wide = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push")]
    tiny = zero + wide
    view = view_of(tiny)
    assert disasm._width_at(tiny, 0, 4) == (0, 2)
    assert disasm._width_at(tiny, 2, 4) == (10, 4)
    calls = [(pos, 4) for pos in range(-1, 5)] + [(0, 1)]
    check(lambda p, t: disasm._width_at(tiny, p, t),
          lambda p, t: _accel._rust.width_at(view, p, t),
          calls, "width_at edges")


@NEEDS_S1A
def test_byteexpr_text_battery():
    from tpdecomp.reconstruct import _byteexpr_text
    rs = _accel._rust.byteexpr_text
    names = {1: ("B", "byte"), 2: ("I", "integer"),
             3: ("W", "word")}
    assert rs((1, 3, 2, "+", 1, 9), names) == \
        _byteexpr_text((1, 3, 2, "+", 1, 9), names)
    assert rs((1, None, 2, "-", 5, 9), names) == \
        _byteexpr_text((1, None, 2, "-", 5, 9), names)
    for site in ((1, 3, 3, "+", 1, 9),
                 (9, 3, 2, "+", 1, 9),
                 (1, 3, 9, "+", 1, 9)):
        assert rs(site, names) is None
        assert _byteexpr_text(site, names) is None


@NEEDS_S1A
def test_record_slot_vote_battery():
    from tpdecomp.unit_reconstruct import _record_slot_vote
    rs = _accel._rust.record_slot_vote
    slot = (4, 2, True, "Word", None, False, False)
    variables = {8: ("G", "integer"), 9: ("H", "word")}

    def run(prov):
        before = [tuple(v) for v in prov]
        got = list(rs([tuple(v) for v in prov], dict(variables),
                      (1, 2), slot))
        _record_slot_vote(prov, dict(variables), (1, 2),
                          _slot_of(slot))
        assert got == prov, (before, got, prov)

    run([("var", 8, "word")])
    run([("var", 9, "word")])
    run([("var", 99, "word")])
    run([("var", 8, "byte")])
    run([("slot", 1, 2, 4, "Integer", 8)])
    run([("var", 8, "word", "extra")])
    run([("var", True, "word")])
    other = (4, 2, False, "Word", None, False, False)
    assert list(rs([("var", 8, "word")], dict(variables),
                   (1, 2), other)) == [("var", 8, "word")]


def _slot_of(tup):
    from tpdecomp.reconstruct import ParamSlot
    return ParamSlot(offset=tup[0], size=tup[1], is_var=tup[2],
                     typename=tup[3], capacity=tup[4],
                     is_link=tup[5], is_result=tup[6])


@NEEDS_S1A
def test_arith_operand_battery(native_alignment):
    cases = [
        (b"\x03\x06\x34\x12", "add"),
        (b"\x2b\x06\x34\x12", "sub"),
        (b"\x83\xc0\x05", "add"),
        (b"\x83\xc0\xff", "add"),
        (b"\x83\xe8\x05", "sub"),
        (b"\x05\x34\x12", "add"),
        (b"\x05\x80\xff", "add"),
        (b"\x05\x7f\xff", "add"),
        (b"\x2d\x34\x12", "sub"),
        (b"\x03\x06\x34\x12", "sub"),
        (b"\x83\xc0\x05", "sub"),
        (b"\x90", "add"),
        (b"", "sub"),
    ]
    for raw, op in cases:
        assert same_shape(disasm._arith_operand_py(bytes(raw), op),
                          _accel._rust.arith_operand(bytes(raw), op),
                          ), (raw, op)
    raw, op = b"\x90", "xor"
    with pytest.raises(KeyError) as reference:
        disasm._arith_operand_py(raw, op)
    with pytest.raises(KeyError) as bridge:
        _accel._rust.arith_operand(raw, op)
    assert reference.value.args == bridge.value.args == (op,)
    if native_alignment is not None:
        native_alignment(None, "s1b_help::native_render_helpers::arith_operand_battery",
                         (list(raw), op, "unknown_arithmetic_op"))


@NEEDS_S1A
def test_const_word_push_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._const_word_push(insns, p),
              lambda p: _accel._rust.probe_const_word_push(view, p),
              calls, "const_word_push")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_const_word_push_edges():
    tiny = [ins(b"\x6a\x05", mnemonic="push"),
            ins(b"\x6a\xff", mnemonic="push"),
            ins(b"\x68\x34\x12", mnemonic="push"),
            ins(b"\xb8\x34\x12"),
            ins(b"\x50", mnemonic="push")]
    view = view_of(tiny)
    assert disasm._const_word_push(tiny, 0) == (5, 1)
    assert disasm._const_word_push(tiny, 1) == (0xFFFF, 1)
    assert disasm._const_word_push(tiny, 2) == (0x1234, 1)
    assert disasm._const_word_push(tiny, 3) == (0x1234, 2)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm._const_word_push(tiny, p),
          lambda p: _accel._rust.probe_const_word_push(view, p),
          calls, "const_word_push edges")


@NEEDS_S1A
def test_fill_value_word_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._fill_value_word(insns, p),
              lambda p: _accel._rust.probe_fill_value_word(view, p),
              calls, "fill_value_word")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_fill_value_word_edges():
    tiny = [ins(b"\x6a\x07", mnemonic="push"),
            ins(b"\xb0\x07"),
            ins(b"\x50", mnemonic="push"),
            ins(b"\xb0\x07\x00")]
    view = view_of(tiny)
    assert disasm._fill_value_word(tiny, 0) == (7, 1)
    assert disasm._fill_value_word(tiny, 1) == (7, 3)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm._fill_value_word(tiny, p),
          lambda p: _accel._rust.probe_fill_value_word(view, p),
          calls, "fill_value_word edges")


@NEEDS_S1A
def test_long_constside_leaf_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_constside_leaf(insns, p),
              lambda p: _accel._rust.long_constside_leaf(view, p),
              calls, "long_constside_leaf")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_constside_leaf_edges():
    pos_hit = [ins(b"\xb8\x34\x12"),
               ins(b"\x31\xd2", mnemonic="xor")]
    neg_hit = [ins(b"\xb8\x00\x80"), ins(b"\xba\xff\xff")]
    tiny = pos_hit + neg_hit + [ins(b"\x90")]
    view = view_of(tiny)
    assert disasm._long_constside_leaf(tiny, 0) == (0x1234, 5)
    assert disasm._long_constside_leaf(tiny, 2) == (0x8000, 6)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm._long_constside_leaf(tiny, p),
          lambda p: _accel._rust.long_constside_leaf(view, p),
          calls, "long_constside_leaf edges")


@NEEDS_S1A
def test_pas_string_parts_battery():
    from tpdecomp.reconstruct import _pas_string_parts
    rs = _accel._rust.pas_string_parts
    cases = [b"", b"abc", b"a'b", b"\x01\x02", b"a\x01b",
             b"\xff\xfe", b"hi\x00there", bytes(range(256)),
             b"a" * 100]
    for text in cases:
        assert rs(bytes(text)) == _pas_string_parts(bytes(text)), \
            text[:20]


@NEEDS_S1A
def test_string_chain_levels_battery(native_alignment):
    from tpdecomp.unit_reconstruct import _string_chain_levels
    rs = _accel._rust.string_chain_levels
    cases = [
        [],
        [(("src", "lit", 5),)],
        [(("copyfn", 1, 2, 3),)],
        [(("call", 1),), (("src", "lit", 5),)],
        [(("src", "lit", 5),), (("call", 1),)],
        [(("char", 1),), (("copyfn", 1),)],
        [(("threaded", 1),)],
        [(("tcopyfn", 1),)],
        ["call"],
        [""],
        [0],
    ]
    for parts in cases:
        assert rs([p for p in parts]) == \
            _string_chain_levels([p for p in parts]), parts
    failures = [
        ([(), ()], IndexError, "empty subscript", "empty_subscript"),
        ([0, 1], TypeError, "unsubscriptable", "unsubscriptable"),
    ]
    for parts, python_error, message, _failure in failures:
        with pytest.raises(python_error):
            _string_chain_levels(parts)
        with pytest.raises(BaseException, match=message) as bridge:
            rs(parts)
        assert type(bridge.value).__name__ == "PanicException"
    if native_alignment is not None:
        from live_s1b_parity import encode

        native_alignment(None, "s1b_help::native_render_helpers::string_chain_levels_battery",
                         [(encode(parts), failure) for parts, _, _, failure in failures])


@NEEDS_S1A
def test_frame_temp_bytes_battery():
    from tpdecomp.reconstruct import ParamSlot, frame_temp_bytes
    rs = _accel._rust.frame_temp_bytes

    def slot(**kw):
        args = dict(offset=0, size=2, is_var=False,
                    typename="string", capacity=None,
                    is_link=False, is_result=False)
        args.update(kw)
        return ParamSlot(**args)

    cases = [
        [],
        [slot()],
        [slot(capacity=20)],
        [slot(capacity=12)],
        [slot(capacity=8)],
        [slot(), slot(capacity=20)],
        [slot(is_var=True)],
        [slot(typename="Word")],
        [slot(is_link=True)],
        [slot(is_result=True)],
        [slot(capacity=0)],
        [slot(capacity=1)],
    ]
    for slots in cases:
        assert rs(list(slots)) == frame_temp_bytes(list(slots))


@NEEDS_S1A
def test_len_cond_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.len_cond(insns, p),
              lambda p: _accel._rust.len_cond(view, p),
              calls, "len_cond")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_len_cond_edges():
    hit = [ins(b"\x80\x3e\x44\x01\x0a", mnemonic="cmp"),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    view = view_of(hit)
    assert disasm.len_cond(hit, 0) == (
        "len", 0x144, 10, True, 0, "jne", 0x50, 7)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.len_cond(hit, p),
          lambda p: _accel._rust.len_cond(view, p),
          calls, "len_cond edges")
    bad_jcc = [ins(b"\x80\x3e\x44\x01\x0a", mnemonic="cmp"),
               ins(b"\x70\x10", mnemonic="jo", branch_target=0x50)]
    assert disasm.len_cond(bad_jcc, 0) is None
    assert _accel._rust.len_cond(view_of(bad_jcc), 0) is None


@NEEDS_S1A
def test_arith_guard_text_battery():
    from tpdecomp.reconstruct import _arith_guard_text
    rs = _accel._rust.arith_guard_text
    names = {1: ("B", "byte"), 2: ("W", "word"),
             3: ("S", "shortint"), 4: ("I", "integer")}
    got = ("add", 1, 5, 2, "jne", 0, 9)
    assert rs(got, "true", names, "") == \
        _arith_guard_text(got, "true", names, "")
    assert rs(got, "false", names, "THOST.") == \
        _arith_guard_text(got, "false", names, "THOST.")
    got2 = ("sub", 3, 5, 4, "jl", 0, 9)
    assert rs(got2, "true", names, "") == \
        _arith_guard_text(got2, "true", names, "")
    for jcc in ("je", "jne", "jl", "jle", "jg", "jge", "jb",
                "jbe", "ja", "jae", "jo", "jmp"):
        gotn = ("add", 1, 5, 2, jcc, 0, 9)
        assert rs(gotn, "true", names, "") == \
            _arith_guard_text(gotn, "true", names, ""), jcc
        assert rs(gotn, "false", names, "") == \
            _arith_guard_text(gotn, "false", names, ""), jcc
    for bad in ((("add", 9, 5, 2, "jne", 0, 9), "true", names, ""),
                (("add", 1, 5, 9, "jne", 0, 9), "true", names, ""),
                (("add", 1, 5, 2, "jo", 0, 9), "true", names, ""),
                (("add", 2, 5, 1, "jne", 0, 9), "true", names, "")):
        assert rs(*bad) is None
        assert _arith_guard_text(*bad) is None


@NEEDS_S1A
def test_layout_lo_battery(native_alignment):
    from tpdecomp.unit_reconstruct import RecordLayout, _layout_lo
    rs = _accel._rust.layout_lo
    layouts = (RecordLayout(10, 4, (), 1), RecordLayout(10, 4, (), 0), (10, 4, ()))
    expected = [_layout_lo(layout) for layout in layouts]
    assert [rs(layout) for layout in layouts] == expected == [1, 0, 0]
    if native_alignment is not None:
        native_alignment(None, "s1b_help::native_render_helpers::layout_lo_battery",
                         [(getattr(layout, "lo", None), want)
                          for layout, want in zip(layouts, expected)])


@NEEDS_S1A
def test_move_count_word_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._move_count_word(insns, p),
              lambda p: _accel._rust.probe_move_count_word(view, p),
              calls, "move_count_word")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_move_count_word_edges():
    tiny = [ins(b"\x6a\x05", mnemonic="push"),
            ins(b"\x68\x34\x12", mnemonic="push"),
            ins(b"\xb8\x34\x12"),
            ins(b"\x50", mnemonic="push"),
            ins(b"\x6a\x05\x00", mnemonic="push")]
    view = view_of(tiny)
    assert disasm._move_count_word(tiny, 0) == (5, 1)
    assert disasm._move_count_word(tiny, 1) == (0x1234, 2)
    assert disasm._move_count_word(tiny, 2) == (0x1234, 4)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm._move_count_word(tiny, p),
          lambda p: _accel._rust.probe_move_count_word(view, p),
          calls, "move_count_word edges")


@NEEDS_S1A
def test_result_temp_bytes_battery():
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import _result_temp_bytes
    rs = _accel._rust.result_temp_bytes

    def slot(**kw):
        args = dict(offset=0, size=2, is_var=False,
                    typename="string", capacity=None,
                    is_link=False, is_result=False)
        args.update(kw)
        return ParamSlot(**args)

    cases = [
        ("Word", []),
        ("Boolean", []),
        (None, []),
        ("Integer", []),
        ("Boolean", [slot()]),
        ("Boolean", [slot(capacity=8)]),
        ("Boolean", [slot(), slot()]),
        ("Boolean", [slot(capacity=20)]),
        ("Boolean", [slot(capacity=8), slot()]),
        ("Boolean", [slot(is_var=True)]),
        ("Boolean", [slot(typename="Word")]),
        ("Word", [slot()]),
    ]
    for funct, slots in cases:
        assert rs(funct, list(slots)) == \
            _result_temp_bytes(funct, list(slots)), (funct, slots)


@NEEDS_S1A
def test_byte_add_word_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.byte_add_word(insns, p),
              lambda p: _accel._rust.probe_byte_add_word(view, p),
              calls, "byte_add_word")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_add_word_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x03\x06\x44\x02", mnemonic="add"),
           ins(b"\xa3\x54\x03")]
    view = view_of(hit)
    assert disasm.byte_add_word(hit, 0) == (0x354, 0x244, 0x134, 11)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.byte_add_word(hit, p),
          lambda p: _accel._rust.probe_byte_add_word(view, p),
          calls, "byte_add_word edges")
    with pytest.raises(ValueError):
        disasm.byte_add_word(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_byte_add_word(view, -1)


@NEEDS_S1A
def test_frame_byte_const_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.frame_byte_const(insns[p]),
              lambda p: _accel._rust.probe_frame_byte_const(view, p),
              calls, "frame_byte_const")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_frame_byte_const_edges():
    tiny = [ins(b"\xc6\x46\xf0\x07"), ins(b"\xc6\x86\x00\xf0\x07"),
            ins(b"\xc6\x46\x10\x07"), ins(b"\xc6\x4e\xf0\x07"),
            ins(b"\xc6\x06\x34\x12\x07"), ins(b"\xc6"),
            ins(b""), ins(b"\xc6\x46\xf0\x07", reloc=True)]
    view = view_of(tiny)
    assert disasm.frame_byte_const(tiny[0]) == (16, 7, 4)
    assert disasm.frame_byte_const(tiny[1]) == (4096, 7, 5)
    for pos in range(len(tiny)):
        assert same_shape(disasm.frame_byte_const(tiny[pos]),
                          _accel._rust.probe_frame_byte_const(view, pos),
                          ), pos


@NEEDS_S1A
def test_randomize_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("randomize", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.randomize_call(insns, p, maps),
              lambda p: _accel._rust.probe_randomize_call(view, p, maps),
              calls, "randomize_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_randomize_call_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200), reloc=True)
    maps = {0x200: HelperShape("randomize", 0, False, "")}
    tiny = [lcall, ins(b"\x90")]
    view = view_of(tiny)
    assert disasm.randomize_call(tiny, 0, maps) == 5
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm.randomize_call(tiny, p, maps),
          lambda p: _accel._rust.probe_randomize_call(view, p, maps),
          calls, "randomize_call edges")
    wrong = {0x200: HelperShape("str_insert", 10, False, "")}
    assert disasm.randomize_call(tiny, 0, wrong) is None
    assert _accel._rust.probe_randomize_call(view, 0, wrong) is None


@NEEDS_S1A
def test_word_zero_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_zero_assign(insns, p),
              lambda p: _accel._rust.word_zero_assign(view, p),
              calls, "word_zero_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_zero_assign_edges():
    hit = [ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\xa3\x34\x12")]
    view = view_of(hit)
    assert disasm.word_zero_assign(hit, 0) == (0x1234, 5)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.word_zero_assign(hit, p),
          lambda p: _accel._rust.word_zero_assign(view, p),
          calls, "word_zero_assign edges")


@NEEDS_S1A
def test_block_mem_ptr_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._block_mem_ptr(insns, p),
              lambda p: _accel._rust.probe_block_mem_ptr(view, p),
              calls, "block_mem_ptr")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_block_mem_ptr_edges():
    hit = [ins(b"\xb8\x00\x20"), ins(b"\x50", mnemonic="push"),
           ins(b"\xbf\x34\x01"), ins(b"\x07", mnemonic="pop"),
           ins(b"\x06", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    view = view_of(hit)
    assert disasm._block_mem_ptr(hit, 0) == (0x2000, 0x134, 6)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm._block_mem_ptr(hit, p),
          lambda p: _accel._rust.probe_block_mem_ptr(view, p),
          calls, "block_mem_ptr edges")
    with pytest.raises(ValueError):
        disasm._block_mem_ptr(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_block_mem_ptr(view, -1)


@NEEDS_S1A
def test_reg_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: _unit_mod._reg_load(insns[p]),
              lambda p: _accel._rust.reg_load(view, p),
              calls, "reg_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_reg_load_edges():
    tiny = [ins(b"\xa1\x34\x12"), ins(b"\xb8\x34\x12"),
            ins(b"\xbf\x34\x12"), ins(b"\x8b\x86\x00\xf0"),
            ins(b"\x8b\x46\xf0"), ins(b"\x8b\x3e\x34\x12"),
            ins(b"\x8b\x86\x00\xf0\x00")]
    view = view_of(tiny)
    for pos in range(len(tiny)):
        assert same_shape(_unit_mod._reg_load(tiny[pos]),
                          _accel._rust.reg_load(view, pos)), pos


@NEEDS_S1A
def test_byte_copy_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.byte_copy(insns, p),
              lambda p: _accel._rust.probe_byte_copy(view, p),
              calls, "byte_copy")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_copy_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\xa2\x54\x02")]
    view = view_of(hit)
    assert disasm.byte_copy(hit, 0) == (0x254, 0x134, 6)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.byte_copy(hit, p),
          lambda p: _accel._rust.probe_byte_copy(view, p),
          calls, "byte_copy edges")


@NEEDS_S1A
def test_fold_call_battery(native_alignment):
    from tpdecomp.unit_reconstruct import _fold_call
    rs = _accel._rust.fold_call
    cases = [
        ("F(", ["a", "bb"], ");", ",", 100, 127),
        ("F(", [], ");", ",", 100, 127),
        ("F(", [], ");", ",", 100, 0),
        ("F(", ["a" * 200], ");", ",", 100, 127),
        ("W(", ["x", "y", "z"], ");", ",", 10, 10),
        ("W(", ["x", "y", "z"], ");", ",", 10, 100),
        ("", [""], "", "", 100, 127),
        ("F(", ["éè"], ");", ",", 100, 127),
        ("F(", ["éè"], ");", ",", 100, 6),
    ]
    for opener, items, closer, trail, limit, cap in cases:
        assert rs(opener, list(items), closer, trail, limit,
                  cap) == _fold_call(opener, list(items), closer,
                                      trail, limit, cap), items
    default_items = [
        ["a"],
        ["a" * 60, "b" * 61],             # Exactly 127 characters.
        ["a" * 60, "c" * 62],             # One over the single-line cap.
        ["x" * 48, "y" * 47, "z" * 30],   # First folded line fits at 100.
        ["x" * 48, "y" * 48, "z" * 30],   # That prefix is one over the fold limit.
    ]
    defaults = [("F(", items, _fold_call("F(", items)) for items in default_items]
    for opener, items, expected in defaults:
        assert rs(opener, items) == expected
    if native_alignment is not None:
        native_alignment(None, "s1b_help::native_render_helpers::fold_call_battery", defaults)


@NEEDS_S1A
def test_self_op_cell_battery():
    cases = [b"\xa0\x34\x12", b"\xa1\x34\x12", b"\xa2\x34\x12",
             b"\xa3\x34\x12", b"\xa0\x34", b"\x8a\x46\xf0",
             b"\x8a\x86\x00\xf0", b"\x8a\x46\x10",
             b"\x8a\x4e\xf0", b"\x8a\x06\x34\x12", b"\x90",
             b"", b"\xa0"]
    for raw in cases:
        assert same_shape(disasm._self_op_cell_py(bytes(raw)),
                          _accel._rust.self_op_cell(bytes(raw)),
                          ), raw
    for path in GAMES:
        for insn in image_of(path)[::97]:
            assert same_shape(disasm._self_op_cell_py(insn.raw),
                              _accel._rust.self_op_cell(insn.raw))


@NEEDS_S1A
def test_frame_word_const_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.frame_word_const_py(insns[p]),
              lambda p: _accel._rust.probe_frame_word_const(view, p),
              calls, "frame_word_const")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_frame_word_const_edges():
    tiny = [ins(b"\xc7\x46\xf0\x34\x12"),
            ins(b"\xc7\x86\x00\xf0\x34\x12"),
            ins(b"\xc7\x46\x10\x34\x12"),
            ins(b"\xc7\x4e\xf0\x34\x12"),
            ins(b"\xc7\x06\x34\x12\x07\x00"),
            ins(b"\xc7"), ins(b"")]
    view = view_of(tiny)
    assert disasm.frame_word_const(tiny[0]) == (16, 0x1234, 5)
    assert disasm.frame_word_const(tiny[1]) == (4096, 0x1234, 6)
    for pos in range(len(tiny)):
        assert same_shape(disasm.frame_word_const_py(tiny[pos]),
                          _accel._rust.probe_frame_word_const(view, pos),
                          ), pos


@NEEDS_S1A
def test_real_const_triple_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._real_const_triple_py(insns, p),
              lambda p: _accel._rust.probe_real_const_triple(view, p),
              calls, "real_const_triple")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_real_const_triple_edges():
    hit = [ins(b"\xb9\x34\x12"), ins(b"\x31\xf6"),
           ins(b"\xbf\x78\x56")]
    view = view_of(hit)
    assert disasm._real_const_triple(hit, 0) == (
        b"\x34\x12\x00\x00\x78\x56", 3)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._real_const_triple_py(hit, p),
          lambda p: _accel._rust.probe_real_const_triple(view, p),
          calls, "real_const_triple edges")


@NEEDS_S1A
def test_bytefed_cond_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.bytefed_cond(insns, p),
              lambda p: _accel._rust.bytefed_cond(view, p),
              calls, "bytefed_cond")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_bytefed_cond_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x3b\x06\x44\x02", mnemonic="cmp"),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    view = view_of(hit)
    assert disasm.bytefed_cond(hit, 0) == (
        "breg", 0x134, 0x244, False, 0, "jne", 0x50, 10)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.bytefed_cond(hit, p),
          lambda p: _accel._rust.bytefed_cond(view, p),
          calls, "bytefed_cond edges")
    with pytest.raises(ValueError):
        disasm.bytefed_cond(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.bytefed_cond(view, -1)


@NEEDS_S1A
def test_word_copy_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_copy(insns, p),
              lambda p: _accel._rust.probe_word_copy(view, p),
              calls, "word_copy")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_copy_edges():
    hit = [ins(b"\xa1\x34\x01"), ins(b"\xa3\x54\x02")]
    view = view_of(hit)
    assert disasm.word_copy(hit, 0) == (0x254, 0x134, 6)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.word_copy(hit, p),
          lambda p: _accel._rust.probe_word_copy(view, p),
          calls, "word_copy edges")


@NEEDS_S1A
def test_case_test_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._case_test(insns, p),
              lambda p: _accel._rust.case_test(view, p),
              calls, "case_test")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_case_test_edges():
    imm16 = [ins(b"\x3d\x34\x12", mnemonic="cmp"),
             ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    imm8 = [ins(b"\x83\xf8\xff", mnemonic="cmp"),
            ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    char = [ins(b"\x3c\x41", mnemonic="cmp", addr=0x100),
            ins(b"\x75\x10", mnemonic="jne", branch_target=0x50,
                addr=0x102)]
    for tiny, want in ((imm16, (0x1234, False, 2, 2, 0x50)),
                       (imm8, (-1, False, 2, 2, 0x50)),
                       (char, (0x41, True, 2, 0x104, 0x50))):
        view = view_of(tiny)
        assert disasm._case_test(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm._case_test(tiny, p),
              lambda p: _accel._rust.case_test(view, p),
              calls, "case_test edges")


@NEEDS_S1A
def test_string_ptr_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.string_ptr_arm(insns, p),
              lambda p: _accel._rust.probe_string_ptr_arm(view, p),
              calls, "string_ptr_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_string_ptr_arm_edges():
    cs = [ins(b"\xbf\x34\x01"),
          ins(b"\x0e", mnemonic="push"),
          ins(b"\x57", mnemonic="push")]
    ds = [ins(b"\xbf\x34\x01"),
          ins(b"\x1e", mnemonic="push"),
          ins(b"\x57", mnemonic="push")]
    ss = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
          ins(b"\x16", mnemonic="push"),
          ins(b"\x57", mnemonic="push")]
    for tiny, want in ((cs, ("cs", 0x134, 3)),
                       (ds, ("ds", 0x134, 3)),
                       (ss, ("ss", 16, 3))):
        view = view_of(tiny)
        assert disasm.string_ptr_arm(tiny, 0) == want
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.string_ptr_arm(tiny, p),
              lambda p: _accel._rust.probe_string_ptr_arm(view, p),
              calls, "string_ptr_arm edges")
    with pytest.raises(ValueError):
        disasm.string_ptr_arm(cs, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_string_ptr_arm(view_of(cs), -1)


@NEEDS_S1A
def test_les_ptr_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.les_ptr_load(insns, p),
              lambda p: _accel._rust.probe_les_ptr_load(view, p),
              calls, "les_ptr_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_les_ptr_load_edges():
    plain = [ins(b"\xc4\x3e\x34\x01", mnemonic="les")]
    indexed = [ins(b"\xc4\xbd\x34\x01", mnemonic="les"),
               ins(b"\x81\xc7\x10\x00", mnemonic="add")]
    for tiny, want in ((plain, (0x134, 0, False, 4)),
                       (indexed, (0x134, 16, True, 8))):
        view = view_of(tiny)
        assert disasm.les_ptr_load(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.les_ptr_load(tiny, p),
              lambda p: _accel._rust.probe_les_ptr_load(view, p),
              calls, "les_ptr_load edges")


@NEEDS_S1A
def test_long_paramside_leaf_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_paramside_leaf(insns, p),
              lambda p: _accel._rust.probe_long_paramside_leaf(view, p),
              calls, "long_paramside_leaf")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_paramside_leaf_edges():
    bare = [ins(b"\x8b\x46\x10"), ins(b"\x99", mnemonic="cdq")]
    adj = [ins(b"\x8b\x46\x10"), ins(b"\x2d\x05\x00", mnemonic="sub"),
           ins(b"\x99", mnemonic="cdq")]
    for tiny, want in ((bare, (16, "", 0, 4)),
                       (adj, (16, "-", 5, 7))):
        view = view_of(tiny)
        assert disasm._long_paramside_leaf(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm._long_paramside_leaf(tiny, p),
              lambda p: _accel._rust.probe_long_paramside_leaf(view, p),
              calls, "long_paramside_leaf edges")


@NEEDS_S1A
def test_widened_minteger_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._widened_minteger(insns, p),
              lambda p: _accel._rust.probe_widened_minteger(view, p),
              calls, "widened_minteger")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_widened_minteger_edges():
    bare = [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cdq")]
    adj = [ins(b"\xa1\x34\x01"),
           ins(b"\x05\x05\x00", mnemonic="add"),
           ins(b"\x99", mnemonic="cdq")]
    for tiny, want in ((bare, (0x134, "", 0, 4)),
                       (adj, (0x134, "+", 5, 7))):
        view = view_of(tiny)
        assert disasm._widened_minteger(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm._widened_minteger(tiny, p),
              lambda p: _accel._rust.probe_widened_minteger(view, p),
              calls, "widened_minteger edges")


@NEEDS_S1A
def test_and_head_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._and_head(insns, p),
              lambda p: _accel._rust.and_head(view, p),
              calls, "and_head")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_and_head_edges():
    hit = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
           ins(b"\x75\x06", mnemonic="jne", branch_target=0x103),
           ins(b"\xe9\x00\x10", mnemonic="jmp", branch_target=0x200,
               addr=0x100)]
    view = view_of(hit)
    assert disasm._and_head(hit, 0) == (
        ("mem", 0x144, 10, True, 1, "jne", 0x103, 10), 0x103, 0x200)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm._and_head(hit, p),
          lambda p: _accel._rust.and_head(view, p),
          calls, "and_head edges")
    with pytest.raises(ValueError):
        disasm._and_head(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.and_head(view, -1)


@NEEDS_S1A
def test_expr_text_battery():
    from tpdecomp.reconstruct import _expr_text
    rs = _accel._rust.expr_text
    names = {1: ("G", "word"), 2: ("A", "word"), 3: ("B", "word"),
             4: ("I", "integer"), 5: ("J", "integer")}
    cases = [
        ((1, ("imm", 5), [], 9),),
        ((1, ("mem", 2), [("mul", 3)], 9),),
        ((4, ("imm", 5), [("add", 3)], 9),),
        ((4, ("imm", 0x8000), [], 9),),
        ((1, ("mem", 2), [("shl2", 0), ("shl", 3)], 12),),
        ((1, ("mem", 9), [], 9),),
        ((9, ("imm", 5), [], 9),),
        ((4, ("mem", 5), [("sub", 0x9000)], 9),),
    ]
    for (site,) in cases:
        assert rs(site, dict(names)) == \
            _expr_text(site, dict(names)), site


@NEEDS_S1A
def test_widen_operand_battery():
    cases = [
        (b"\xa0\x34\x12", True, False),
        (b"\xa1\x34\x12", True, True),
        (b"\xa3\x34\x12", False, False),
        (b"\x8a\x46\xf0", True, False),
        (b"\x8a\x86\x00\x10", True, False),
        (b"\x8b\x46\xf0", True, True),
        (b"\x89\x86\x00\x10", False, False),
        (b"\x8a\x46\x00", True, False),
        (b"\x8a\x46", True, False),
        (b"\x90", True, False),
        (b"", False, True),
    ]
    for raw, is_load, word_load in cases:
        assert same_shape(
            _unit_mod._widen_operand(bytes(raw), is_load, word_load),
            _accel._rust.widen_operand(bytes(raw), is_load, word_load),
            ), (raw, is_load, word_load)


@NEEDS_S1A
def test_byte_self_arith_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.byte_self_arith(insns, p),
              lambda p: _accel._rust.probe_byte_self_arith(view, p),
              calls, "byte_self_arith")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_self_arith_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x2d\x05\x00", mnemonic="sub"),
           ins(b"\xa2\x34\x01")]
    view = view_of(hit)
    assert disasm.byte_self_arith(hit, 0) == (0x134, "-", 5, 10)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.byte_self_arith(hit, p),
          lambda p: _accel._rust.probe_byte_self_arith(view, p),
          calls, "byte_self_arith edges")
    with pytest.raises(ValueError):
        disasm.byte_self_arith(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_byte_self_arith(view, -1)


@NEEDS_S1A
def test_upcase_assign_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("upcase", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.upcase_assign(insns, p, maps),
              lambda p: _accel._rust.probe_upcase_assign(view, p, maps),
              calls, "upcase_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_upcase_assign_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    maps = {0x200: HelperShape("upcase", 0, False, "")}
    mem = [ins(b"\xa0\x34\x01"), ins(b"\x50", mnemonic="push"),
           lcall, ins(b"\xa2\x34\x01")]
    frame = [ins(b"\x8a\x46\xf0"), ins(b"\x50", mnemonic="push"),
             lcall, ins(b"\x88\x46\xf0")]
    assert disasm.upcase_assign(mem, 0, maps) == ("mem", 0x134, 12)
    assert disasm.upcase_assign(frame, 0, maps) == ("frame", 16, 12)
    for tiny in (mem, frame):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.upcase_assign(tiny, p, maps),
              lambda p: _accel._rust.probe_upcase_assign(view, p, maps),
              calls, "upcase_assign edges")
    wrong = {0x200: HelperShape("str_insert", 10, False, "")}
    assert disasm.upcase_assign(mem, 0, wrong) is None
    assert _accel._rust.probe_upcase_assign(view_of(mem), 0, wrong) is None
    with pytest.raises(ValueError):
        disasm.upcase_assign(mem, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.probe_upcase_assign(view_of(mem), -1, maps)


@NEEDS_S1A
def test_near_call_pair_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts = {i.branch_target for i in insns
                  if i.branch_target is not None}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.near_call_pair(insns, p, starts),
              lambda p: _accel._rust.near_call_pair(view, p, starts,
                                                    None),
              calls, "near_call_pair")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_near_call_pair_edges():
    call = ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100, addr=0x50)
    tiny = [ins(b"\x0e", mnemonic="push"), call]
    view = view_of(tiny)
    assert disasm.near_call_pair(tiny, 0, {0x100}) == (0x100, 4)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm.near_call_pair(tiny, p, {0x100}),
          lambda p: _accel._rust.near_call_pair(view, p, {0x100},
                                                None),
          calls, "near_call_pair edges")
    declined = {0x50: 0x100}
    assert disasm.near_call_pair(tiny, 0, {0x100}, declined) == \
        (0x100, 4)
    assert disasm.near_call_pair(tiny, 0, {0x999}, declined) is None
    assert _accel._rust.near_call_pair(view, 0, {0x999},
                                       declined) is None
    relocated = [ins(b"\x0e", mnemonic="push"),
                 ins(b"\xe8\x00\x10", mnemonic="call",
                     branch_target=0x999, addr=0x50)]
    assert disasm.near_call_pair(relocated, 0, {0x100}, declined) \
        == (0x100, 4)
    assert _accel._rust.near_call_pair(view_of(relocated), 0,
                                       {0x100}, declined) == (0x100, 4)
    assert disasm.near_call_pair(tiny, 0, {0x999}) is None
    assert _accel._rust.near_call_pair(view, 0, {0x999}, None) \
        is None


@NEEDS_S1A
def test_dword_copy_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.dword_copy(insns, p),
              lambda p: _accel._rust.probe_dword_copy(view, p),
              calls, "dword_copy")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_dword_copy_edges():
    hit = [ins(b"\xa1\x34\x01"), ins(b"\x8b\x16\x36\x01"),
           ins(b"\xa3\x54\x02"), ins(b"\x89\x16\x56\x02")]
    view = view_of(hit)
    assert disasm.dword_copy(hit, 0) == (0x254, 0x134, 14)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.dword_copy(hit, p),
          lambda p: _accel._rust.probe_dword_copy(view, p),
          calls, "dword_copy edges")
    with pytest.raises(ValueError):
        disasm.dword_copy(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_dword_copy(view, -1)


@NEEDS_S1A
def test_word_mod_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_mod_assign(insns, p),
              lambda p: _accel._rust.probe_word_mod_assign(view, p),
              calls, "word_mod_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_mod_assign_edges():
    hit = [ins(b"\xa1\x34\x01"), ins(b"\x99"),
           ins(b"\xb9\x04\x00"), ins(b"\xf7\xf9", mnemonic="idiv"),
           ins(b"\x92"), ins(b"\xa3\x34\x01")]
    view = view_of(hit)
    assert disasm.word_mod_assign(hit, 0) == (0x134, 0x134, 4, 13)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.word_mod_assign(hit, p),
          lambda p: _accel._rust.probe_word_mod_assign(view, p),
          calls, "word_mod_assign edges")
    with pytest.raises(ValueError):
        disasm.word_mod_assign(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_word_mod_assign(view, -1)


@NEEDS_S1A
def test_byte_counter_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in ("unit", "main", None):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._byte_counter_load(insns, p, scope),
                  lambda p: _accel._rust.probe_byte_counter_load(
                      view, p, scope),
                  calls, "byte_counter_load %r" % (scope,))
            checked += len(calls)
    assert checked > 30000


@NEEDS_S1A
def test_byte_counter_load_edges():
    byte = [ins(b"\x8a\x46\xf0"), ins(b"\x30\xe4"),
            ins(b"\x8b\xf8")]
    word = [ins(b"\x8b\x7e\xf0")]
    for tiny, scope, want in (
            (byte, "unit", (("unit", "local", 16), True, 3)),
            (word, "unit", (("unit", "local", 16), False, 1))):
        view = view_of(tiny)
        assert disasm._byte_counter_load(tiny, 0, scope) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 2)]
        check(lambda p: disasm._byte_counter_load(tiny, p, scope),
              lambda p: _accel._rust.probe_byte_counter_load(view, p, scope),
              calls, "byte_counter_load edges")


@NEEDS_S1A
def test_local_cmp_cond_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.local_cmp_cond(insns, p),
              lambda p: _accel._rust.local_cmp_cond(view, p),
              calls, "local_cmp_cond")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_local_cmp_cond_edges():
    imm8 = [ins(b"\x83\x7e\xf0\x0a", mnemonic="cmp"),
            ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    imm16 = [ins(b"\x81\xbe\x00\xf0\x34\x12", mnemonic="cmp"),
             ins(b"\x74\x10", mnemonic="je", branch_target=0x50)]
    for tiny, want in ((imm8, ("mem", 16, 10, True, 1, "jne",
                               0x50, 6)),
                       (imm16, ("mem", 4096, 0x1234, True, 2,
                                "je", 0x50, 8))):
        view = view_of(tiny)
        assert disasm.local_cmp_cond(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.local_cmp_cond(tiny, p),
              lambda p: _accel._rust.local_cmp_cond(view, p),
              calls, "local_cmp_cond edges")


@NEEDS_S1A
def test_random_index_use_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_index_use(insns, p),
              lambda p: _accel._rust.probe_random_index_use(view, p),
              calls, "random_index_use")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_index_use_edges():
    wordtab = [ins(b"\x8b\xf8"), ins(b"\xd1\xe7"),
               ins(b"\x8b\x85\x34\x01")]
    bytetab = [ins(b"\x8b\xf8"), ins(b"\x8a\x85\x34\x01"),
               ins(b"\x30\xe4")]
    for tiny, want in ((wordtab, ("wordtab", 0x134, 2, 8)),
                       (bytetab, ("bytetab", 0x134, 1, 8))):
        view = view_of(tiny)
        assert disasm.random_index_use(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.random_index_use(tiny, p),
              lambda p: _accel._rust.probe_random_index_use(view, p),
              calls, "random_index_use edges")


@NEEDS_S1A
def test_word_div_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_div_assign(insns, p),
              lambda p: _accel._rust.probe_word_div_assign(view, p),
              calls, "word_div_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_div_assign_edges():
    hit = [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
           ins(b"\xb9\x08\x00"), ins(b"\xf7\xf9", mnemonic="idiv"),
           ins(b"\xa3\x54\x02")]
    view = view_of(hit)
    assert disasm.word_div_assign(hit, 0) == (0x254, 0x134, 8, 12)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.word_div_assign(hit, p),
          lambda p: _accel._rust.probe_word_div_assign(view, p),
          calls, "word_div_assign edges")


@NEEDS_S1A
def test_random_word_sink_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_word_sink(insns, p),
              lambda p: _accel._rust.probe_random_word_sink(view, p),
              calls, "random_word_sink")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_word_sink_edges():
    glob = [ins(b"\xa3\x34\x01")]
    frame = [ins(b"\x89\x46\xf0")]
    far = [ins(b"\xc4\x7e\x04", mnemonic="les"),
           ins(b"\x26\x89\x05")]
    push = [ins(b"\x50", mnemonic="push")]
    for tiny, want in ((glob, ("global", 0x134, 2, 3)),
                       (frame, ("frame", 16, 2, 3)),
                       (far, ("far", 4, 2, 6)),
                       (push, ("push", 0, 2, 1))):
        view = view_of(tiny)
        assert disasm.random_word_sink(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.random_word_sink(tiny, p),
              lambda p: _accel._rust.probe_random_word_sink(view, p),
              calls, "random_word_sink edges")


@NEEDS_S1A
def test_plaintable_byte_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._plaintable_byte_arm(insns, p),
              lambda p: _accel._rust.probe_plaintable_byte_arm(view, p),
              calls, "plaintable_byte_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_plaintable_byte_arm_edges():
    tail = [ins(b"\x30\xe4"), ins(b"\x8b\xf8"),
            ins(b"\xd1\xe7")]
    glob = [ins(b"\xa0\x34\x01")] + tail
    local = [ins(b"\x8a\x46\xf0")] + tail
    param = [ins(b"\x8a\x86\x10\x00")] + tail
    for tiny, want in ((glob, (("global", 0x134), 4)),
                       (local, (("local", 16), 4)),
                       (param, (("param", 16), 4))):
        view = view_of(tiny)
        assert disasm._plaintable_byte_arm(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm._plaintable_byte_arm(tiny, p),
              lambda p: _accel._rust.probe_plaintable_byte_arm(view, p),
              calls, "plaintable_byte_arm edges")


@NEEDS_S1A
def test_word_sub_mul_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_sub_mul_assign(insns, p),
              lambda p: _accel._rust.probe_word_sub_mul_assign(view, p),
              calls, "word_sub_mul_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_sub_mul_assign_edges():
    hit = [ins(b"\xa1\x01\x01"), ins(b"\x2b\x06\x02\x02"),
           ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
           ins(b"\x8b\xd0"), ins(b"\xa1\x03\x03"),
           ins(b"\x2b\xc2"), ins(b"\xa3\x03\x03"),
           ins(b"\x90")]
    view = view_of(hit)
    got = disasm.word_sub_mul_assign(hit, 0)
    assert got is not None and got[:4] == (0x303, 0x101, 0x202, 6)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.word_sub_mul_assign(hit, p),
          lambda p: _accel._rust.probe_word_sub_mul_assign(view, p),
          calls, "word_sub_mul_assign edges")
    with pytest.raises(ValueError):
        disasm.word_sub_mul_assign(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_word_sub_mul_assign(view, -1)


@NEEDS_S1A
def test_word_shr_div_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_shr_div_assign(insns, p),
              lambda p: _accel._rust.probe_word_shr_div_assign(view, p),
              calls, "word_shr_div_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_shr_div_assign_edges():
    shr = [ins(b"\xa1\x34\x01"), ins(b"\xd1\xe8"),
           ins(b"\xd1\xe8"), ins(b"\xa3\x34\x01")]
    cnt = [ins(b"\xa1\x34\x01"), ins(b"\xb1\x03"),
           ins(b"\xd3\xe8"), ins(b"\xa3\x34\x01")]
    for tiny, want in ((shr, (0x134, 0x134, 4, 10)),
                       (cnt, (0x134, 0x134, 8, 10))):
        view = view_of(tiny)
        assert disasm.word_shr_div_assign(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.word_shr_div_assign(tiny, p),
              lambda p: _accel._rust.probe_word_shr_div_assign(view, p),
              calls, "word_shr_div_assign edges")


@NEEDS_S1A
def test_long_byteprod_leaf_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_byteprod_leaf(insns, p),
              lambda p: _accel._rust.long_byteprod_leaf(view, p),
              calls, "long_byteprod_leaf")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_byteprod_leaf_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98", mnemonic="cwde"),
           ins(b"\x8b\xf0"), ins(b"\xd1\xe0", mnemonic="shl"),
           ins(b"\xd1\xe0", mnemonic="shl"),
           ins(b"\x01\xf0", mnemonic="add"),
           ins(b"\x99", mnemonic="cdq")]
    view = view_of(hit)
    assert disasm._long_byteprod_leaf(hit, 0) == (0x134, 5, True, 13)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._long_byteprod_leaf(hit, p),
          lambda p: _accel._rust.long_byteprod_leaf(view, p),
          calls, "long_byteprod_leaf edges")


@NEEDS_S1A
def test_long_div_assign_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("long_div", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_div_assign(insns, p, maps),
              lambda p: _accel._rust.probe_long_div_assign(view, p, maps),
              calls, "long_div_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_div_assign_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    maps = {0x200: HelperShape("long_div", 0, False, "")}
    hit = [ins(b"\xa1\x34\x01"), ins(b"\x99"),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
           ins(b"\xa1\x44\x02"), ins(b"\x8b\x16\x46\x02"),
           lcall, ins(b"\xa3\x44\x02"), ins(b"\x89\x16\x46\x02")]
    view = view_of(hit)
    assert disasm.long_div_assign(hit, 0, maps) == (0x244, 0x134, 27)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.long_div_assign(hit, p, maps),
          lambda p: _accel._rust.probe_long_div_assign(view, p, maps),
          calls, "long_div_assign edges")
    with pytest.raises(IndexError):
        disasm.long_div_assign(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.probe_long_div_assign(view, -1, maps)


@NEEDS_S1A
def test_upcase_indexed_assign_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("upcase", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.upcase_indexed_assign(insns, p, maps),
              lambda p: _accel._rust.probe_upcase_indexed_assign(view, p, maps),
              calls, "upcase_indexed_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_upcase_indexed_assign_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    maps = {0x200: HelperShape("upcase", 0, False, "")}
    head = [ins(b"\xa0\x34\x01"), ins(b"\x30\xe4"),
            ins(b"\x8b\xf8")]
    neck = [ins(b"\x8a\x85\x10\x00"), ins(b"\x50", mnemonic="push"),
            lcall, ins(b"\x8a\xd0")]
    hit = head + neck + list(head) + \
        [ins(b"\x88\x95\x10\x00")]
    view = view_of(hit)
    assert disasm.upcase_indexed_assign(hit, 0, maps) == (
        "mem", 0x134, 0x10, 30)
    assert disasm.upcase_indexed_assign(hit, -1, maps) is None
    assert _accel._rust.probe_upcase_indexed_assign(view, -1, maps) is None
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.upcase_indexed_assign(hit, p, maps),
          lambda p: _accel._rust.probe_upcase_indexed_assign(view, p, maps),
          calls, "upcase_indexed_assign edges")


@NEEDS_S1A
def test_arith_cond_text_battery():
    from tpdecomp.disasm import arith_cond_text
    rs = _accel._rust.arith_cond_text
    names = {1: ("V", "word"), 2: ("W", "word"),
             3: ("I", "integer"), 4: ("J", "integer")}
    cases = [
        (("mul", 10, 1, 2, "jl", 0, 9), "", False),
        (("mul", 10, 1, 2, "jb", 0, 9), "", False),
        (("mul", 10, 3, 4, "jl", 0, 9), "", False),
        (("mul", 10, 1, 2, "jo", 0, 9), "", False),
        (("sub", 1, 10, 2, "jge", 0, 9), "", True),
        (("sub", 1, 10, 2, "jge", 0, 9), "P.", False),
        (("add", 3, 10, 4, "jne", 0, 9), "", False),
        (("add", 1, 10, 3, "jne", 0, 9), "", False),
        (("div", 1, 10, 2, "jne", 0, 9), "", False),
        (("mul", 9, 1, 2, "jne", 0, 9), "", False),
    ]
    for got, prefix, taken in cases:
        assert rs(got, dict(names), prefix, taken) == \
            arith_cond_text(got, dict(names), prefix, taken), got


@NEEDS_S1A
def test_word_sub_byte_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_sub_byte_assign(insns, p),
              lambda p: _accel._rust.probe_word_sub_byte_assign(view, p),
              calls, "word_sub_byte_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_sub_byte_assign_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\xd1\xe0"), ins(b"\x8b\xd0"),
           ins(b"\xa1\x44\x02"), ins(b"\x2d\x05\x00"),
           ins(b"\x2b\xc2"), ins(b"\xa3\x44\x02")]
    view = view_of(hit)
    assert disasm.word_sub_byte_assign(hit, 0) == (
        0x244, 0x134, True, 5, True, 19)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.word_sub_byte_assign(hit, p),
          lambda p: _accel._rust.probe_word_sub_byte_assign(view, p),
          calls, "word_sub_byte_assign edges")
    with pytest.raises(ValueError):
        disasm.word_sub_byte_assign(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_word_sub_byte_assign(view, -1)


@NEEDS_S1A
def test_byte_expr_word_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.byte_expr_word(insns, p),
              lambda p: _accel._rust.byte_expr_word(view, p),
              calls, "byte_expr_word")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_expr_word_edges():
    plain = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
             ins(b"\x03\x06\x44\x02", mnemonic="add"),
             ins(b"\x40"), ins(b"\xa2\x34\x01")]
    mul = [ins(b"\xa1\x55\x05"), ins(b"\x8b\xf0"),
           ins(b"\xd1\xe0"), ins(b"\x01\xf0"), ins(b"\x8b\xd0"),
           ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x03\xc2", mnemonic="add"), ins(b"\x48"),
           ins(b"\xa2\x34\x01")]
    for tiny, want in ((plain, (0x134, None, 0x244, "+", 1, 12)),
                       (mul, (0x134, 3, 0x555, "-", 1, 21))):
        view = view_of(tiny)
        assert disasm.byte_expr_word(tiny, 0) == want
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.byte_expr_word(tiny, p),
              lambda p: _accel._rust.byte_expr_word(view, p),
              calls, "byte_expr_word edges")
        with pytest.raises(ValueError):
            disasm.byte_expr_word(tiny, -1)
        with pytest.raises(BaseException):
            _accel._rust.byte_expr_word(view, -1)


@NEEDS_S1A
def test_random_add_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_add_call(insns, p, maps),
              lambda p: _accel._rust.random_add_call(view, p, maps),
              calls, "random_add_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_add_call_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    maps = {0x200: HelperShape("random_limit", 0, False, "")}
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x50", mnemonic="push"), lcall,
           ins(b"\x50", mnemonic="push"), ins(b"\xb8\x0a\x00"),
           ins(b"\x50", mnemonic="push"), lcall,
           ins(b"\x5a", mnemonic="pop"),
           ins(b"\x03\xc2", mnemonic="add"),
           ins(b"\xa3\x44\x02")]
    view = view_of(hit)
    assert disasm.random_add_call(hit, 0, maps) == (
        0x244, 0x134, 10, 26)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.random_add_call(hit, p, maps),
          lambda p: _accel._rust.random_add_call(view, p, maps),
          calls, "random_add_call edges")
    with pytest.raises(ValueError):
        disasm.random_add_call(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.random_add_call(view, -1, maps)


@NEEDS_S1A
def test_byte_arith_test_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.byte_arith_test(insns, p),
              lambda p: _accel._rust.byte_arith_test(view, p),
              calls, "byte_arith_test")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_arith_test_edges():
    add = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x05\x05\x00", mnemonic="add"),
           ins(b"\x3b\x06\x44\x02", mnemonic="cmp"),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    dbl = [ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x8b\xd0"),
           ins(b"\xa0\x34\x01"), ins(b"\x98"),
           ins(b"\x05\x05\x00", mnemonic="add"),
           ins(b"\x03\xc2", mnemonic="add"),
           ins(b"\x3b\x06\x44\x02", mnemonic="cmp"),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    for tiny, want in ((add, ("add", 0x134, 5, 0x244, "jne",
                              0x50, 13)),
                       (dbl, ("dbl", 0x134, 5, 0x244, "jne",
                              0x50, 21))):
        view = view_of(tiny)
        assert disasm.byte_arith_test(tiny, 0) == want
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.byte_arith_test(tiny, p),
              lambda p: _accel._rust.byte_arith_test(view, p),
              calls, "byte_arith_test edges")
        with pytest.raises(ValueError):
            disasm.byte_arith_test(tiny, -1)
        with pytest.raises(BaseException):
            _accel._rust.byte_arith_test(view, -1)


@NEEDS_S1A
def test_random_sub_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_sub_call(insns, p, maps),
              lambda p: _accel._rust.random_sub_call(view, p, maps),
              calls, "random_sub_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_sub_call_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    maps = {0x200: HelperShape("random_limit", 0, False, "")}
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           lcall, ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
           ins(b"\xa1\x34\x01"), ins(b"\x99"),
           ins(b"\x2b\xc1", mnemonic="sub"),
           ins(b"\x1b\xd3"), ins(b"\x2d\x05\x00", mnemonic="sub"),
           ins(b"\x83\xda\x00"), ins(b"\xa3\x34\x01")]
    view = view_of(hit)
    assert disasm.random_sub_call(hit, 0, maps) == (
        0x134, 10, 5, 32)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.random_sub_call(hit, p, maps),
          lambda p: _accel._rust.random_sub_call(view, p, maps),
          calls, "random_sub_call edges")
    with pytest.raises(ValueError):
        disasm.random_sub_call(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.random_sub_call(view, -1, maps)


@NEEDS_S1A
def test_word_arith_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_arith_assign(insns, p),
              lambda p: _accel._rust.word_arith_assign(view, p),
              calls, "word_arith_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_arith_assign_edges():
    inc = [ins(b"\xa1\x34\x01"), ins(b"\x40", mnemonic="inc"),
           ins(b"\xa3\x54\x02")]
    imm = [ins(b"\xa1\x34\x01"),
           ins(b"\x05\x0a\x00", mnemonic="add"),
           ins(b"\xa3\x54\x02")]
    var = [ins(b"\xa1\x34\x01"),
           ins(b"\x03\x06\x44\x02", mnemonic="add"),
           ins(b"\xa3\x54\x02")]
    for tiny, want in ((inc, (0x254, 0x134, "+", 1, True, 7)),
                       (imm, (0x254, 0x134, "+", 10, True, 9)),
                       (var, (0x254, 0x134, "+", 0x244, False, 10))):
        view = view_of(tiny)
        assert disasm.word_arith_assign(tiny, 0) == want
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.word_arith_assign(tiny, p),
              lambda p: _accel._rust.word_arith_assign(view, p),
              calls, "word_arith_assign edges")


@NEEDS_S1A
def test_repeat_cond_end_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.repeat_cond_end(insns, p),
              lambda p: _accel._rust.repeat_cond_end(view, p),
              calls, "repeat_cond_end")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_repeat_cond_end_edges():
    mem = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
           ins(b"\x77\x06", mnemonic="ja", branch_target=0x103),
           ins(b"\xe9\xf0\xff", mnemonic="jmp", addr=0x100,
               branch_target=0xF3)]
    view = view_of(mem)
    assert disasm.repeat_cond_end(mem, 0) == (
        "mem", 0x144, 10, 1, "ja", 0xF3, 0x103, 10)
    calls = [(pos,) for pos in range(-1, len(mem) + 1)]
    check(lambda p: disasm.repeat_cond_end(mem, p),
          lambda p: _accel._rust.repeat_cond_end(view, p),
          calls, "repeat_cond_end edges")


@NEEDS_S1A
def test_arith_test_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.arith_test(insns, p),
              lambda p: _accel._rust.arith_test(view, p),
              calls, "arith_test")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_arith_test_edges():
    mul = [ins(b"\xb8\x0a\x00"), ins(b"\xf7\x26\x44\x01", mnemonic="mul"),
           ins(b"\x3b\x06\x54\x02", mnemonic="cmp"),
           ins(b"\x7c\x10", mnemonic="jl", branch_target=0x50)]
    view = view_of(mul)
    assert disasm.arith_test(mul, 0) == (
        "mul", 10, 0x144, 0x254, "jl", 0x50, 13)
    calls = [(pos,) for pos in range(0, len(mul) + 1)]
    check(lambda p: disasm.arith_test(mul, p),
          lambda p: _accel._rust.arith_test(view, p),
          calls, "arith_test edges")
    with pytest.raises(ValueError):
        disasm.arith_test(mul, -1)
    with pytest.raises(BaseException):
        _accel._rust.arith_test(view, -1)


@NEEDS_S1A
def test_val_store_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for pos in positions(len(insns)):
            want = disasm._val_store(insns, pos)
            got = _accel._rust.val_store(view, pos)
            if want is None:
                assert got is None, pos
            else:
                (kind, ident), stores = want
                assert got is not None, pos
                assert same_shape((kind, ident), got[0]), pos
                assert got[1] == len(stores), pos
                for k, store in enumerate(stores):
                    assert store.raw == insns[pos + k].raw, pos
                    assert store.addr == insns[pos + k].addr, pos
            checked += 1
    assert checked > 10000


@NEEDS_S1A
def test_val_store_edges():
    cases = [
        ([ins(b"\xa3\x34\x01")], (("word", 0x134), 1)),
        ([ins(b"\xa3\x34\x01"), ins(b"\x89\x16\x36\x01")],
         (("long", 0x134), 2)),
        ([ins(b"\xa2\x34\x01")], (("byte", 0x134), 1)),
        ([ins(b"\x89\x46\xf0")], (("lword", 16), 1)),
        ([ins(b"\x89\x46\xf0"), ins(b"\x89\x56\xf2")],
         (("llong", 16), 2)),
        ([ins(b"\x88\x46\xf0")], (("lbyte", 16), 1)),
        ([ins(b"\xc4\x7e\x04", mnemonic="les"),
          ins(b"\x26\x89\x05")], (("fword", 4), 2)),
        ([ins(b"\xc4\x7e\x04", mnemonic="les"),
          ins(b"\x26\x89\x05"),
          ins(b"\x26\x89\x55\x02")], (("flong", 4), 3)),
        ([ins(b"\xc4\x7e\x04", mnemonic="les"),
          ins(b"\x26\x88\x05")], (("fbyte", 4), 2)),
    ]
    for tiny, want in cases:
        view = view_of(tiny)
        assert disasm._val_store(tiny, 0)[0] == want[0]
        assert disasm._val_store(tiny, 0)[1] is not None
        for pos in range(-1, len(tiny) + 1):
            py = disasm._val_store(tiny, pos)
            got = _accel._rust.val_store(view, pos)
            if py is None:
                assert got is None, (tiny, pos)
            else:
                assert got is not None, (tiny, pos)
                assert same_shape(py[0], got[0]), (tiny, pos)
                assert got[1] == len(py[1]), (tiny, pos)


@NEEDS_S1A
def test_num_cond_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for over_ok in (False, True):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.num_cond(insns, p, over_ok),
                  lambda p: _accel._rust.num_cond(view, p, over_ok),
                  calls, "num_cond %s" % over_ok)
            checked += len(calls)
    assert checked > 20000


@NEEDS_S1A
def test_num_cond_edges():
    reg = [ins(b"\xa1\x34\x01"),
           ins(b"\x3b\x06\x44\x02", mnemonic="cmp"),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    mem = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)]
    over = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
            ins(b"\x74\x03", mnemonic="je", branch_target=0x108),
            ins(b"\xe9\x00\x10", mnemonic="jmp",
                branch_target=0x200, addr=0x105)]
    assert disasm.num_cond(reg, 0) == (
        "reg", 0x134, 0x244, False, 0, "jne", 0x50, 9)
    assert disasm.num_cond(mem, 0) == (
        "mem", 0x144, 10, True, 1, "jne", 0x50, 7)
    assert disasm.num_cond(over, 0) == (
        "mem", 0x144, 10, True, 1, "je-over", 0x200, 10)
    for tiny in (reg, mem, over):
        view = view_of(tiny)
        for over_ok in (False, True):
            calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
            check(lambda p: disasm.num_cond(tiny, p, over_ok),
                  lambda p: _accel._rust.num_cond(view, p, over_ok),
                  calls, "num_cond edges")


@NEEDS_S1A
def test_upcase_text_battery():
    from tpdecomp.reconstruct import upcase_text
    rs = _accel._rust.upcase_text
    cases = [None, ("X", "word"), ("G01AB", "byte"),
             ("G01AB", "shortint"), ("Byte(X[1])", "byte"),
             ("ShortInt(A[1][22])", "shortint"),
             ("Byte(X)", "byte"), ("Byte()", "byte"),
             ("X[1]", "byte"), ("Byte(X[1])", "word"),
             ("ShortInt(A[b])", "shortint")]
    for entry in cases:
        assert rs(entry) == upcase_text(entry), entry


# ---- B7: small leaves ----

@NEEDS_S1A
def test_bare_string_mnemonic_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        seen = sorted({i.mnemonic for i in insns})
        calls = [(m,) for m in seen]
        check(lambda m: disasm._bare_string_mnemonic(m),
              lambda m: _accel._rust.bare_string_mnemonic(m),
              calls, "bare_string_mnemonic")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1A
def test_bare_string_mnemonic_edges():
    cases = ["rep movsb", "repe cmpsb", "repne scasb", "mov", "rep",
             "rep ", " rep movsb", "", "repx movsb",
             "rep movsb extra"]
    want = [("rep", "movsb"), ("repe", "cmpsb"), ("repne", "scasb"),
            ("", "mov"), ("", "rep"), ("rep", ""),
            ("", " rep movsb"), ("", ""), ("", "repx movsb"),
            ("rep", "movsb extra")]
    for text, exp in zip(cases, want):
        assert disasm._bare_string_mnemonic(text) == exp, text
        assert _accel._rust.bare_string_mnemonic(text) == exp, text


@NEEDS_S1A
def test_strip_bare_ptr_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        seen = sorted({i.op_str for i in insns})
        calls = [(s,) for s in seen]
        check(lambda s: disasm._strip_bare_ptr_py(s),
              lambda s: _accel._rust.strip_bare_ptr(s),
              calls, "strip_bare_ptr")
        checked += len(calls)
    assert checked > 1000


@NEEDS_S1A
def test_strip_bare_ptr_edges():
    cases = {"lds si, ptr [bp+4]": "lds si, [bp+4]",
             "mov ax, word ptr [1234]": "mov ax, word ptr [1234]",
             "ptr": "",
             "byte ptr ptr": "byte ptr",
             "mov ptr word ptr [1]": "mov word ptr [1]",
             "": "",
             "ptr [x], ptr": "[x],",
             "near ptr far ptr short ptr": "near ptr far ptr short ptr",
             "ptr ptr": ""}
    for text, exp in cases.items():
        assert disasm._strip_bare_ptr(text) == exp, text
        assert _accel._rust.strip_bare_ptr(text) == exp, text


@NEEDS_S1A
def test_long_cmp_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_cmp(insns[p]),
              lambda p: _accel._rust.long_cmp(view, p),
              calls, "long_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_cmp_edges():
    tiny = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
            ins(b"\x83\x3e\x44\x01\xfa", mnemonic="cmp"),
            ins(b"\x81\x3e\x44\x01\x00\x80", mnemonic="cmp"),
            ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", reloc=True),
            ins(b"\x83\x3e\x44\x01", mnemonic="cmp"),
            ins(b"\x39\x06\x44\x01", mnemonic="cmp")]
    want = [(0x144, 10), (0x144, -6), (0x144, -32768),
            None, None, None]
    view = view_of(tiny)
    for pos, exp in enumerate(want):
        assert disasm._long_cmp(tiny[pos]) == exp, pos
        assert _accel._rust.long_cmp(view, pos) == exp, pos
    assert _accel._rust.long_cmp(view, -1) is None
    assert disasm._long_cmp(tiny[-1]) is None


@NEEDS_S1A
def test_label_decl_battery():
    cases = [{}, {5: "L5", 1: "L1"},
             {i: "L%04d" % i for i in range(30)},
             {0: "L" + "o" * 92},
             {0: "L" + "o" * 93},
             {i: "L%d" % i for i in range(40)}]
    assert disasm._label_decl({}) == ["label"]
    assert disasm._label_decl({5: "L5", 1: "L1"}) == ["label L1, L5;"]
    assert disasm._label_decl(
        {i: "L%04d" % i for i in range(30)}) == [
            "label L0000, L0001, L0002, L0003, L0004, L0005, "
            "L0006, L0007, L0008, L0009, L0010, L0011, L0012,",
            "  L0013, L0014, L0015, L0016, L0017, L0018, L0019, "
            "L0020, L0021, L0022, L0023, L0024, L0025, L0026,",
            "  L0027, L0028, L0029;"]
    for labels in cases:
        assert _accel._rust.label_decl(labels) == \
            disasm._label_decl_py(labels), labels


@NEEDS_S1A
def test_index_di_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._index_di_load(insns[p]),
              lambda p: _accel._rust.probe_index_di_load(view, p),
              calls, "index_di_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_index_di_load_edges():
    tiny = [ins(b"\x8b\x3e\x34\x01"),
            ins(b"\x8b\xbe\xf8\xff"),
            ins(b"\x8b\xbe\x08\x00"),
            ins(b"\x8b\x7e\x04"),
            ins(b"\x8b\x7e\xf8"),
            ins(b"\x8b\x7e\x00"),
            ins(b"\x8b\x3e\x34\x01", mnemonic="mov", reloc=True),
            ins(b"\x8b\x1e\x34\x01")]
    want = [("global", 0x134), ("local", 8), ("param", 8),
            ("param", 4), ("local", 8), None, None, None]
    view = view_of(tiny)
    for pos, exp in enumerate(want):
        assert disasm._index_di_load(tiny[pos]) == exp, pos
        assert _accel._rust.probe_index_di_load(view, pos) == exp, pos


@NEEDS_S1A
def test_ptr_byte_store_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_byte_store(insns, p),
              lambda p: _accel._rust.ptr_byte_store(view, p),
              calls, "ptr_byte_store")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_ptr_byte_store_edges():
    plain = [ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
             ins(b"\x26\xc6\x45\x02\x09")]
    field = [ins(b"\xc4\xbd\x34\x01", mnemonic="les"),
             ins(b"\x81\xc7\x06\x00", mnemonic="add"),
             ins(b"\x26\xc6\x45\x02\x09")]
    assert disasm.ptr_byte_store(plain, 0) == (0x134, 0, 2, 9, 9)
    assert disasm.ptr_byte_store(field, 0) == (0x134, 6, 2, 9, 13)
    for tiny in (plain, field):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.ptr_byte_store(tiny, p),
              lambda p: _accel._rust.ptr_byte_store(view, p),
              calls, "ptr_byte_store edges")


@NEEDS_S1A
def test_far_slot_store_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.far_slot_store(insns, p),
              lambda p: _accel._rust.far_slot_store(view, p),
              calls, "far_slot_store")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_far_slot_store_edges():
    byte = [ins(b"\xc4\x7e\x04", mnemonic="les"),
            ins(b"\x26\xc6\x05\x07")]
    zero = [ins(b"\xc4\x7e\x04", mnemonic="les"),
            ins(b"\x31\xc0", mnemonic="xor"),
            ins(b"\x26\x89\x05")]
    word = [ins(b"\xc4\x7e\x04", mnemonic="les"),
            ins(b"\x26\xc7\x05\x34\x12")]
    wide = [ins(b"\xc4\xbe\x34\x01", mnemonic="les"),
            ins(b"\x26\xc6\x05\x07")]
    assert disasm.far_slot_store(byte, 0) == (4, "byte", 7, 7)
    assert disasm.far_slot_store(zero, 0) == (4, "word", 0, 8)
    assert disasm.far_slot_store(word, 0) == (4, "word", 0x1234, 8)
    assert disasm.far_slot_store(wide, 0) == (0x134, "byte", 7, 8)
    for tiny in (byte, zero, word, wide):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.far_slot_store(tiny, p),
              lambda p: _accel._rust.far_slot_store(view, p),
              calls, "far_slot_store edges")


@NEEDS_S1A
def test_long_helpcall_leaf_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("ioresult", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_helpcall_leaf(insns, p, maps),
              lambda p: _accel._rust.long_helpcall_leaf(view, p, maps),
              calls, "long_helpcall_leaf")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_helpcall_leaf_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("ioresult", 0, False, "")}
    hit = [ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x03\x06\x44\x02", mnemonic="add"),
           ins(b"\x99", mnemonic="cdq")]
    assert disasm._long_helpcall_leaf(hit, 0, maps) == (
        "IOResult", "+", 0x244, 10)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._long_helpcall_leaf(hit, p, maps),
          lambda p: _accel._rust.long_helpcall_leaf(view, p, maps),
          calls, "long_helpcall_leaf edges")


@NEEDS_S1A
def test_assign_file_depth_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("file_assign", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.assign_file_depth(insns, p, maps),
              lambda p: _accel._rust.probe_assign_file_depth(view, p, maps),
              calls, "assign_file_depth")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_assign_file_depth_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_assign", 0, False, "")}
    pad = ins(b"\x90", mnemonic="nop")
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           pad, pad, pad, lcall]
    assert disasm.assign_file_depth(hit, 0, maps) == 8
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.assign_file_depth(hit, p, maps),
          lambda p: _accel._rust.probe_assign_file_depth(view, p, maps),
          calls, "assign_file_depth edges")
    with pytest.raises(ValueError):
        disasm.assign_file_depth(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.probe_assign_file_depth(view, -1, maps)


@NEEDS_S1A
def test_assign_variable_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("file_assign", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.assign_variable_call(insns, p, maps),
              lambda p: _accel._rust.assign_variable_call(view, p, maps),
              calls, "assign_variable_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_assign_variable_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_assign", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
           ins(b"\x0e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.assign_variable_call(hit, 0, maps) == (
        0x134, "cs", 0x555, 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.assign_variable_call(hit, p, maps),
          lambda p: _accel._rust.assign_variable_call(view, p, maps),
          calls, "assign_variable_call edges")


@NEEDS_S1A
def test_close_call_unchecked_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("file_close", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.close_call_unchecked(insns, p, maps),
              lambda p: _accel._rust.close_call_unchecked(view, p, maps),
              calls, "close_call_unchecked")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_close_call_unchecked_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_close", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.close_call_unchecked(hit, 0, maps) == (0x134, 10)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.close_call_unchecked(hit, p, maps),
          lambda p: _accel._rust.close_call_unchecked(view, p, maps),
          calls, "close_call_unchecked edges")


@NEEDS_S1A
def test_data_symbol_text_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for pos in positions(len(insns)):
            insn = insns[pos]
            text = ("%s %s" % (insn.mnemonic, insn.op_str)).strip()
            syms = {}
            if len(insn.raw) >= 2:
                site = insn.addr + len(insn.raw) - 2
                off = int.from_bytes(insn.raw[-2:], "little")
                syms[site] = off
                syms[site - 1] = (off + 1) & 0xFFFF
            names = {off: "S%X" % off for off in syms.values()}
            want = disasm._data_symbol_text(insn, text, syms, names)
            got = _accel._rust.probe_data_symbol_text(view, pos, text,
                                                syms, names)
            assert got == want, (pos, text, syms)
            checked += 1
    assert checked > 10000


@NEEDS_S1A
def test_data_symbol_text_edges():
    reg = ins(b"\xb8\x34\x01", mnemonic="mov", addr=0x100)
    bra = ins(b"\x8b\x06\x34\x01", mnemonic="mov", addr=0x100)
    c7 = ins(b"\xc7\x06\x34\x01\x00\x00", mnemonic="mov", addr=0x100)
    short = ins(b"\xb8\x34", mnemonic="mov", addr=0x100)
    empty = ins(b"", mnemonic="mov", addr=0x100)
    cases = [
        (reg, "mov ax, 134h", {0x101: 0x134}, {0x134: "Foo"},
         "mov ax, offset Foo"),
        (bra, "mov ax, [134h]", {0x102: 0x134}, {0x134: "Foo"},
         "mov ax, [Foo]"),
        (c7, "mov [134h], 0", {0x104: 0x134}, {0x134: "Foo"},
         "mov [134h], 0"),
        (reg, "mov ax, 134h", {}, {}, "mov ax, 134h"),
        (reg, "mov ax, 134h\n", {0x101: 0x134}, {0x134: "Foo"},
         "mov ax, offset Foo"),
        (reg, "x, 1h\nmov ax, 134h", {0x101: 0x134},
         {0x134: "Foo"}, "x, 1h\nmov ax, offset Foo"),
        (reg, "mov ax, 134h", {0x101: 0x134}, {0x134: "F$o"},
         "mov ax, offset F$o"),
        (short, "mov ax, 34h", {0x100: 0x34}, {0x34: "Foo"},
         "mov ax, 34h"),
        (empty, "mov ax, 0", {0xFE: 0}, {0: "Z"}, "mov ax, 0"),
    ]
    for entry, text, syms, names, exp in cases:
        assert disasm._data_symbol_text(entry, text, syms, names) \
            == exp, text
        view = view_of([entry])
        assert _accel._rust.probe_data_symbol_text(view, 0, text, syms,
                                             names) == exp, text


@NEEDS_S1A
def test_index_counter_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._index_counter_load(insns[p]),
              lambda p: _accel._rust.probe_index_counter_load(view, p),
              calls, "index_counter_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_index_counter_load_edges():
    tiny = [ins(b"\xa1\x34\x01"),
            ins(b"\xa0\x34\x01"),
            ins(b"\x8b\x86\xf8\xff"),
            ins(b"\x8b\x86\x08\x00"),
            ins(b"\x8b\x46\xf8"),
            ins(b"\x8b\x46\x08"),
            ins(b"\x8a\x86\xf8\xff"),
            ins(b"\x8a\x86\x08\x00"),
            ins(b"\x8a\x46\xf8"),
            ins(b"\x8a\x46\x08"),
            ins(b"\x8b\x46\x00"),
            ins(b"\xa1\x34\x01", reloc=True)]
    want = [("global", 0x134, 2), ("global", 0x134, 1),
            ("local", 8, 2), ("param", 8, 2),
            ("local", 8, 2), ("param", 8, 2),
            ("local", 8, 1), ("param", 8, 1),
            ("local", 8, 1), ("param", 8, 1),
            None, None]
    view = view_of(tiny)
    for pos, exp in enumerate(want):
        assert disasm._index_counter_load(tiny[pos]) == exp, pos
        assert _accel._rust.probe_index_counter_load(view, pos) == exp, pos


@NEEDS_S1A
def test_read_frame_array_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    name_sets = (("text_read_str",),
                 ("text_read_str", "text_readln"))
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        for names in name_sets:
            maps = {o: HelperShape(names[o % len(names)], 0, False, "")
                    for o in offs}
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._read_frame_array_call(
                      insns, p, maps, names),
                  lambda p: _accel._rust.read_frame_array_call(
                      view, p, maps, names),
                  calls, "read_frame_array_call %s" % (names,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_frame_array_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    names = ("text_read_str", "text_readln", "io_check")
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\xba\x04\x00"), ins(b"\xf7\xe2", mnemonic="mul"),
           ins(b"\x8b\xf8"),
           ins(b"\x8d\xbb\xf0\xff", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    assert disasm._read_frame_array_call(hit, 0, maps, names) == (
        0x134, 16, 4, ("global", 0x244), 32, 42)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._read_frame_array_call(hit, p, maps, names),
          lambda p: _accel._rust.read_frame_array_call(view, p, maps,
                                                       names),
          calls, "read_frame_array_call edges")


@NEEDS_S1A
def test_block_far_ptr_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._block_far_ptr(insns, p),
              lambda p: _accel._rust.block_far_ptr(view, p),
              calls, "block_far_ptr")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_block_far_ptr_edges():
    glob = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    frame = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
             ins(b"\x16", mnemonic="push"),
             ins(b"\x57", mnemonic="push")]
    gles = [ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
            ins(b"\x06", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    fles7e = [ins(b"\xc4\x7e\xf8", mnemonic="les"),
              ins(b"\x06", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    flesbe = [ins(b"\xc4\xbe\xf8\xff", mnemonic="les"),
              ins(b"\x06", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    want = [(glob, ("global", 0x134, 3)),
            (frame, ("frame", -8, 3)),
            (gles, ("gles", 0x134, 3)),
            (fles7e, ("fles", -8, 3)),
            (flesbe, ("fles", -8, 3))]
    for tiny, exp in want:
        assert disasm._block_far_ptr(tiny, 0) == exp, tiny
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm._block_far_ptr(tiny, p),
              lambda p: _accel._rust.block_far_ptr(view, p),
              calls, "block_far_ptr edges")
        with pytest.raises(ValueError):
            disasm._block_far_ptr(tiny, -1)
        with pytest.raises(BaseException):
            _accel._rust.block_far_ptr(view, -1)


# ---- B8: small leaves ----

@NEEDS_S1A
def test_move_buf_ptr_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._move_buf_ptr(insns, p),
              lambda p: _accel._rust.move_buf_ptr(view, p),
              calls, "move_buf_ptr")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_move_buf_ptr_edges():
    far = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    absolute = [ins(b"\xbf\x34\x01"), ins(b"\xb8\x00\x30"),
                ins(b"\x50", mnemonic="push"),
                ins(b"\x57", mnemonic="push")]
    assert disasm._move_buf_ptr(far, 0) == ("global", 0x134, 3)
    assert disasm._move_buf_ptr(absolute, 0) == (
        "abs", (0x3000, 0x134), 4)
    for tiny in (far, absolute):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm._move_buf_ptr(tiny, p),
              lambda p: _accel._rust.move_buf_ptr(view, p),
              calls, "move_buf_ptr edges")
        with pytest.raises(ValueError):
            disasm._move_buf_ptr(tiny, -1)
        with pytest.raises(BaseException):
            _accel._rust.move_buf_ptr(view, -1)


@NEEDS_S1A
def test_ptr_table_byte_store_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_table_byte_store(insns, p),
              lambda p: _accel._rust.ptr_table_byte_store(view, p),
              calls, "ptr_table_byte_store")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_ptr_table_byte_store_edges():
    arm = [ins(b"\xa1\x34\x01"),
           ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\xc4\xbd\x10\x00", mnemonic="les")]
    hit = arm + [ins(b"\x26\xc6\x45\x02\x09")]
    part = ("ptable", "global", 0x134, 0, 4, 0x10)
    assert disasm.ptr_table_byte_store(hit, 0) == (part, 2, 9, 5)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.ptr_table_byte_store(hit, p),
          lambda p: _accel._rust.ptr_table_byte_store(view, p),
          calls, "ptr_table_byte_store edges")


@NEEDS_S1A
def test_ptr_table_empty_cmp_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_table_empty_cmp(insns, p),
              lambda p: _accel._rust.ptr_table_empty_cmp(view, p),
              calls, "ptr_table_empty_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_ptr_table_empty_cmp_edges():
    arm = [ins(b"\xa1\x34\x01"),
           ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\xc4\xbd\x10\x00", mnemonic="les")]
    hit = arm + [ins(b"\x26\x80\x7d\x02\x00", mnemonic="cmp")]
    part = ("ptable", "global", 0x134, 0, 4, 0x10)
    assert disasm.ptr_table_empty_cmp(hit, 0) == (part, 2, 0, 5)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.ptr_table_empty_cmp(hit, p),
          lambda p: _accel._rust.ptr_table_empty_cmp(view, p),
          calls, "ptr_table_empty_cmp edges")


@NEEDS_S1A
def test_read_bare_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape(("text_readln", "io_check")[o % 2],
                               0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_bare_call(insns, p, maps),
              lambda p: _accel._rust.read_bare_call(view, p, maps),
              calls, "read_bare_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_bare_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_readln", 0, False, ""),
            0x201: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    assert disasm.read_bare_call(hit, 0, maps) == (0x134, 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.read_bare_call(hit, p, maps),
          lambda p: _accel._rust.read_bare_call(view, p, maps),
          calls, "read_bare_call edges")


@NEEDS_S1A
def test_close_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape(("file_close", "io_check")[o % 2],
                               0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.close_call(insns, p, maps),
              lambda p: _accel._rust.close_call(view, p, maps),
              calls, "close_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_close_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_close", 0, False, ""),
            0x201: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    assert disasm.close_call(hit, 0, maps) == (0x134, 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.close_call(hit, p, maps),
          lambda p: _accel._rust.close_call(view, p, maps),
          calls, "close_call edges")


@NEEDS_S1A
def test_far_field_dest_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._far_field_dest(insns, p, total),
              lambda p: _accel._rust.far_field_dest(view, p, total),
              calls, "far_field_dest")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_far_field_dest_edges():
    arm = [ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
           ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
           ins(b"\xc4\xbd\x10\x00", mnemonic="les")]
    hit = arm + [ins(b"\x81\xc7\x06\x00", mnemonic="add")]
    inner = ("counter", "global", 0x134, 0)
    assert disasm._far_field_dest(hit, 0, 6) == (
        (inner, 4, 0x10, 6), 6)
    assert disasm._far_field_dest(arm, 0, 5) == (
        (inner, 4, 0x10, 0), 5)
    # try/except pins: OOB, empty total, over-long total, -1
    assert disasm._far_field_dest(hit, 0, 0) is None
    assert disasm._far_field_dest(hit, 99, 99) is None
    assert disasm._far_field_dest([ins(b"\xb8\x34\x01")], 0, 5) \
        is None
    assert disasm._far_field_dest(hit, -1, 6) is None
    view = view_of(hit)
    assert _accel._rust.far_field_dest(view, 0, 0) is None
    assert _accel._rust.far_field_dest(view, 99, 99) is None
    single = view_of([ins(b"\xb8\x34\x01")])
    assert _accel._rust.far_field_dest(single, 0, 5) is None
    assert _accel._rust.far_field_dest(view, -1, 6) is None
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm._far_field_dest(hit, p, len(hit)),
          lambda p: _accel._rust.far_field_dest(view, p, len(hit)),
          calls, "far_field_dest edges")


@NEEDS_S1A
def test_byte_counter_load_adjust_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in (None, "main"):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._byte_counter_load_adjust(
                      insns, p, scope),
                  lambda p: _accel._rust.byte_counter_load_adjust(
                      view, p, scope),
                  calls, "byte_counter_load_adjust %s" % (scope,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_byte_counter_load_adjust_edges():
    direct = [ins(b"\x8b\x7e\xf8")]
    addw = [ins(b"\x8b\x46\xf8"),
            ins(b"\x05\x0a\x00", mnemonic="add"),
            ins(b"\x8b\xf8")]
    addb = [ins(b"\x8a\x46\xf8"), ins(b"\x30\xe4", mnemonic="xor"),
            ins(b"\x05\x0a\x00", mnemonic="add"),
            ins(b"\x8b\xf8")]
    zero = [ins(b"\x8b\x46\xf8"),
            ins(b"\x05\x00\x00", mnemonic="add"),
            ins(b"\x8b\xf8")]
    assert disasm._byte_counter_load_adjust(direct, 0, "u1") == (
        ("u1", "local", 8), False, 0, 1)
    assert disasm._byte_counter_load_adjust(direct, 0, None) == (
        (None, "local", 8), False, 0, 1)
    assert disasm._byte_counter_load_adjust(direct, 0, "main") \
        is None
    assert disasm._byte_counter_load_adjust(addw, 0, "u1") == (
        ("u1", "local", 8), False, 10, 3)
    assert disasm._byte_counter_load_adjust(addb, 0, "u1") == (
        ("u1", "local", 8), True, 10, 4)
    assert disasm._byte_counter_load_adjust(zero, 0, "u1") is None
    for tiny in (direct, addw, addb, zero):
        view = view_of(tiny)
        for scope in (None, "u1"):
            calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
            check(lambda p: disasm._byte_counter_load_adjust(
                      tiny, p, scope),
                  lambda p: _accel._rust.byte_counter_load_adjust(
                      view, p, scope),
                  calls, "byte_counter_load_adjust edges")


@NEEDS_S1A
def test_assign_local_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("file_assign", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.assign_local_call(insns, p, maps),
              lambda p: _accel._rust.probe_assign_local_call(view, p, maps),
              calls, "assign_local_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_assign_local_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_assign", 0, False, "")}
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.assign_local_call(hit, 0, maps) == (8, 0x555, 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.assign_local_call(hit, p, maps),
          lambda p: _accel._rust.probe_assign_local_call(view, p, maps),
          calls, "assign_local_call edges")
    with pytest.raises(ValueError):
        disasm.assign_local_call(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.probe_assign_local_call(view, -1, maps)


@NEEDS_S1A
def test_widened_byteprod_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._widened_byteprod(insns, p),
              lambda p: _accel._rust.probe_widened_byteprod(view, p),
              calls, "widened_byteprod")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_widened_byteprod_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98", mnemonic="cwde"),
           ins(b"\x8b\xf0"), ins(b"\xd1\xe0", mnemonic="shl"),
           ins(b"\x01\xf0", mnemonic="add"),
           ins(b"\x99", mnemonic="cdq")]
    assert disasm._widened_byteprod(hit, 0) == (0x134, 3, 11)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._widened_byteprod(hit, p),
          lambda p: _accel._rust.probe_widened_byteprod(view, p),
          calls, "widened_byteprod edges")


@NEEDS_S1A
def test_assign_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("file_assign", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.assign_call(insns, p, maps),
              lambda p: _accel._rust.probe_assign_call(view, p, maps),
              calls, "assign_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_assign_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_assign", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
           ins(b"\x0e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.assign_call(hit, 0, maps) == (0x134, 0x555, 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.assign_call(hit, p, maps),
          lambda p: _accel._rust.probe_assign_call(view, p, maps),
          calls, "assign_call edges")


@NEEDS_S1A
def test_and_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.and_chain(insns, p),
              lambda p: _accel._rust.and_chain(view, p),
              calls, "and_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_and_chain_edges():
    rung0 = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x100),
             ins(b"\x74\x03", mnemonic="je", addr=0x105,
                 branch_target=0x10A),
             ins(b"\xe9\x00\x20", mnemonic="jmp", addr=0x107,
                 branch_target=0x500)]
    rung1 = [ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x10A),
             ins(b"\x74\x03", mnemonic="je", addr=0x10F,
                 branch_target=0x114),
             ins(b"\xe9\x00\x20", mnemonic="jmp", addr=0x111,
                 branch_target=0x500)]
    hit = rung0 + rung1 + [ins(b"\x90", mnemonic="nop", addr=0x114)]
    want = ([("mem", 0x144, 10, True, 1, "je", 0x10A, 10),
             ("mem", 0x244, 11, True, 1, "je", 0x114, 10)],
            0x114, 0x500, 20)
    assert disasm.and_chain(hit, 0) == want
    assert disasm.and_chain(rung0 + hit[6:], 0) is None
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.and_chain(hit, p),
          lambda p: _accel._rust.and_chain(view, p),
          calls, "and_chain edges")
    with pytest.raises(ValueError):
        disasm.and_chain(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.and_chain(view, -1)


@NEEDS_S1A
def test_read_local_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    name_sets = (("text_read_str",),
                 ("text_read_str", "io_check"))
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        for names in name_sets:
            maps = {o: HelperShape(names[o % len(names)], 0, False, "")
                    for o in offs}
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._read_local_call(insns, p, maps,
                                                    names),
                  lambda p: _accel._rust.read_local_call(view, p, maps,
                                                         names),
                  calls, "read_local_call %s" % (names,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_local_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("io_check", 0, False, "")}
    names = ("text_read_str", "io_check")
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    assert disasm._read_local_call(hit, 0, maps, names) == (
        0x134, 8, 0xFF, 24)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._read_local_call(hit, p, maps, names),
          lambda p: _accel._rust.read_local_call(view, p, maps, names),
          calls, "read_local_call edges")


@NEEDS_S1A
def test_ptr_str_assign_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_insert", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_str_assign(insns, p, maps),
              lambda p: _accel._rust.ptr_str_assign(view, p, maps),
              calls, "ptr_str_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_ptr_str_assign_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_insert", 0, False, "")}
    hit = [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
           ins(b"\x06", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.ptr_str_assign(hit, 0, maps) == (
        0x134, 0, 0x555, 32, 20)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.ptr_str_assign(hit, p, maps),
          lambda p: _accel._rust.ptr_str_assign(view, p, maps),
          calls, "ptr_str_assign edges")


@NEEDS_S1A
def test_ptr_str_source_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_insert", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_str_source(insns, p, maps),
              lambda p: _accel._rust.ptr_str_source(view, p, maps),
              calls, "ptr_str_source")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_ptr_str_source_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_insert", 0, False, "")}
    hit = [ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
           ins(b"\x06", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xb8\x20\x00"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.ptr_str_source(hit, 0, maps) == (
        0x134, 0x244, 32, 20)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.ptr_str_source(hit, p, maps),
          lambda p: _accel._rust.ptr_str_source(view, p, maps),
          calls, "ptr_str_source edges")


def _ct_body(jt=None, mnemonic="jne", call=False):
    tiny = [ins(b"\x90", mnemonic="nop", addr=0x100),
            ins(b"\x90", mnemonic="nop", addr=0x103),
            ins(b"\x90", mnemonic="nop", addr=0x105),
            ins(b"\x90", mnemonic="nop", addr=0x108)]
    if jt is not None:
        tiny[2] = ins(b"\x75\x10", mnemonic="call" if call else mnemonic,
                      addr=0x105, branch_target=jt)
    return tiny


_CT_ADDRS = {0x100: 0, 0x103: 1, 0x105: 2, 0x108: 3}


@NEEDS_S1A
def test_check_then_body_battery():
    cases = [
        # (tiny, target, body_end, labels, jumpers, exit_ok, past_ok,
        #  want)
        (_ct_body(), 0x108, 0x110, set(), {}, False, False, (2, 3)),
        (_ct_body(), 0x110, 0x110, set(), {}, False, False, (2, 4)),
        (_ct_body(), 0x109, 0x110, set(), {}, False, False, None),
        (_ct_body(), 0x103, 0x110, set(), {}, False, False, None),
        (_ct_body(0x108), 0x108, 0x110, set(), {0x108: [0x105]},
         False, False, (2, 3)),
        (_ct_body(0x200), 0x108, 0x110, set(), {}, False, False,
         None),
        (_ct_body(0x110), 0x108, 0x110, set(), {}, False, False,
         None),
        (_ct_body(0x110), 0x108, 0x110, set(), {}, True, False,
         (2, 3)),
        (_ct_body(0x200, "jmp"), 0x108, 0x110, set(), {}, False,
         True, (2, 3)),
        (_ct_body(0x200), 0x108, 0x110, set(), {}, False, True,
         None),
        (_ct_body(0x200, call=True), 0x108, 0x110, set(), {},
         False, False, (2, 3)),
        (_ct_body(), 0x108, 0x110, {0x105}, {0x105: [0x103]},
         False, False, (2, 3)),
        (_ct_body(), 0x108, 0x110, {0x105}, {0x105: [0x50]},
         False, False, None),
        (_ct_body(), 0x108, 0x110, {0x105}, {0x105: [0x108]},
         False, False, None),
        (_ct_body(), 0x108, 0x110, {0x103}, {0x103: [0x100]},
         False, False, (2, 3)),
        (_ct_body(), 0x108, 0x110, {0x103}, {0x103: [0x50]},
         False, False, None),
        (_ct_body(), 0x110, 0x110, {0x105}, {0x105: [0x200]},
         False, False, (2, 4)),
        # label set also accepts a list on both sides
        (_ct_body(), 0x108, 0x110, [0x105], {0x105: [0x103]},
         False, False, (2, 3)),
    ]
    for tiny, target, end, labels, jumpers, eok, pok, want in cases:
        got_py = disasm.check_then_body(tiny, 0, 2, target, end,
                                        _CT_ADDRS, labels, jumpers,
                                        eok, pok)
        assert got_py == want, (target, labels, jumpers, eok, pok)
        view = view_of(tiny)
        got_rs = _accel._rust.check_then_body(view, 0, 2, target, end,
                                              _CT_ADDRS, labels,
                                              jumpers, eok, pok)
        assert got_rs == want, (target, labels, jumpers, eok, pok)


@NEEDS_S1A
def test_check_then_body_sample():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        by_addr = {insn.addr: n for n, insn in enumerate(insns)}
        jumpers = {}
        for insn in insns:
            if insn.branch_target is not None \
                    and insn.mnemonic != "call":
                jumpers.setdefault(insn.branch_target, []).append(
                    insn.addr)
        labels = set(jumpers)
        for pos in positions(len(insns))[::47]:
            if pos + 5 >= len(insns):
                continue
            for target, end in ((insns[pos + 3].addr,
                                 insns[pos + 5].addr),
                                (insns[pos + 5].addr,
                                 insns[pos + 5].addr)):
                for eok, pok in ((False, False), (True, True)):
                    want = disasm.check_then_body(
                        insns, pos, 2, target, end, by_addr, labels,
                        jumpers, eok, pok)
                    got = _accel._rust.check_then_body(
                        view, pos, 2, target, end, by_addr, labels,
                        jumpers, eok, pok)
                    assert got == want, (pos, target, end, eok, pok)
                    checked += 1
    assert checked > 500


# ---- B9: small leaves ----

@NEEDS_S1A
def test_readln_frame_array_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_str", "text_readln", "io_check")
        maps = {o: HelperShape(names[o % 3], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.readln_frame_array_call(insns, p, maps),
              lambda p: _accel._rust.readln_frame_array_call(
                  view, p, maps),
              calls, "readln_frame_array_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_readln_frame_array_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\xba\x04\x00"), ins(b"\xf7\xe2", mnemonic="mul"),
           ins(b"\x8b\xf8"),
           ins(b"\x8d\xbb\xf0\xff", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    assert disasm.readln_frame_array_call(hit, 0, maps) == (
        0x134, 16, 4, ("global", 0x244), 32, 42)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.readln_frame_array_call(hit, p, maps),
          lambda p: _accel._rust.readln_frame_array_call(view, p,
                                                         maps),
          calls, "readln_frame_array_call edges")


@NEEDS_S1A
def test_read_local_wrappers_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape(
            ("text_read_str", "text_readln", "text_write_close",
             "io_check")[o % 4], 0, False, "") for o in offs}
        for name in ("read_str_local_call", "readln_local_call"):
            pyfn = getattr(disasm, name)
            rsfn = getattr(_accel._rust, name)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: pyfn(insns, p, maps),
                  lambda p: rsfn(view, p, maps),
                  calls, name)
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_local_wrappers_edges():
    from tpdecomp.helpers import HelperShape
    file = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"),
            ins(b"\x8d\x7e\xf8", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
            ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push")]
    tail = lambda a, b, c: [
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, a)),
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, b)),
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, c))]
    maps_ln = {0x200: HelperShape("text_read_str", 0, False, ""),
               0x201: HelperShape("text_readln", 0, False, ""),
               0x202: HelperShape("io_check", 0, False, "")}
    maps_wr = {0x200: HelperShape("text_read_str", 0, False, ""),
               0x203: HelperShape("text_write_close", 0, False, ""),
               0x202: HelperShape("io_check", 0, False, "")}
    hit_ln = file + tail(0x200, 0x201, 0x202)
    hit_wr = file + tail(0x200, 0x203, 0x202)
    assert disasm.readln_local_call(hit_ln, 0, maps_ln) == (
        0x134, 8, 0xFF, 29)
    assert disasm.read_str_local_call(hit_wr, 0, maps_wr) == (
        0x134, 8, 0xFF, 29)
    for name, tiny, maps in (("readln_local_call", hit_ln, maps_ln),
                             ("read_str_local_call", hit_wr,
                              maps_wr)):
        pyfn = getattr(disasm, name)
        rsfn = getattr(_accel._rust, name)
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: pyfn(tiny, p, maps),
              lambda p: rsfn(view, p, maps),
              calls, name + " edges")


@NEEDS_S1A
def test_repeat_bool_end_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.repeat_bool_end(insns, p),
              lambda p: _accel._rust.repeat_bool_end(view, p),
              calls, "repeat_bool_end")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_repeat_bool_end_edges():
    hit = [ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x4000, 0x1234), addr=0x100),
           ins(b"\x08\xc0", mnemonic="or", addr=0x105),
           ins(b"\x74\xf6", mnemonic="je", addr=0x107)]
    assert disasm.repeat_bool_end(hit, 0) == (
        0x4000, 0x1234, 0xFF, 9, "je")
    fwd = [hit[0], hit[1],
           ins(b"\x74\x06", mnemonic="je", addr=0x107)]
    assert disasm.repeat_bool_end(fwd, 0) is None
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.repeat_bool_end(hit, p),
          lambda p: _accel._rust.repeat_bool_end(view, p),
          calls, "repeat_bool_end edges")
    with pytest.raises(ValueError):
        disasm.repeat_bool_end(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.repeat_bool_end(view, -1)


@NEEDS_S1A
def test_read_str_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_str", "text_write_close", "io_check")
        maps = {o: HelperShape(names[o % 3], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_str_call(insns, p, maps),
              lambda p: _accel._rust.read_str_call(view, p, maps),
              calls, "read_str_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_str_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x203: HelperShape("text_write_close", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
           ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x203)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    assert disasm.read_str_call(hit, 0, maps) == (
        0x134, 0x555, 0xFF, 29)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.read_str_call(hit, p, maps),
          lambda p: _accel._rust.read_str_call(view, p, maps),
          calls, "read_str_call edges")


@NEEDS_S1A
def test_repeat_bool_far_end_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.repeat_bool_far_end(insns, p),
              lambda p: _accel._rust.repeat_bool_far_end(view, p),
              calls, "repeat_bool_far_end")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_repeat_bool_far_end_edges():
    hit = [ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x4000, 0x1234), addr=0x100),
           ins(b"\x08\xc0", mnemonic="or", addr=0x105),
           ins(b"\x75\x03", mnemonic="jne", addr=0x107,
               branch_target=0x10C),
           ins(b"\xe9\x38\xff", mnemonic="jmp", addr=0x109,
               branch_target=0x44)]
    assert disasm.repeat_bool_far_end(hit, 0) == (
        0x4000, 0x1234, 0x44, 12, "jne")
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.repeat_bool_far_end(hit, p),
          lambda p: _accel._rust.repeat_bool_far_end(view, p),
          calls, "repeat_bool_far_end edges")
    with pytest.raises(ValueError):
        disasm.repeat_bool_far_end(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.repeat_bool_far_end(view, -1)


@NEEDS_S1A
def test_fillchar_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("fill_char", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.fillchar_call(insns, p, maps),
              lambda p: _accel._rust.fillchar_call(view, p, maps),
              calls, "fillchar_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_fillchar_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("fill_char", 0, False, "")}
    arm = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    call = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))
    imm = arm + [ins(b"\x68\x20\x00", mnemonic="push"),
                 ins(b"\x6a\x09", mnemonic="push"), call]
    reg = arm + [ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
                 ins(b"\xb0\x09"), ins(b"\x50", mnemonic="push"), call]
    assert disasm.fillchar_call(imm, 0, maps) == (
        "global", 0x134, 32, 9, 15)
    assert disasm.fillchar_call(reg, 0, maps) == (
        "global", 0x134, 32, 9, 17)
    for tiny in (imm, reg):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.fillchar_call(tiny, p, maps),
              lambda p: _accel._rust.fillchar_call(view, p, maps),
              calls, "fillchar_call edges")
        with pytest.raises(ValueError):
            disasm.fillchar_call(tiny, -1, maps)
        with pytest.raises(BaseException):
            _accel._rust.fillchar_call(view, -1, maps)


@NEEDS_S1A
def test_move_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("move", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.move_call(insns, p, maps),
              lambda p: _accel._rust.move_call(view, p, maps),
              calls, "move_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_move_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("move", 0, False, "")}
    arm = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    hit = arm + arm + [ins(b"\x68\x20\x00", mnemonic="push"),
                       ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                           far_call=(0x3000, 0x200))]
    assert disasm.move_call(hit, 0, maps) == (
        "global", 0x134, "global", 0x134, 32, 18)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.move_call(hit, p, maps),
          lambda p: _accel._rust.move_call(view, p, maps),
          calls, "move_call edges")
    with pytest.raises(ValueError):
        disasm.move_call(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.move_call(view, -1, maps)


@NEEDS_S1A
def test_readln_farparam_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_str", "text_readln", "io_check")
        maps = {o: HelperShape(names[o % 3], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.readln_farparam_call(insns, p, maps),
              lambda p: _accel._rust.readln_farparam_call(view, p,
                                                          maps),
              calls, "readln_farparam_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_readln_farparam_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xc4\x7e\x04", mnemonic="les"),
           ins(b"\x06", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    assert disasm.readln_farparam_call(hit, 0, maps) == (
        0x134, 4, 0xFF, 29)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.readln_farparam_call(hit, p, maps),
          lambda p: _accel._rust.readln_farparam_call(view, p, maps),
          calls, "readln_farparam_call edges")


@NEEDS_S1A
def test_readln_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_str", "text_readln", "io_check")
        maps = {o: HelperShape(names[o % 3], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.readln_call(insns, p, maps),
              lambda p: _accel._rust.readln_call(view, p, maps),
              calls, "readln_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_readln_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
           ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    assert disasm.readln_call(hit, 0, maps) == (0x134, 0x555, 0xFF, 29)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.readln_call(hit, p, maps),
          lambda p: _accel._rust.readln_call(view, p, maps),
          calls, "readln_call edges")


@NEEDS_S1A
def test_far_slot_write_group_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("text_write_long", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.far_slot_write_group(insns, p, maps),
              lambda p: _accel._rust.far_slot_write_group(view, p,
                                                          maps),
              calls, "far_slot_write_group")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_far_slot_write_group_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_write_long", 0, False, "")}
    call = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))
    byte = [ins(b"\xc4\x7e\x04", mnemonic="les"),
            ins(b"\x26\x8a\x05"), ins(b"\x30\xe4", mnemonic="xor"),
            ins(b"\x31\xd2", mnemonic="xor"),
            ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push"),
            ins(b"\xb8\x06\x00"), ins(b"\x50", mnemonic="push"), call]
    word = [ins(b"\xc4\x7e\x04", mnemonic="les"),
            ins(b"\x26\x8b\x05"),
            ins(b"\x31\xd2", mnemonic="xor"),
            ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push"),
            ins(b"\x31\xc0", mnemonic="xor"),
            ins(b"\x50", mnemonic="push"), call]
    assert disasm.far_slot_write_group(byte, 0, maps) == (4, 6, 21)
    assert disasm.far_slot_write_group(word, 0, maps) == (4, 0, 18)
    for tiny in (byte, word):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.far_slot_write_group(tiny, p, maps),
              lambda p: _accel._rust.far_slot_write_group(view, p,
                                                          maps),
              calls, "far_slot_write_group edges")


@NEEDS_S1A
def test_scaled_index_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in (None, "u1", "main"):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm._scaled_index(insns, p, scope),
                  lambda p: _accel._rust.scaled_index(view, p, scope),
                  calls, "scaled_index %s" % (scope,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_scaled_index_edges():
    imm = [ins(b"\xb8\x04\x00"),
           ins(b"\xf7\x26\x44\x01", mnemonic="mul"),
           ins(b"\x8b\xf8")]
    word = [ins(b"\x8b\x7e\xf8"), ins(b"\xd1\xe7", mnemonic="shl")]
    byte = [ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
            ins(b"\x8b\xf8"), ins(b"\x8b\xf7"),
            ins(b"\xd1\xe7", mnemonic="shl"),
            ins(b"\x01\xf7", mnemonic="add")]
    assert disasm._scaled_index(imm, 0, "u1") == (
        (("u1", "global", 0x144), 4, 3))
    assert disasm._scaled_index(word, 0, "u1") == (
        (("u1", "local", 8), 2, 2))
    assert disasm._scaled_index(byte, 0, None) == (
        ((None, "global", 0x134), 3, 6))
    assert disasm._scaled_index(word, 9, "u1") is None
    for tiny in (imm, word, byte, [ins(b"\xb8\x04\x00")]):
        view = view_of(tiny)
        for scope in (None, "u1"):
            calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
            check(lambda p: disasm._scaled_index(tiny, p, scope),
                  lambda p: _accel._rust.scaled_index(view, p, scope),
                  calls, "scaled_index edges")
    view = view_of(word)
    assert _accel._rust.scaled_index(view, 9, "u1") is None


@NEEDS_S1A
def test_goto_cond_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for forward in (False, True):
            for over_ok in (False, True):
                calls = [(pos,) for pos in positions(len(insns))]
                check(lambda p: disasm.goto_cond(insns, p, forward,
                                                 over_ok),
                      lambda p: _accel._rust.goto_cond(view, p, forward,
                                                      over_ok),
                      calls, "goto_cond %s %s" % (forward, over_ok))
                checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_goto_cond_edges():
    back = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x100),
            ins(b"\x75\x03", mnemonic="jne", addr=0x105,
                branch_target=0x10A),
            ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x107,
                branch_target=0x80)]
    over = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x100),
            ins(b"\x74\x03", mnemonic="je", addr=0x105,
                branch_target=0x10A),
            ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x107,
                branch_target=0x80)]
    fwd = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x100),
           ins(b"\x75\x03", mnemonic="jne", addr=0x105,
               branch_target=0x10A),
           ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x107,
               branch_target=0x300)]
    assert disasm.goto_cond(back, 0) == (
        "mem", 0x144, 10, True, 1, "jne", 0x80, 10)
    assert disasm.goto_cond(back, 0, True) is None
    assert disasm.goto_cond(over, 0, False, True) == (
        "mem", 0x144, 10, True, 1, "je", 0x80, 10)
    assert disasm.goto_cond(over, 0) is None
    assert disasm.goto_cond(fwd, 0, True) == (
        "mem", 0x144, 10, True, 1, "jne", 0x300, 10)
    for tiny in (back, over, fwd):
        view = view_of(tiny)
        for forward in (False, True):
            for over_ok in (False, True):
                calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
                check(lambda p: disasm.goto_cond(tiny, p, forward,
                                                 over_ok),
                      lambda p: _accel._rust.goto_cond(view, p, forward,
                                                      over_ok),
                      calls, "goto_cond edges")


@NEEDS_S1A
def test_read_str_farfield_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_str", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_str_farfield_call(insns, p, maps),
              lambda p: _accel._rust.read_str_farfield_call(view, p,
                                                            maps),
              calls, "read_str_farfield_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_str_farfield_call_edges():
    from tpdecomp.helpers import HelperShape
    file = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"),
            ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
            ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
            ins(b"\xc4\xbd\x10\x00", mnemonic="les"),
            ins(b"\x81\xc7\x06\x00", mnemonic="add"),
            ins(b"\x06", mnemonic="push"), ins(b"\x57", mnemonic="push"),
            ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push")]
    tail = lambda a, b, c: [
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, a)),
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, b)),
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, c))]
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, ""),
            0x203: HelperShape("text_write_close", 0, False, "")}
    part = ("ptable", "global", 0x134, 0, 4, 0x10, 6)
    term = file + tail(0x200, 0x201, 0x202)
    close = file + tail(0x200, 0x203, 0x202)
    assert disasm.read_str_farfield_call(term, 0, maps) == (
        0x134, part, 0xFF, True, 44)
    assert disasm.read_str_farfield_call(close, 0, maps) == (
        0x134, part, 0xFF, False, 44)
    for tiny in (term, close):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.read_str_farfield_call(tiny, p, maps),
              lambda p: _accel._rust.read_str_farfield_call(view, p,
                                                            maps),
              calls, "read_str_farfield_call edges")


def _cte_body(jt=None):
    tiny = [ins(b"\x90", mnemonic="nop", addr=0x100),
            ins(b"\x90", mnemonic="nop", addr=0x103),
            ins(b"\x90", mnemonic="nop", addr=0x105),
            ins(b"\xeb\x04", mnemonic="jmp", addr=0x108,
                branch_target=0x110),
            ins(b"\x90", mnemonic="nop", addr=0x10A),
            ins(b"\x90", mnemonic="nop", addr=0x110)]
    if jt is not None:
        tiny[4] = ins(b"\x75\x10", mnemonic="jne", addr=0x10A,
                      branch_target=jt)
    return tiny


_CTE_ADDRS = {0x100: 0, 0x103: 1, 0x105: 2, 0x108: 3, 0x10A: 4,
              0x110: 5}


@NEEDS_S1A
def test_check_then_else_body_battery():
    cases = [
        # (tiny, nhdr, else_start, body_end, labels, jumpers,
        #  exit_ok, want)
        (_cte_body(), 2, 0x10A, 0x120, set(), {}, False,
         (2, 3, 4, 5)),
        (_cte_body(), 2, 0x10A, 0x110, set(), {}, False,
         (2, 3, 4, 6)),
        (_cte_body(), 3, 0x10A, 0x120, set(), {}, False, None),
        (_cte_body(), 2, 0x10B, 0x120, set(), {}, False, None),
        (_cte_body(0x200), 2, 0x10A, 0x120, set(), {}, False,
         None),
        (_cte_body(0x120), 2, 0x10A, 0x120, set(), {}, False,
         None),
        (_cte_body(0x120), 2, 0x10A, 0x120, set(), {}, True,
         (2, 3, 4, 5)),
        (_cte_body(), 2, 0x10A, 0x120, {0x108}, {0x108: [0x50]},
         False, None),
    ]
    for tiny, nhdr, els, end, labels, jumpers, eok, want in cases:
        got_py = disasm.check_then_else_body(tiny, 0, nhdr, els, end,
                                             _CTE_ADDRS, labels,
                                             jumpers, eok)
        assert got_py == want, (els, labels, jumpers, eok)
        view = view_of(tiny)
        got_rs = _accel._rust.check_then_else_body(
            view, 0, nhdr, els, end, _CTE_ADDRS, labels, jumpers, eok)
        assert got_rs == want, (els, labels, jumpers, eok)


@NEEDS_S1A
def test_check_then_else_body_sample():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        by_addr = {insn.addr: n for n, insn in enumerate(insns)}
        jumpers = {}
        for insn in insns:
            if insn.branch_target is not None \
                    and insn.mnemonic != "call":
                jumpers.setdefault(insn.branch_target, []).append(
                    insn.addr)
        labels = set(jumpers)
        for pos in positions(len(insns))[::47]:
            if pos + 6 >= len(insns):
                continue
            els = insns[pos + 4].addr
            end = insns[pos + 6].addr
            for eok in (False, True):
                want = disasm.check_then_else_body(
                    insns, pos, 2, els, end, by_addr, labels,
                    jumpers, eok)
                got = _accel._rust.check_then_else_body(
                    view, pos, 2, els, end, by_addr, labels,
                    jumpers, eok)
                assert got == want, (pos, els, end, eok)
                checked += 1
    assert checked > 500


# ---- B10: small leaves ----

@NEEDS_S1A
def test_scaled_word_mul_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.scaled_word_mul(insns, p),
              lambda p: _accel._rust.scaled_word_mul(view, p),
              calls, "scaled_word_mul")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_scaled_word_mul_edges():
    hit = [ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
           ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
           ins(b"\xb8\x14\x00"),
           ins(b"\xf7\xa5\xc3\x46", mnemonic="mul")]
    part = ("ifield", ("counter", "global", 0x134, 0), 4, 0x46C3, 2)
    assert disasm.scaled_word_mul(hit, 0) == (part, 20, 6)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.scaled_word_mul(hit, p),
          lambda p: _accel._rust.scaled_word_mul(view, p),
          calls, "scaled_word_mul edges")


@NEEDS_S1A
def test_reset_rewrite_unchecked_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("file_open_reset", "file_open_rewrite")
        maps = {o: HelperShape(names[o % 2], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.reset_rewrite_unchecked(insns, p, maps),
              lambda p: _accel._rust.reset_rewrite_unchecked(view, p,
                                                             maps),
              calls, "reset_rewrite_unchecked")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_reset_rewrite_unchecked_edges():
    from tpdecomp.helpers import HelperShape
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    maps = {0x200: HelperShape("file_open_reset", 0, False, "")}
    maps_w = {0x200: HelperShape("file_open_rewrite", 0, False, "")}
    assert disasm.reset_rewrite_unchecked(hit, 0, maps) == (
        0x134, False, 10)
    assert disasm.reset_rewrite_unchecked(hit, 0, maps_w) == (
        0x134, True, 10)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.reset_rewrite_unchecked(hit, p, maps),
          lambda p: _accel._rust.reset_rewrite_unchecked(view, p,
                                                         maps),
          calls, "reset_rewrite_unchecked edges")


@NEEDS_S1A
def test_str_expr_threaded_copyfn_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("str_copy_fn", "str_append", "str_copy",
                 "str_of_char")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_expr_threaded_copyfn(insns, p,
                                                        maps),
              lambda p: _accel._rust.probe_str_expr_threaded_copyfn(
                  view, p, maps),
              calls, "str_expr_threaded_copyfn")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_expr_threaded_copyfn_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_copy_fn", 0, False, ""),
            0x201: HelperShape("str_append", 0, False, "")}
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xbf\x55\x05"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\xb8\x04\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    inputs = (("mov", 0x555, 5), ("imm", 1, 4, 2), ("imm", 4, 4, 2))
    assert disasm.str_expr_threaded_copyfn(hit, 0, maps) == (
        inputs, 8, 28)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.str_expr_threaded_copyfn(hit, p, maps),
          lambda p: _accel._rust.probe_str_expr_threaded_copyfn(view, p,
                                                          maps),
          calls, "str_expr_threaded_copyfn edges")


@NEEDS_S1A
def test_str_expr_threaded_append_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape(("str_of_char", "str_append")[o % 2],
                               0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_expr_threaded_append(insns, p,
                                                        maps),
              lambda p: _accel._rust.str_expr_threaded_append(
                  view, p, maps),
              calls, "str_expr_threaded_append")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_expr_threaded_append_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_of_char", 0, False, ""),
            0x201: HelperShape("str_append", 0, False, "")}
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xa0\x44\x02"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    assert disasm.str_expr_threaded_append(hit, 0, maps) == (
        ("char", "global", 0x244, 0), 8, 19)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.str_expr_threaded_append(hit, p, maps),
          lambda p: _accel._rust.str_expr_threaded_append(view, p,
                                                          maps),
          calls, "str_expr_threaded_append edges")
    with pytest.raises(ValueError):
        disasm.str_expr_threaded_append(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.str_expr_threaded_append(view, -1, maps)


@NEEDS_S1A
def test_reset_rewrite_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("file_open_reset", "file_open_rewrite", "io_check")
        maps = {o: HelperShape(names[o % 3], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.reset_rewrite_call(insns, p, maps),
              lambda p: _accel._rust.reset_rewrite_call(view, p, maps),
              calls, "reset_rewrite_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_reset_rewrite_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_open_reset", 0, False, ""),
            0x201: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    assert disasm.reset_rewrite_call(hit, 0, maps) == (0x134, False, 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.reset_rewrite_call(hit, p, maps),
          lambda p: _accel._rust.reset_rewrite_call(view, p, maps),
          calls, "reset_rewrite_call edges")


@NEEDS_S1A
def test_str_const_assign_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_insert", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_const_assign(insns, p, maps),
              lambda p: _accel._rust.str_const_assign(view, p, maps),
              calls, "str_const_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_const_assign_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_insert", 0, False, "")}
    hit = [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xbf\x34\x01"),
           ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.str_const_assign(hit, 0, maps) == (
        0x134, 0x555, 0xFF, 19)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.str_const_assign(hit, p, maps),
          lambda p: _accel._rust.str_const_assign(view, p, maps),
          calls, "str_const_assign edges")


@NEEDS_S1A
def test_str_charelem_cmp_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape(("str_of_char", "str_eq")[o % 2],
                               0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_charelem_cmp(insns, p, maps),
              lambda p: _accel._rust.str_charelem_cmp(view, p, maps),
              calls, "str_charelem_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_charelem_cmp_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_of_char", 0, False, ""),
            0x201: HelperShape("str_eq", 0, False, "")}
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xa0\x44\x02"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x500)]
    assert disasm.str_charelem_cmp(hit, 0, maps) == (
        8, ("global", 0x244, 0), ("mov", 0x244), 0x500, 26, "=")
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.str_charelem_cmp(hit, p, maps),
          lambda p: _accel._rust.str_charelem_cmp(view, p, maps),
          calls, "str_charelem_cmp edges")
    with pytest.raises(ValueError):
        disasm.str_charelem_cmp(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.str_charelem_cmp(view, -1, maps)


@NEEDS_S1A
def test_repeat_cond_or_end_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.repeat_cond_or_end(insns, p),
              lambda p: _accel._rust.repeat_cond_or_end(view, p),
              calls, "repeat_cond_or_end")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_repeat_cond_or_end_edges():
    rung0 = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x200),
             ins(b"\x7c\x10", mnemonic="jl", addr=0x205,
                 branch_target=0x211)]
    rung1 = [ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x207),
             ins(b"\x7c\x10", mnemonic="jl", addr=0x20C,
                 branch_target=0x211),
             ins(b"\xe9\x00\xf0", mnemonic="jmp", addr=0x20E,
                 branch_target=0x100)]
    hit = rung0 + rung1
    want = ([("mem", 0x144, 10, True, 1, "jl", 0x211, 0),
             ("mem", 0x244, 11, True, 1, "jl", 0x211, 0)],
            0x100, 0x211, 17)
    assert disasm.repeat_cond_or_end(hit, 0) == want
    assert disasm.repeat_cond_or_end(rung1, 0) is None
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.repeat_cond_or_end(hit, p),
          lambda p: _accel._rust.repeat_cond_or_end(view, p),
          calls, "repeat_cond_or_end edges")
    with pytest.raises(ValueError):
        disasm.repeat_cond_or_end(hit, -1)
    with pytest.raises(BaseException):
        _accel._rust.repeat_cond_or_end(view, -1)


@NEEDS_S1A
def test_reset_rewrite_sized_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("file_open_reset_untyped", "file_open_rewrite_untyped")
        maps = {o: HelperShape(names[o % 2], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.reset_rewrite_sized_call(insns, p, maps),
              lambda p: _accel._rust.reset_rewrite_sized_call(view, p,
                                                              maps),
              calls, "reset_rewrite_sized_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_reset_rewrite_sized_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_open_reset_untyped", 0, False,
                               "")}
    arm = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    call = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))
    imm = arm + [ins(b"\x6a\x08", mnemonic="push"), call]
    reg = arm + [ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
                 call]
    assert disasm.reset_rewrite_sized_call(imm, 0, maps) == (
        0x134, False, 8, 12)
    assert disasm.reset_rewrite_sized_call(reg, 0, maps) == (
        0x134, False, 32, 14)
    for tiny in (imm, reg):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.reset_rewrite_sized_call(tiny, p, maps),
              lambda p: _accel._rust.reset_rewrite_sized_call(view, p,
                                                              maps),
              calls, "reset_rewrite_sized_call edges")


@NEEDS_S1A
def test_random_byte_self_op_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_byte_self_op(insns, p, maps),
              lambda p: _accel._rust.random_byte_self_op(view, p,
                                                         maps),
              calls, "random_byte_self_op")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_byte_self_op_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("random_limit", 0, False, "")}
    head = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200)),
            ins(b"\x8b\xd0")]
    glob = head + [ins(b"\xa0\x34\x01"),
                   ins(b"\x30\xe4", mnemonic="xor"),
                   ins(b"\x03\xc2", mnemonic="add"),
                   ins(b"\xa2\x34\x01")]
    local = head + [ins(b"\x8a\x46\xf8"),
                    ins(b"\x30\xe4", mnemonic="xor"),
                    ins(b"\x2b\xc2", mnemonic="sub"),
                    ins(b"\x88\x46\xf8")]
    assert disasm.random_byte_self_op(glob, 0, maps) == (
        "global", 0x134, 10, "+", 21)
    assert disasm.random_byte_self_op(local, 0, maps) == (
        "local", 8, 10, "-", 21)
    for tiny in (glob, local):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.random_byte_self_op(tiny, p, maps),
              lambda p: _accel._rust.random_byte_self_op(view, p,
                                                         maps),
              calls, "random_byte_self_op edges")
        with pytest.raises(ValueError):
            disasm.random_byte_self_op(tiny, -1, maps)
        with pytest.raises(BaseException):
            _accel._rust.random_byte_self_op(view, -1, maps)


@NEEDS_S1A
def test_read_int_plaintable_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_int", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_int_plaintable_call(insns, p,
                                                        maps),
              lambda p: _accel._rust.read_int_plaintable_call(view, p,
                                                              maps),
              calls, "read_int_plaintable_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_int_plaintable_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_int", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x8b\xd0"),
           ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\x8b\xf8"), ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\x89\x95\x10\x00"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    part = ("table", "global", 0x244, 0, 2, 0x10)
    assert disasm.read_int_plaintable_call(hit, 0, maps) == (
        0x134, part, True, 35)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.read_int_plaintable_call(hit, p, maps),
          lambda p: _accel._rust.read_int_plaintable_call(view, p,
                                                          maps),
          calls, "read_int_plaintable_call edges")


@NEEDS_S1A
def test_read_int_wordcell_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_int", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_int_wordcell_call(insns, p, maps),
              lambda p: _accel._rust.read_int_wordcell_call(view, p,
                                                            maps),
              calls, "read_int_wordcell_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_int_wordcell_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_int", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x8b\xc8"),
           ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
           ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
           ins(b"\x89\x8d\x10\x00"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    inner = ("counter", "global", 0x134, 0)
    part = ("ifield", inner, 4, 0x10, 2)
    assert disasm.read_int_wordcell_call(hit, 0, maps) == (
        0x134, part, True, 36)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.read_int_wordcell_call(hit, p, maps),
          lambda p: _accel._rust.read_int_wordcell_call(view, p, maps),
          calls, "read_int_wordcell_call edges")


@NEEDS_S1A
def test_indexed_str_assign_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_insert", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.indexed_str_assign(insns, p, maps),
              lambda p: _accel._rust.indexed_str_assign(view, p, maps),
              calls, "indexed_str_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_indexed_str_assign_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_insert", 0, False, "")}
    hit = [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\xba\x04\x00"), ins(b"\xf7\xe2", mnemonic="mul"),
           ins(b"\x8b\xf8"), ins(b"\x81\xc7\x10\x00", mnemonic="add"),
           ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    assert disasm.indexed_str_assign(hit, 0, maps) == (
        0x555, ("global", 0x134), 4, 0x10, 0xFF, 32)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.indexed_str_assign(hit, p, maps),
          lambda p: _accel._rust.indexed_str_assign(view, p, maps),
          calls, "indexed_str_assign edges")
    with pytest.raises(ValueError):
        disasm.indexed_str_assign(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.indexed_str_assign(view, -1, maps)


@NEEDS_S1A
def test_random_int_self_op_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_int_self_op(insns, p, maps),
              lambda p: _accel._rust.random_int_self_op(view, p, maps),
              calls, "random_int_self_op")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_int_self_op_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("random_limit", 0, False, "")}
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x31\xd2", mnemonic="xor"), ins(b"\x8b\xc8"),
           ins(b"\x8b\xda"), ins(b"\xa1\x34\x01"),
           ins(b"\x99", mnemonic="cwd"), ins(b"\x03\xc1",
                                              mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc"), ins(b"\xa3\x34\x01")]
    assert disasm.random_int_self_op(hit, 0, maps) == (
        "global", 0x134, 10, "+", 26)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.random_int_self_op(hit, p, maps),
          lambda p: _accel._rust.random_int_self_op(view, p, maps),
          calls, "random_int_self_op edges")
    with pytest.raises(ValueError):
        disasm.random_int_self_op(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.random_int_self_op(view, -1, maps)


@NEEDS_S1A
def test_read_char_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_char", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_char_call(insns, p, maps),
              lambda p: _accel._rust.read_char_call(view, p, maps),
              calls, "read_char_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_char_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_char", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, ""),
            0x203: HelperShape("text_write_close", 0, False, "")}
    file = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))]
    tail = lambda a, b: [
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, a)),
        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
            far_call=(0x3000, b))]
    glob = file + [ins(b"\xa2\x34\x01")] + tail(0x201, 0x202)
    frame = file + [ins(b"\x88\x46\xf8")] + tail(0x203, 0x202)
    assert disasm.read_char_call(glob, 0, maps) == (
        0x134, ("global", 0x134), True, 23)
    assert disasm.read_char_call(frame, 0, maps) == (
        0x134, ("frame", 8), False, 23)
    for tiny in (glob, frame):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.read_char_call(tiny, p, maps),
              lambda p: _accel._rust.read_char_call(view, p, maps),
              calls, "read_char_call edges")


# ---- B11: small leaves ----

@NEEDS_S1A
def test_string_op_text_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.string_op_text(insns[p]),
              lambda p: _accel._rust.string_op_text(view, p),
              calls, "string_op_text")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_string_op_text_edges():
    tiny = [ins(b"\xf3\xa4", mnemonic="rep movsb"),
            ins(b"\xa4", mnemonic="movsb"),
            ins(b"\xf3\xa4", mnemonic="movsb"),
            ins(b"\x90", mnemonic="nop"),
            ins(b"\x26\xf3\xa4", mnemonic="rep movsb"),
            ins(b"\xf2\xae", mnemonic="repne scasb")]
    want = ["rep movsb", "movsb", None, None, None, "repne scasb"]
    view = view_of(tiny)
    for pos, exp in enumerate(want):
        assert disasm.string_op_text(tiny[pos]) == exp, pos
        assert _accel._rust.string_op_text(view, pos) == exp, pos
    assert _accel._rust.string_op_text(view, -1) == want[-1]


@NEEDS_S1A
def test_word_const_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_const_assign(insns[p]),
              lambda p: _accel._rust.probe_word_const_assign(view, p),
              calls, "word_const_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_const_assign_edges():
    tiny = [ins(b"\xc7\x06\x34\x01\x0a\x00"),
            ins(b"\xc7\x06\x34\x01\x0a\x00", reloc=True),
            ins(b"\xc7\x06\x34\x01"),
            ins(b"\xc7\x46\xf8\x0a\x00")]
    want = [(0x134, 10), None, None, None]
    view = view_of(tiny)
    for pos, exp in enumerate(want):
        assert disasm.word_const_assign(tiny[pos]) == exp, pos
        assert _accel._rust.probe_word_const_assign(view, pos) == exp, pos


@NEEDS_S1A
def test_trivial_arg_text_battery():
    names = {0x134: ("G", "integer"), 0x200: ("W", "word"),
             0x300: ("B", "byte")}
    cases = [((), ""),
             ((("imm", 42),), "42"),
             ((("imm", -7),), "-7"),
             ((("longvar", 0x134),), "G"),
             ((("longvar", 0x200),), None),
             ((("var", 0x200),), "W"),
             ((("var", 0x134),), "G"),
             ((("var", 0x300),), None),
             ((("var", 0x999),), None)]
    for args, exp in cases:
        assert disasm.trivial_arg_text(args, names) == exp, args
        assert _accel._rust.trivial_arg_text(list(args), names) == \
            exp, args


@NEEDS_S1A
def test_str_expr_calldef_sweep():
    from tpdecomp.helpers import HelperShape  # noqa: F401
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts = {i.branch_target for i in insns
                  if i.branch_target is not None}
        rets = {t: 4 * ((t % 3) + 1) for t in starts}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_expr_calldef(insns, p, starts,
                                                rets, {}, None),
              lambda p: _accel._rust.str_expr_calldef(view, p, starts,
                                                      rets, {}, None),
              calls, "str_expr_calldef")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_expr_calldef_edges():
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push", op_str="ss"),
           ins(b"\x57", mnemonic="push", op_str="di"),
           ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100)]
    starts = {0x100}
    rets = {0x100: 4}
    assert disasm.str_expr_calldef(hit, 0, starts, rets, {},
                                   None) == (
        8, 0x100, [("far", 2, 0)], 8)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.str_expr_calldef(hit, p, starts, rets, {},
                                            None),
          lambda p: _accel._rust.str_expr_calldef(view, p, starts,
                                                  rets, {}, None),
          calls, "str_expr_calldef edges")
    with pytest.raises(ValueError):
        disasm.str_expr_calldef(hit, -1, starts, rets, {}, None)
    with pytest.raises(BaseException):
        _accel._rust.str_expr_calldef(view, -1, starts, rets, {},
                                      None)


@NEEDS_S1A
def test_str_pair_cmp_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_eq", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_pair_cmp(insns, p, maps),
              lambda p: _accel._rust.str_pair_cmp(view, p, maps),
              calls, "str_pair_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_pair_cmp_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_eq", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x500)]
    assert disasm.str_pair_cmp(hit, 0, maps) == (
        ("mov", 0x134), ("mov", 0x244), 0x500, 17, "=")
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.str_pair_cmp(hit, p, maps),
          lambda p: _accel._rust.str_pair_cmp(view, p, maps),
          calls, "str_pair_cmp edges")


@NEEDS_S1A
def test_writeln_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_write_str", "text_writeln", "io_check")
        maps = {o: HelperShape(names[o % 3], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.writeln_call(insns, p, maps),
              lambda p: _accel._rust.probe_writeln_call(view, p, maps),
              calls, "writeln_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_writeln_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_write_str", 0, False, ""),
            0x201: HelperShape("text_writeln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
           ins(b"\x0e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    assert disasm.writeln_call(hit, 0, maps) == (0x134, 0x555, 28)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.writeln_call(hit, p, maps),
          lambda p: _accel._rust.probe_writeln_call(view, p, maps),
          calls, "writeln_call edges")


@NEEDS_S1A
def test_word_table_idx_cmp_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_table_idx_cmp(insns, p),
              lambda p: _accel._rust.word_table_idx_cmp(view, p),
              calls, "word_table_idx_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_word_table_idx_cmp_edges():
    word = [ins(b"\x8b\x7e\xf8"),
            ins(b"\xd1\xe7", mnemonic="shl"),
            ins(b"\x83\xbd\x10\x00\x0a", mnemonic="cmp", addr=0x200),
            ins(b"\x75\x03", mnemonic="jne", addr=0x205,
                branch_target=0x20A),
            ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x207,
                branch_target=0x300)]
    byte = [ins(b"\x8b\x7e\xf8"),
            ins(b"\x80\xbd\x10\x00\x0a", mnemonic="cmp", addr=0x200),
            ins(b"\x75\x03", mnemonic="jne", addr=0x205,
                branch_target=0x209),
            ins(b"\xeb\x05", mnemonic="jmp", addr=0x207,
                branch_target=0x300)]
    assert disasm.word_table_idx_cmp(word, 0) == (
        8, False, "word", 0x10, 10, 0x300, "=", "jne", 15)
    assert disasm.word_table_idx_cmp(byte, 0) == (
        8, False, "byte", 0x10, 10, 0x300, "=", "jne", 12)
    for tiny in (word, byte):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.word_table_idx_cmp(tiny, p),
              lambda p: _accel._rust.word_table_idx_cmp(view, p),
              calls, "word_table_idx_cmp edges")


@NEEDS_S1A
def test_sweep_table_uses_sweep():
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in (None, "u1", "main"):
            want = disasm.sweep_table_uses(insns, scope)
            got = _accel._rust.sweep_table_uses(view, scope)
            assert got == want, (path, scope)


@NEEDS_S1A
def test_sweep_table_uses_edges():
    mul = [ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\xba\x04\x00"), ins(b"\xf7\xe2", mnemonic="mul"),
           ins(b"\x8b\xf8"), ins(b"\x81\xc7\x10\x00", mnemonic="add")]
    shl = [ins(b"\xa1\x34\x01"), ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\x83\xc7\x10", mnemonic="add")]
    bare = [ins(b"\x90", mnemonic="nop")]
    assert disasm.sweep_table_uses([], "u1") == []
    assert disasm.sweep_table_uses(mul, "u1") == [
        (("u1", "global", 0x134), 4, 0x10, 6)]
    for tiny in ([], mul, shl, bare):
        view = view_of(tiny)
        for scope in (None, "u1"):
            assert _accel._rust.sweep_table_uses(view, scope) == \
                disasm.sweep_table_uses(tiny, scope), (tiny, scope)


@NEEDS_S1A
def test_val_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("str_of_char", "val_core")
        maps = {o: HelperShape(names[o % 2], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.val_call(insns, p, maps),
              lambda p: _accel._rust.val_call(view, p, maps),
              calls, "val_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_val_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("val_core", 0, False, ""),
            0x201: HelperShape("str_of_char", 0, False, "")}
    plain = [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
             ins(b"\x57", mnemonic="push"),
             ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
             ins(b"\x57", mnemonic="push"),
             ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                 far_call=(0x3000, 0x200)),
             ins(b"\xa3\x44\x02")]
    char = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
            ins(b"\xa0\x44\x02"), ins(b"\x50", mnemonic="push"),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x201)),
            ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200)),
            ins(b"\xa3\x44\x02")]
    assert disasm.val_call(plain, 0, maps) == (
        ("word", 0x244), ("global", 0x134), ("lit", 0x555), 18)
    assert disasm.val_call(char, 0, maps) == (
        ("word", 0x244), ("global", 0x134),
        ("char", 8, "global", 0x244, 0), 27)
    for tiny in (plain, char):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.val_call(tiny, p, maps),
              lambda p: _accel._rust.val_call(view, p, maps),
              calls, "val_call edges")
        with pytest.raises(ValueError):
            disasm.val_call(tiny, -1, maps)
        with pytest.raises(BaseException):
            _accel._rust.val_call(view, -1, maps)


@NEEDS_S1A
def test_write_mixed_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_write_long", "text_write_str",
                 "text_write_char", "text_write_close", "io_check")
        maps = {o: HelperShape(names[o % 5], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.write_mixed_call(insns, p, maps),
              lambda p: _accel._rust.write_mixed_call(view, p, maps),
              calls, "write_mixed_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_write_mixed_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_write_long", 0, False, ""),
            0x201: HelperShape("text_write_str", 0, False, ""),
            0x203: HelperShape("text_write_char", 0, False, ""),
            0x204: HelperShape("text_write_close", 0, False, ""),
            0x205: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xa1\x44\x02"), ins(b"\x99", mnemonic="cdq"),
           ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push"),
           ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\xa1\x54\x03"), ins(b"\x99", mnemonic="cdq"),
           ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push"),
           ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\xb0\x41"), ins(b"\x50", mnemonic="push"),
           ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x203)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x204)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x205))]
    assert disasm.write_mixed_call(hit, 0, maps) == (
        0x134, 0x244, 0x555, 0x354, 0x41, 67)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.write_mixed_call(hit, p, maps),
          lambda p: _accel._rust.write_mixed_call(view, p, maps),
          calls, "write_mixed_call edges")
    with pytest.raises(IndexError):
        disasm.write_mixed_call(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.write_mixed_call(view, -1, maps)


@NEEDS_S1A
def test_read_str_tablecell_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_str", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_str_tablecell_call(insns, p, maps),
              lambda p: _accel._rust.read_str_tablecell_call(view, p,
                                                             maps),
              calls, "read_str_tablecell_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_str_tablecell_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_str", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
           ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
           ins(b"\x81\xc7\x10\x00", mnemonic="add"),
           ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    part = ("table", "global", 0x134, 0, 4, 0x10)
    assert disasm.read_str_tablecell_call(hit, 0, maps) == (
        0x134, part, 0xFF, True, 40)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.read_str_tablecell_call(hit, p, maps),
          lambda p: _accel._rust.read_str_tablecell_call(view, p,
                                                         maps),
          calls, "read_str_tablecell_call edges")


@NEEDS_S1A
def test_write_int_plaintable_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_write_long", "text_writeln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.write_int_plaintable_call(insns, p,
                                                         maps),
              lambda p: _accel._rust.write_int_plaintable_call(view, p,
                                                               maps),
              calls, "write_int_plaintable_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_write_int_plaintable_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_write_long", 0, False, ""),
            0x201: HelperShape("text_writeln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\x8b\xf8"), ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\x8b\x85\x10\x00"),
           ins(b"\x99", mnemonic="cwd"),
           ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push"),
           ins(b"\xb8\x06\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    part = ("table", "global", 0x244, 0, 2, 0x10)
    assert disasm.write_int_plaintable_call(hit, 0, maps) == (
        0x134, part, True, True, 6, 40)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.write_int_plaintable_call(hit, p, maps),
          lambda p: _accel._rust.write_int_plaintable_call(view, p,
                                                           maps),
          calls, "write_int_plaintable_call edges")


@NEEDS_S1A
def test_param_copy_sequence_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.param_copy_sequence(insns, p),
              lambda p: _accel._rust.param_copy_sequence(view, p),
              calls, "param_copy_sequence")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_param_copy_sequence_edges():
    head = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
            ins(b"\xc5\xb6\x06\x00", mnemonic="lds")]
    tail = [ins(b"\xac", mnemonic="lodsb"),
            ins(b"\xaa", mnemonic="stosb"),
            ins(b"\x91", mnemonic="xchg"),
            ins(b"\x30\xed", mnemonic="xor"),
            ins(b"\xf3\xa4", mnemonic="rep movsb")]
    open_ = head + tail
    clamp = head + [ins(b"\xac", mnemonic="lodsb"),
                    ins(b"\x3c\x0a", mnemonic="cmp"),
                    ins(b"\x72\x02", mnemonic="jb"),
                    ins(b"\xb0\x0a")] + tail[1:]
    assert disasm.param_copy_sequence(open_, 0) == (6, 8, 14, 7, None)
    assert disasm.param_copy_sequence(clamp, 0) == (6, 8, 20, 10, 10)
    for tiny in (open_, clamp):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.param_copy_sequence(tiny, p),
              lambda p: _accel._rust.param_copy_sequence(view, p),
              calls, "param_copy_sequence edges")
        with pytest.raises(IndexError):
            disasm.param_copy_sequence(tiny, -1)
        with pytest.raises(BaseException):
            _accel._rust.param_copy_sequence(view, -1)


@NEEDS_S1A
def test_random_arith_tail_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for stop_at, no_zero in ((None, False), (None, True),
                                 (len(insns) // 2, False)):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.random_arith_tail(insns, p, stop_at,
                                                     no_zero),
                  lambda p: _accel._rust.random_arith_tail(view, p,
                                                           stop_at,
                                                           no_zero),
                  calls, "random_arith_tail %s %s" % (stop_at,
                                                      no_zero))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_arith_tail_edges():
    hit = [ins(b"\x40", mnemonic="inc"),
           ins(b"\x05\x0a\x00", mnemonic="add"),
           ins(b"\xd1\xe0", mnemonic="shl"),
           ins(b"\xf7\x26\x44\x01", mnemonic="mul")]
    ops = [("inc",), ("add", 10, None), ("shl",), ("mul", 0x144)]
    assert disasm.random_arith_tail(hit, 0) == (ops, 10)
    assert disasm.random_arith_tail(hit, 0, 2) == (ops[:2], 4)
    zero = [ins(b"\x31\xd2", mnemonic="xor")] + hit
    assert disasm.random_arith_tail(zero, 0, None, True) == (ops, 12)
    assert disasm.random_arith_tail(
        [ins(b"\x90", mnemonic="nop")], 0) is None
    assert disasm.random_arith_tail(
        [ins(b"\x05\x01\x00", mnemonic="add")], 0) is None
    assert disasm.random_arith_tail(hit, -1) == (
        [("mul", 0x144), ("inc",), ("add", 10, None), ("shl",),
         ("mul", 0x144)], 4)
    for tiny in (hit, zero):
        view = view_of(tiny)
        for stop_at, no_zero in ((None, False), (None, True),
                                 (2, False)):
            calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
            check(lambda p: disasm.random_arith_tail(tiny, p, stop_at,
                                                     no_zero),
                  lambda p: _accel._rust.random_arith_tail(view, p,
                                                           stop_at,
                                                           no_zero),
                  calls, "random_arith_tail edges")
    view = view_of(hit)
    assert _accel._rust.random_arith_tail(view, -1, None,
                                          False) == (
        [("mul", 0x144), ("inc",), ("add", 10, None), ("shl",),
         ("mul", 0x144)], 4)


@NEEDS_S1A
def test_read_int_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_int", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_int_call(insns, p, maps),
              lambda p: _accel._rust.read_int_call(view, p, maps),
              calls, "read_int_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_int_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_int", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    file = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))]
    tail = [ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x201)),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x202))]
    word = file + [ins(b"\xa3\x44\x02")] + tail
    long = file + [ins(b"\xa3\x44\x02"),
                   ins(b"\x89\x16\x46\x02")] + tail
    byte = file + [ins(b"\xa2\x44\x02")] + tail
    assert disasm.read_int_call(word, 0, maps) == (
        0x134, ("word", 0x244), True, 23)
    assert disasm.read_int_call(long, 0, maps) == (
        0x134, ("long", 0x244), True, 27)
    assert disasm.read_int_call(byte, 0, maps) == (
        0x134, ("byte", 0x244), True, 23)
    for tiny in (word, long, byte):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.read_int_call(tiny, p, maps),
              lambda p: _accel._rust.read_int_call(view, p, maps),
              calls, "read_int_call edges")


# ---- B12: small leaves ----

@NEEDS_S1A
def test_pas_text_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._pas_text(insns[p]),
              lambda p: _accel._rust.pas_text(view, p),
              calls, "pas_text")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_pas_text_edges():
    tiny = [ins(b"\x99", mnemonic="cdq"),
            ins(b"\x98", mnemonic="cwde"),
            ins(b"\xd7", mnemonic="xlatb"),
            ins(b"\xcc", mnemonic="int3"),
            ins(b"\xf3\xa4", mnemonic="rep movsb",
                op_str="byte ptr es:[di]"),
            ins(b"\x8b\x46\xf8", mnemonic="mov",
                op_str="ax, word ptr [bp-8]")]
    want = ["cwd", "cbw", "xlat", "int 3", "rep movsb",
            "mov ax, word ptr [bp-8]"]
    view = view_of(tiny)
    for pos, exp in enumerate(want):
        assert disasm._pas_text(tiny[pos]) == exp, pos
        assert _accel._rust.pas_text(view, pos) == exp, pos


@NEEDS_S1A
def test_long_const_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_const_assign(insns, p),
              lambda p: _accel._rust.long_const_assign(view, p),
              calls, "long_const_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_const_assign_edges():
    hit = [ins(b"\xc7\x06\x34\x01\xe8\x03"),
           ins(b"\xc7\x06\x36\x01\x01\x00")]
    neg = [ins(b"\xc7\x06\x34\x01\xff\xff"),
           ins(b"\xc7\x06\x36\x01\xff\xff")]
    assert disasm.long_const_assign(hit, 0) == (0x134, 66536, 12)
    assert disasm.long_const_assign(neg, 0) == (0x134, -1, 12)
    for tiny in (hit, neg):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.long_const_assign(tiny, p),
              lambda p: _accel._rust.long_const_assign(view, p),
              calls, "long_const_assign edges")


@NEEDS_S1A
def test_str_expr_append_calldef_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts = {i.branch_target for i in insns
                  if i.branch_target is not None}
        rets = {t: 4 * ((t % 3) + 1) for t in starts}
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("str_append", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_expr_append_calldef(
                  insns, p, starts, rets, maps, None),
              lambda p: _accel._rust.str_expr_append_calldef(
                  view, p, starts, rets, maps, None),
              calls, "str_expr_append_calldef")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_expr_append_calldef_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_append", 0, False, "")}
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push", op_str="ss"),
           ins(b"\x57", mnemonic="push", op_str="di"),
           ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))]
    starts = {0x100}
    rets = {0x100: 4}
    assert disasm.str_expr_append_calldef(hit, 0, starts, rets, maps,
                                          None) == (
        ("call", 0x100, [("far", 2, 0)]), 13)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.str_expr_append_calldef(hit, p, starts,
                                                   rets, maps, None),
          lambda p: _accel._rust.str_expr_append_calldef(
              view, p, starts, rets, maps, None),
          calls, "str_expr_append_calldef edges")


@NEEDS_S1A
def test_param_copy_prologue_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.param_copy_prologue(insns, p),
              lambda p: _accel._rust.param_copy_prologue(view, p),
              calls, "param_copy_prologue")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_param_copy_prologue_edges():
    copy = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
            ins(b"\xc5\xb6\x06\x00", mnemonic="lds"),
            ins(b"\xac", mnemonic="lodsb"),
            ins(b"\xaa", mnemonic="stosb"),
            ins(b"\x91", mnemonic="xchg"),
            ins(b"\x30\xed", mnemonic="xor"),
            ins(b"\xf3\xa4", mnemonic="rep movsb")]
    hit = [ins(b"\x8c\xd3"), ins(b"\x8e\xc3"), ins(b"\x8c\xdb"),
           ins(b"\xfc", mnemonic="cld")] + copy + \
        [ins(b"\x8e\xdb", mnemonic="mov")]
    assert disasm.param_copy_prologue(hit, 0) == (
        ((6, 8, None),), 23)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.param_copy_prologue(hit, p),
          lambda p: _accel._rust.param_copy_prologue(view, p),
          calls, "param_copy_prologue edges")


@NEEDS_S1A
def test_str_callres_cmp_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts = {i.branch_target for i in insns
                  if i.branch_target is not None}
        rets = {t: 4 * ((t % 3) + 1) for t in starts}
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape("str_eq", 0, False, "") for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_callres_cmp(insns, p, starts, rets,
                                               maps, None),
              lambda p: _accel._rust.str_callres_cmp(view, p, starts,
                                                     rets, maps, None),
              calls, "str_callres_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_callres_cmp_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_eq", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push", op_str="ss"),
           ins(b"\x57", mnemonic="push", op_str="di"),
           ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x75\x10", mnemonic="jne", branch_target=0x500)]
    starts = {0x100}
    rets = {0x100: 4}
    assert disasm.str_callres_cmp(hit, 0, starts, rets, maps,
                                  None) == (
        ("mov", 0x134), 8, 0x100, [("far", 2, 3)], 3, 0x500, 20,
        "=")
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.str_callres_cmp(hit, p, starts, rets, maps,
                                           None),
          lambda p: _accel._rust.str_callres_cmp(view, p, starts,
                                                 rets, maps, None),
          calls, "str_callres_cmp edges")


@NEEDS_S1A
def test_db_note_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        labels = {i.branch_target: "L%x" % i.branch_target
                  for i in insns if i.branch_target is not None}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.db_note(insns[p], labels),
              lambda p: _accel._rust.db_note(view, p, labels, None,
                                             None),
              calls, "db_note")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_db_note_edges():
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    cases = [
        (ins(b"\x90", mnemonic="nop"), {}, None, None, None),
        (ins(b"\x90", mnemonic="nop", reloc=True), {}, None, None,
         "segment reloc, emitted as data"),
        (lcall, {}, None, None, "far transfer, emitted as data"),
        (lcall, {}, 0x3000, {0x200: "Halt"},
         "far transfer to System.Halt, emitted as data"),
        (lcall, {}, 0x3000, {}, "far transfer, emitted as data"),
        (ins(b"\x75\x10", mnemonic="jne", branch_target=0x500), {},
         None, None, "no label at target, emitted as data"),
        (ins(b"\x75\x10", mnemonic="jne", branch_target=0x500),
         {0x500: "L1"}, None, None, None),
        (ins(b"\xd6", mnemonic="salc"), {}, None, None,
         "mnemonic rejected by TPC, emitted as data"),
    ]
    for entry, labels, seg, fars, exp in cases:
        assert disasm.db_note(entry, labels, seg, fars) == exp, entry
        view = view_of([entry])
        assert _accel._rust.db_note(view, 0, labels, seg, fars) == \
            exp, entry


@NEEDS_S1A
def test_basm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        labels = {i.branch_target: "L%x" % i.branch_target
                  for i in insns if i.branch_target is not None}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.basm(insns[p], labels, None),
              lambda p: _accel._rust.basm(view, p, labels, None, None,
                                          None, None, None, None),
              calls, "basm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_basm_edges():
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    mov = ins(b"\x8b\x46\xf8", mnemonic="mov",
              op_str="ax, word ptr [bp-8]")
    jcc = ins(b"\x75\x10", mnemonic="jne", branch_target=0x500)
    hexed = ins(b"\xb8\x34\x01", mnemonic="mov", op_str="ax, 0x134")
    nop = ins(b"\x90", mnemonic="nop")
    assert disasm.basm(mov, {}, None) == "mov ax, word ptr [bp-8]"
    assert disasm.basm(lcall, {}, None) == \
        "call far Seg3000_0200h { far reloc: not assemblable as-is }"
    assert disasm.basm(lcall, {}, 0x3000, None, {0x200: "Halt"}) == \
        "call far System_0200h { far reloc: not assemblable as-is }"
    assert disasm.basm(jcc, {0x500: "L1"}, None) == "jne L1"
    assert disasm.basm(jcc, {}, None) == \
        "jne { target outside reconstructed block }"
    assert disasm.basm(hexed, {}, None) == "mov ax, 134h"
    assert disasm.basm(nop, {}, None) == "nop { no known lifting exists }"
    units = {0x3000: ("seg", "CRT")}
    entries = {0x3000: {0x200: "Halt"}}
    assert disasm.basm(lcall, {}, 0x3000, units, {0x200: "Halt"},
                       entries) == "call Halt  { System.Halt }"
    assert disasm.basm(lcall, {}, None, units) == "call CRT + 0200h"
    syms = {0x101: 0x134}
    names = {0x134: "Foo"}
    reg = ins(b"\xb8\x34\x01", mnemonic="mov", addr=0x100,
              op_str="ax, 134h")
    assert disasm.basm(reg, {}, None, None, None, None, syms,
                       names) == "mov ax, offset Foo"
    cases = [
        (mov, ({}, None, None, None, None, None, None)),
        (lcall, ({}, None, None, None, None, None, None)),
        (lcall, ({}, 0x3000, None, {0x200: "Halt"}, None, None,
                 None)),
        (jcc, ({0x500: "L1"}, None, None, None, None, None, None)),
        (jcc, ({}, None, None, None, None, None, None)),
        (hexed, ({}, None, None, None, None, None, None)),
        (nop, ({}, None, None, None, None, None, None)),
        (lcall, ({}, 0x3000, units, {0x200: "Halt"}, entries, None,
                 None)),
        (lcall, ({}, None, units, None, None, None, None)),
        (reg, ({}, None, None, None, None, syms, names)),
    ]
    for entry, rest in cases:
        labels, seg, units, fars, entries, syms, names = rest
        want = disasm.basm(entry, labels, seg, units, fars, entries,
                            syms, names)
        view = view_of([entry])
        got = _accel._rust.basm(view, 0, labels, seg, units, fars,
                                entries, syms, names)
        assert got == want, entry


@NEEDS_S1A
def test_form_db_reason_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._form_db_reason(insns[p]),
              lambda p: _accel._rust.form_db_reason(view, p),
              calls, "form_db_reason")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_form_db_reason_edges():
    db = "emitted as data"
    tiny = [ins(b"\xd6", mnemonic="salc"),
            ins(b"\xd4\x0a", mnemonic="aam", op_str="0x0a"),
            ins(b"\xd4\x80", mnemonic="aam", op_str="0x80"),
            ins(b"\x64\x8b\x00", mnemonic="mov",
                op_str="ax, fs:[bx]"),
            ins(b"\x66\x90", mnemonic="nop"),
            ins(b"\xd9\xc0", mnemonic="fld"),
            ins(b"\x0f\x84", mnemonic="je"),
            ins(b"\x6c", mnemonic="insb"),
            ins(b"\x60", mnemonic="pusha"),
            ins(b"\x8b\xc8", mnemonic="mov"),
            ins(b"\x89\xc8", mnemonic="mov"),
            ins(b"\x81\xc0\x05\x00", mnemonic="add"),
            ins(b"\x8b\x86\x05\x00", mnemonic="mov"),
            ins(b"\x26\x75\x10", mnemonic="jne",
                branch_target=0x50),
            ins(b"\x90", mnemonic="nop", op_str=""),
            ins(b"\xd4\x0a", mnemonic="aam", op_str="garbage"),
            ins(b"\xd4\x0a", mnemonic="aam", op_str="1_0"),
            ins(b"\x26\x8b\x06\x34\x01", mnemonic="mov",
                op_str="ax, es:[134h]"),
            ins(b"\xd4\x80", mnemonic="aam", op_str="8_0"),
            ins(b"\xd4\x80", mnemonic="aam", op_str="0x_80"),
            ins(b"\xd4\x80", mnemonic="aam", op_str="0x__80"),
            ins(b"\xd4\x80", mnemonic="aam", op_str=" 0x80 "),
            ins(b"\xd4\x80", mnemonic="aam", op_str="-0x80"),
            ins(b"\x36\x8b\x46\xf8", mnemonic="mov",
                op_str="ax, word ptr ss:[bp - 8]"),
            ins(b"\x3e\x8b\x06\x34\x01", mnemonic="mov",
                op_str="ax, word ptr ds:[134h]"),
            ins(b"\x26\x8b\x46\xf8", mnemonic="mov",
                op_str="ax, word ptr es:[bp - 8]")]
    want = ["mnemonic rejected by TPC, " + db,
            None,
            "aam/aad operand over 7Fh, " + db,
            "fs:/gs: override, " + db,
            "80386 form, " + db,
            "x87 form, " + db,
            "80286+ form, " + db,
            "needs G+ directive, " + db,
            "80186+ form, " + db,
            "non-canonical direction, " + db,
            None,
            "word immediate TPC would shorten, " + db,
            "displacement TPC would shorten, " + db,
            "redundant segment prefix, " + db,
            None, None, None, None,
            "aam/aad operand over 7Fh, " + db,
            "aam/aad operand over 7Fh, " + db,
            None,
            "aam/aad operand over 7Fh, " + db,
            None,
            "redundant segment prefix, " + db,
            "redundant segment prefix, " + db,
            None]
    view = view_of(tiny)
    assert len(want) == len(tiny)
    for pos, exp in enumerate(want):
        assert disasm._form_db_reason(tiny[pos]) == exp, pos
        assert _accel._rust.form_db_reason(view, pos) == exp, pos


@NEEDS_S1A
def test_seek_const_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("file_seek", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.seek_const_call(insns, p, maps),
              lambda p: _accel._rust.seek_const_call(view, p, maps),
              calls, "seek_const_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_seek_const_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("file_seek", 0, False, "")}
    arm = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    call = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))
    mov = arm + [ins(b"\xb8\x00\x00"), ins(b"\x50", mnemonic="push"),
                 ins(b"\x6a\x08", mnemonic="push"), call]
    xor = arm + [ins(b"\x31\xd2", mnemonic="xor"),
                 ins(b"\x52", mnemonic="push"),
                 ins(b"\x31\xc0", mnemonic="xor"),
                 ins(b"\x50", mnemonic="push"), call]
    assert disasm.seek_const_call(mov, 0, maps) == (0x134, 8, 16)
    assert disasm.seek_const_call(xor, 0, maps) == (0x134, 0, 16)
    for tiny in (mov, xor):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.seek_const_call(tiny, p, maps),
              lambda p: _accel._rust.seek_const_call(view, p, maps),
              calls, "seek_const_call edges")


@NEEDS_S1A
def test_delete_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_delete", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.delete_call(insns, p, maps),
              lambda p: _accel._rust.delete_call(view, p, maps),
              calls, "delete_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_delete_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_delete", 0, False, "")}
    words = [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
             ins(b"\xb8\x04\x00"), ins(b"\x50", mnemonic="push"),
             ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                 far_call=(0x3000, 0x200))]
    lea = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"),
           ins(b"\x57", mnemonic="push")] + words
    split = [ins(b"\x06", mnemonic="push"),
             ins(b"\x57", mnemonic="push")] + words
    assert disasm.delete_call(lea, 0, maps) == (
        "lea", 8, "imm", 1, "imm", 4, 18)
    assert disasm.delete_call(split, 0, maps) == (
        "split", 0, "imm", 1, "imm", 4, 15)
    for tiny in (lea, split):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.delete_call(tiny, p, maps),
              lambda p: _accel._rust.delete_call(view, p, maps),
              calls, "delete_call edges")


@NEEDS_S1A
def test_sweep_table_bounds_sweep():
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in (None, "u1", "main"):
            want = disasm.sweep_table_bounds(insns, scope)
            got = _accel._rust.sweep_table_bounds(view, scope)
            assert got == want, (path, scope)


@NEEDS_S1A
def test_sweep_table_bounds_edges():
    pair = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
            ins(b"\x74\x03", mnemonic="je", branch_target=0x50)]
    assert disasm.sweep_table_bounds(pair, "u1") == {
        ("u1", "global", 0x144): 10}
    assert disasm.sweep_table_bounds([], "u1") == {}
    for tiny in ([], pair):
        view = view_of(tiny)
        for scope in (None, "u1"):
            assert _accel._rust.sweep_table_bounds(view, scope) == \
                disasm.sweep_table_bounds(tiny, scope)


@NEEDS_S1A
def test_read_int_tablecell_call_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("text_read_int", "text_readln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.read_int_tablecell_call(insns, p, maps),
              lambda p: _accel._rust.read_int_tablecell_call(view, p,
                                                             maps),
              calls, "read_int_tablecell_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_read_int_tablecell_call_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("text_read_int", 0, False, ""),
            0x201: HelperShape("text_readln", 0, False, ""),
            0x202: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\x8a\xc8"),
           ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\xba\x04\x00"), ins(b"\xf7\xe2", mnemonic="mul"),
           ins(b"\x8b\xf8"), ins(b"\x88\x8d\x10\x00"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202))]
    part = ("table", "global", 0x244, 0, 4, 0x10)
    assert disasm.read_int_tablecell_call(hit, 0, maps) == (
        0x134, part, True, 38)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.read_int_tablecell_call(hit, p, maps),
          lambda p: _accel._rust.read_int_tablecell_call(view, p,
                                                         maps),
          calls, "read_int_tablecell_call edges")


@NEEDS_S1A
def test_long_arith_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_arith_assign(insns, p),
              lambda p: _accel._rust.long_arith_assign(view, p),
              calls, "long_arith_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_arith_assign_edges():
    zero = [ins(b"\x31\xc0", mnemonic="xor"),
            ins(b"\xa3\x34\x01"), ins(b"\xa3\x36\x01")]
    const = [ins(b"\xa1\x34\x01"), ins(b"\x8b\x16\x36\x01"),
             ins(b"\x05\x0a\x00", mnemonic="add"),
             ins(b"\x83\xd2\x00", mnemonic="adc"),
             ins(b"\xa3\x34\x01"), ins(b"\x89\x16\x36\x01")]
    var = [ins(b"\xa1\x55\x05"), ins(b"\x99", mnemonic="cwd"),
           ins(b"\x03\x06\x34\x01", mnemonic="add"),
           ins(b"\x13\x16\x36\x01", mnemonic="adc"),
           ins(b"\xa3\x34\x01"), ins(b"\x89\x16\x36\x01")]
    assert disasm.long_arith_assign(zero, 0) == (
        0x134, 0x134, "=", None, True, None, 8)
    assert disasm.long_arith_assign(const, 0) == (
        0x134, 0x134, "+", 10, True, None, 20)
    assert disasm.long_arith_assign(var, 0) == (
        0x134, 0x555, "+", None, False, "integer", 19)
    view = view_of(zero)
    calls = [(pos,) for pos in range(-1, len(zero) + 1)]
    check(lambda p: disasm.long_arith_assign(zero, p),
          lambda p: _accel._rust.long_arith_assign(view, p),
          calls, "long_arith_assign edges")
    for tiny in (const, var):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(0, len(tiny) + 1)]
        check(lambda p: disasm.long_arith_assign(tiny, p),
              lambda p: _accel._rust.long_arith_assign(view, p),
              calls, "long_arith_assign edges")
        with pytest.raises(ValueError):
            disasm.long_arith_assign(tiny, -1)
        with pytest.raises(BaseException):
            _accel._rust.long_arith_assign(view, -1)
    ovf = [ins(b"\xa1\xfe\xff"), ins(b"\x8b\x16\x00\x00"),
           ins(b"\x05\x0a\x00", mnemonic="add"),
           ins(b"\x83\xd2\x00", mnemonic="adc"),
           ins(b"\xa3\xfe\xff"), ins(b"\x89\x16\x00\x00")]
    with pytest.raises(OverflowError):
        disasm.long_arith_assign(ovf, 0)
    with pytest.raises(BaseException):
        _accel._rust.long_arith_assign(view_of(ovf), 0)


@NEEDS_S1A
def test_expr_store_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.expr_store_assign(insns, p),
              lambda p: _accel._rust.expr_store_assign(view, p),
              calls, "expr_store_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_expr_store_assign_edges():
    hit = [ins(b"\xa1\x34\x01", addr=0x100),
           ins(b"\xf7\x26\x44\x02", mnemonic="mul", addr=0x103),
           ins(b"\x03\x06\x54\x03", mnemonic="add", addr=0x107),
           ins(b"\xa3\x64\x04", addr=0x10B)]
    ops = (("mul", 0x244), ("addv", 0x354))
    assert disasm.expr_store_assign(hit, 0) == (
        0x464, ("var", 0x134), ops, 14)
    fold = [ins(b"\xa1\x34\x01", addr=0x100),
            ins(b"\x40", mnemonic="inc", addr=0x103),
            ins(b"\x40", mnemonic="inc", addr=0x104),
            ins(b"\xa3\x64\x04", addr=0x105)]
    assert disasm.expr_store_assign(fold, 0) == (
        0x464, ("var", 0x134), (("add", 2),), 8)
    for tiny in (hit, fold):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.expr_store_assign(tiny, p),
              lambda p: _accel._rust.expr_store_assign(view, p),
              calls, "expr_store_assign edges")


@NEEDS_S1A
def test_real_trunc_group_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("int_to_real", "real_div", "real_mul", "real_trunc",
                 "text_write_long", "text_writeln", "text_write_close",
                 "io_check")
        maps = {o: HelperShape(names[o % 8], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.real_trunc_group(insns, p, maps),
              lambda p: _accel._rust.real_trunc_group(view, p, maps),
              calls, "real_trunc_group")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_real_trunc_group_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("int_to_real", 0, False, ""),
            0x201: HelperShape("real_div", 0, False, ""),
            0x202: HelperShape("real_trunc", 0, False, ""),
            0x203: HelperShape("text_write_long", 0, False, ""),
            0x204: HelperShape("text_writeln", 0, False, ""),
            0x205: HelperShape("io_check", 0, False, "")}
    hit = [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\xb9\x01\x00"), ins(b"\xbe\x02\x00"),
           ins(b"\xbf\x03\x00"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x202)),
           ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push"),
           ins(b"\x31\xc0", mnemonic="xor"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x203)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x204)),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x205))]
    group = ("realtrunc", ("int", 0x134), "/",
             b"\x01\x00\x02\x00\x03\x00", 0)
    assert disasm.real_trunc_group(hit, 0, maps) == (group, 38)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.real_trunc_group(hit, p, maps),
          lambda p: _accel._rust.real_trunc_group(view, p, maps),
          calls, "real_trunc_group edges")


# ---- B13: random subsystem ----

def _rand_maps(*names):
    from tpdecomp.helpers import HelperShape
    return {0x200 + k: HelperShape(name, 0, False, "")
            for k, name in enumerate(names)}


def _rand_lcall(off=0x200):
    return ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, off))


@NEEDS_S1A
def test_random_head_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._random_head(insns, p, maps),
              lambda p: _accel._rust.random_head(view, p, maps),
              calls, "random_head")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_head_edges():
    maps = _rand_maps("random_limit")
    helper = ("helper", "random_limit")
    push = ins(b"\x50", mnemonic="push")
    call = _rand_lcall()
    cases = [
        ([ins(b"\xb8\x0a\x00"), push, call],
         ("imm", 10, 0, 0, 0, helper, 9)),
        ([ins(b"\xa1\x34\x01"),
          ins(b"\xd1\xe0", mnemonic="shl"), push, call],
         ("mem", 0x134, 1, 0, 0, helper, 11)),
        ([ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
          push, call],
         ("byte", 0x134, 0, 0, 0, helper, 11)),
        ([ins(b"\xa0\x34\x01"), ins(b"\x98", mnemonic="cbw"),
          push, call],
         ("cbwbyte", 0x134, 0, 0, 0, helper, 10)),
        ([ins(b"\xff\x36\x34\x01", mnemonic="push"), call],
         ("varpush", 0x134, 0, 0, 0, helper, 9)),
        ([ins(b"\xff\x76\xf8", mnemonic="push"), call],
         ("frame", 8, 0, 0, 0, helper, 8)),
        ([ins(b"\xff\x76\x08", mnemonic="push"), call],
         ("local", 8, 0, 0, 0, helper, 8)),
        ([push, call],
         ("regax", 0, 0, 0, 0, helper, 6)),
        ([ins(b"\xb8\x0a\x00"), push, call,
          ins(b"\x40", mnemonic="inc"),
          ins(b"\x05\x05\x00", mnemonic="add")],
         ("imm", 10, 0, 0, 6, helper, 13)),
        ([ins(b"\xa1\x34\x01"),
          ins(b"\x05\x05\x00", mnemonic="add"), push, call],
         ("mem", 0x134, 0, 5, 0, helper, 12)),
        ([ins(b"\xb8\x0a\x00"), push,
          ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
              far_call=(0x4000, 0x1234))],
         ("imm", 10, 0, 0, 0, ("far", 0x4000, 0x1234), 9)),
        ([ins(b"\xb8\x0a\x00"), push,
          ins(b"\xe8\x00\x10", mnemonic="call",
              branch_target=0x100)],
         ("imm", 10, 0, 0, 0, ("near", 0x100), 7)),
        ([ins(b"\xb8\x0a\x00"), push,
          ins(b"\x0e", mnemonic="push"),
          ins(b"\xe8\x00\x10", mnemonic="call",
              branch_target=0x100)],
         ("imm", 10, 0, 0, 0, ("manual", 0x100), 8)),
    ]
    for tiny, exp in cases:
        assert disasm._random_head(tiny, 0, maps) == exp, tiny
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm._random_head(tiny, p, maps),
              lambda p: _accel._rust.random_head(view, p, maps),
              calls, "random_head edges")


@NEEDS_S1A
def test_long_random_leaf_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._long_random_leaf(insns, p, maps),
              lambda p: _accel._rust.long_random_leaf(view, p, maps),
              calls, "long_random_leaf")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_random_leaf_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor")]
    assert disasm._long_random_leaf(hit, 0, maps) == (
        "imm", 10, 0, 0, 0, 11)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._long_random_leaf(hit, p, maps),
          lambda p: _accel._rust.long_random_leaf(view, p, maps),
          calls, "long_random_leaf edges")


@NEEDS_S1A
def test_stashed_random_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._stashed_random(insns, p, maps),
              lambda p: _accel._rust.stashed_random(view, p, maps),
              calls, "stashed_random")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_stashed_random_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda")]
    assert disasm._stashed_random(hit, 0, maps) == (
        "imm", 10, 0, ("helper", "random_limit"), 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm._stashed_random(hit, p, maps),
          lambda p: _accel._rust.stashed_random(view, p, maps),
          calls, "stashed_random edges")


@NEEDS_S1A
def test_far_slot_random_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.far_slot_random(insns, p, maps),
              lambda p: _accel._rust.far_slot_random(view, p, maps),
              calls, "far_slot_random")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_far_slot_random_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(),
           ins(b"\xc4\x7e\x04", mnemonic="les"),
           ins(b"\x26\x89\x05")]
    assert disasm.far_slot_random(hit, 0, maps) == (
        4, "word", 10, False, 0, ("helper", "random_limit"), 15)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.far_slot_random(hit, p, maps),
          lambda p: _accel._rust.far_slot_random(view, p, maps),
          calls, "far_slot_random edges")


@NEEDS_S1A
def test_random_call_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_call(insns, p, maps),
              lambda p: _accel._rust.random_call(view, p, maps),
              calls, "random_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_call_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\xa3\x44\x02")]
    assert disasm.random_call(hit, 0, maps) == (
        0x244, 10, False, 0, ("helper", "random_limit"), 12)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_call(hit, p, maps),
          lambda p: _accel._rust.random_call(view, p, maps),
          calls, "random_call edges")


@NEEDS_S1A
def test_random_call_push_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_call_push(insns, p, maps),
              lambda p: _accel._rust.random_call_push(view, p, maps),
              calls, "random_call_push")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_call_push_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x50", mnemonic="push")]
    assert disasm.random_call_push(hit, 0, maps) == (
        "imm", 10, 0, 10)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_call_push(hit, p, maps),
          lambda p: _accel._rust.random_call_push(view, p, maps),
          calls, "random_call_push edges")


@NEEDS_S1A
def test_random_cond_cmp_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_cond_cmp(insns, p, maps),
              lambda p: _accel._rust.random_cond_cmp(view, p, maps),
              calls, "random_cond_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_cond_cmp_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x3d\x05\x00", mnemonic="cmp")]
    assert disasm.random_cond_cmp(hit, 0, maps) == (
        "imm", 10, 0, 5, 12)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_cond_cmp(hit, p, maps),
          lambda p: _accel._rust.random_cond_cmp(view, p, maps),
          calls, "random_cond_cmp edges")


@NEEDS_S1A
def test_random_divmod_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_divmod(insns, p, maps),
              lambda p: _accel._rust.random_divmod(view, p, maps),
              calls, "random_divmod")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_divmod_edges():
    maps = _rand_maps("random_limit")
    head = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
            _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor")]
    div = head + [ins(b"\xb9\x06\x00"),
                  ins(b"\xf7\xf1", mnemonic="div")]
    mod = div + [ins(b"\x92", mnemonic="xchg")]
    mem = head + [ins(b"\x31\xd2", mnemonic="xor"),
                  ins(b"\xf7\x36\x44\x02", mnemonic="div")]
    assert disasm.random_divmod(div, 0, maps) == (
        "imm", 10, 0, "div", ("imm", 6), 16)
    assert disasm.random_divmod(mod, 0, maps) == (
        "imm", 10, 0, "mod", ("imm", 6), 17)
    assert disasm.random_divmod(mem, 0, maps) == (
        "imm", 10, 0, "div", ("mem", 0x244), 13)
    for tiny in (div, mod, mem):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.random_divmod(tiny, p, maps),
              lambda p: _accel._rust.random_divmod(view, p, maps),
              calls, "random_divmod edges")


@NEEDS_S1A
def test_random_feed_trunc_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_feed_trunc(insns, p, maps),
              lambda p: _accel._rust.random_feed_trunc(view, p, maps),
              calls, "random_feed_trunc")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_feed_trunc_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor")]
    assert disasm.random_feed_trunc(hit, 0, maps) == (10, False, 0, 11)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_feed_trunc(hit, p, maps),
          lambda p: _accel._rust.random_feed_trunc(view, p, maps),
          calls, "random_feed_trunc edges")


@NEEDS_S1A
def test_random_frame_call_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_frame_call(insns, p, maps),
              lambda p: _accel._rust.random_frame_call(view, p, maps),
              calls, "random_frame_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_frame_call_edges():
    maps = _rand_maps("random_limit")
    word = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
            _rand_lcall(), ins(b"\x89\x46\xf8")]
    byte = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
            _rand_lcall(), ins(b"\x88\x46\xf8")]
    assert disasm.random_frame_call(word, 0, maps) == (
        8, 2, "imm", 10, 0, 12)
    assert disasm.random_frame_call(byte, 0, maps) == (
        8, 1, "imm", 10, 0, 12)
    for tiny in (word, byte):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.random_frame_call(tiny, p, maps),
              lambda p: _accel._rust.random_frame_call(view, p, maps),
              calls, "random_frame_call edges")


@NEEDS_S1A
def test_random_rev_sub_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_rev_sub(insns, p, maps),
              lambda p: _accel._rust.random_rev_sub(view, p, maps),
              calls, "random_rev_sub")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_rev_sub_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x8b\xd0"),
           ins(b"\xb8\x20\x00"),
           ins(b"\x2b\xc2", mnemonic="sub")]
    assert disasm.random_rev_sub(hit, 0, maps) == (
        "imm", 10, ("imm", 32), "-", 16)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_rev_sub(hit, p, maps),
          lambda p: _accel._rust.random_rev_sub(view, p, maps),
          calls, "random_rev_sub edges")


@NEEDS_S1A
def test_random_seed_store_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_seed_store(insns, p, maps),
              lambda p: _accel._rust.random_seed_store(view, p, maps),
              calls, "random_seed_store")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_seed_store_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\xa3\x44\x02"), ins(b"\x89\x16\x46\x02")]
    assert disasm.random_seed_store(hit, 0, maps) == (
        0x244, "imm", 10, 0, 18)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_seed_store(hit, p, maps),
          lambda p: _accel._rust.random_seed_store(view, p, maps),
          calls, "random_seed_store edges")


@NEEDS_S1A
def test_random_two_call_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_two_call(insns, p, maps),
              lambda p: _accel._rust.random_two_call(view, p, maps),
              calls, "random_two_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_two_call_edges():
    maps = _rand_maps("random_limit")
    first = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
             _rand_lcall()]
    second = [ins(b"\xb8\x14\x00"), ins(b"\x50", mnemonic="push"),
              _rand_lcall()]
    hit = first + [ins(b"\x50", mnemonic="push")] + second + \
        [ins(b"\x5a", mnemonic="pop"),
         ins(b"\x03\xc2", mnemonic="add")]
    assert disasm.random_two_call(hit, 0, maps) == (
        ("imm", 10, 0), ("imm", 20, 0), "add", 22)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.random_two_call(hit, p, maps),
          lambda p: _accel._rust.random_two_call(view, p, maps),
          calls, "random_two_call edges")


# ---- B14: random leaves, chains, sweeps ----

@NEEDS_S1A
def test_long_random_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_random_assign(insns, p, maps),
              lambda p: _accel._rust.long_random_assign(view, p, maps),
              calls, "long_random_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_random_assign_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xa1\x34\x01"), ins(b"\xd1\xe0", mnemonic="shl"),
           ins(b"\x50", mnemonic="push"), _rand_lcall(),
           ins(b"\x31\xd2", mnemonic="xor"), ins(b"\x8b\xc8"),
           ins(b"\x8b\xda"), ins(b"\xa1\x44\x02"),
           ins(b"\x99", mnemonic="cdq"),
           ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc"), ins(b"\xa3\x44\x02")]
    assert disasm.long_random_assign(hit, 0, maps) == (
        0x244, 0x134, ("helper", "random_limit"), 28)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.long_random_assign(hit, p, maps),
          lambda p: _accel._rust.long_random_assign(view, p, maps),
          calls, "long_random_assign edges")


@NEEDS_S1A
def test_long_sub_call_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_sub_call_assign(insns, p, maps),
              lambda p: _accel._rust.long_sub_call_assign(view, p,
                                                          maps),
              calls, "long_sub_call_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_sub_call_assign_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
           ins(b"\xa1\x44\x02"), ins(b"\x8b\x16\x46\x02"),
           ins(b"\x2b\xc1", mnemonic="sub"),
           ins(b"\x1b\xd3", mnemonic="sbb"),
           ins(b"\xa3\x44\x02"), ins(b"\x89\x16\x46\x02")]
    assert disasm.long_sub_call_assign(hit, 0, maps) == (
        0x244, "imm", 10, ("helper", "random_limit"), 33)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.long_sub_call_assign(hit, p, maps),
          lambda p: _accel._rust.long_sub_call_assign(view, p, maps),
          calls, "long_sub_call_assign edges")


@NEEDS_S1A
def test_long_sub_random_assign_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("random_limit", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_sub_random_assign(insns, p, maps),
              lambda p: _accel._rust.long_sub_random_assign(view, p,
                                                            maps),
              calls, "long_sub_random_assign")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_sub_random_assign_edges():
    maps = _rand_maps("random_limit")
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x98", mnemonic="cwde"),
           ins(b"\x8b\xf0"), ins(b"\xd1\xe0", mnemonic="shl"),
           ins(b"\x99", mnemonic="cdq"),
           ins(b"\x52", mnemonic="push"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           _rand_lcall(), ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
           ins(b"\xa1\x44\x02"), ins(b"\x99", mnemonic="cdq"),
           ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc"),
           ins(b"\x59", mnemonic="pop"), ins(b"\x5b", mnemonic="pop"),
           ins(b"\x2b\xc1", mnemonic="sub"),
           ins(b"\x1b\xd3", mnemonic="sbb"), ins(b"\xa3\x54\x03")]
    assert disasm.long_sub_random_assign(hit, 0, maps) == (
        0x354, "", 0x244, 0, "imm", 10, 0,
        ("helper", "random_limit"), 0x134, 2, 43)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.long_sub_random_assign(hit, p, maps),
          lambda p: _accel._rust.long_sub_random_assign(view, p,
                                                        maps),
          calls, "long_sub_random_assign edges")


@NEEDS_S1A
def test_sweep_byte_uses_sweep():
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        for scope in (None, "u1", "main"):
            want = disasm.sweep_byte_uses(insns, scope)
            got = _accel._rust.sweep_byte_uses(view, scope)
            assert got == want, (path, scope)


@NEEDS_S1A
def test_sweep_byte_uses_edges():
    hit = [ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\x8b\xf8"),
           ins(b"\x80\xbd\x10\x00\x0a", mnemonic="cmp")]
    assert disasm.sweep_byte_uses(hit, "u1") == [
        (("u1", "global", 0x134), 0x10, 3, "byte")]
    assert disasm.sweep_byte_uses([], "u1") == []
    for tiny in ([], hit):
        view = view_of(tiny)
        for scope in (None, "u1"):
            assert _accel._rust.sweep_byte_uses(view, scope) == \
                disasm.sweep_byte_uses(tiny, scope)


@NEEDS_S1A
def test_block_transfer_call_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        from tpdecomp.helpers import HelperShape
        names = ("file_block_read", "file_block_write")
        maps = {o: HelperShape(names[o % 2], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.block_transfer_call(insns, p, maps),
              lambda p: _accel._rust.block_transfer_call(view, p,
                                                         maps),
              calls, "block_transfer_call")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_block_transfer_call_edges():
    from tpdecomp.helpers import HelperShape
    file = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    buf = [ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    plain = file + buf + [ins(b"\x6a\x08", mnemonic="push"),
                          ins(b"\x31\xc0", mnemonic="xor"),
                          ins(b"\x50", mnemonic="push"),
                          ins(b"\x50", mnemonic="push"),
                          ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                              far_call=(0x3000, 0x200))]
    res = file + buf + [ins(b"\x6a\x08", mnemonic="push"),
                        ins(b"\xbf\x54\x03"),
                        ins(b"\x1e", mnemonic="push"),
                        ins(b"\x57", mnemonic="push"),
                        ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                            far_call=(0x3000, 0x201))]
    maps = {0x200: HelperShape("file_block_read", 0, False, ""),
            0x201: HelperShape("file_block_write", 0, False, "")}
    assert disasm.block_transfer_call(plain, 0, maps) == (
        0x134, False, "global", 0x244, 8, None, None, 21)
    assert disasm.block_transfer_call(res, 0, maps) == (
        0x134, True, "global", 0x244, 8, "global", 0x354, 22)
    for tiny in (plain, res):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.block_transfer_call(tiny, p, maps),
              lambda p: _accel._rust.block_transfer_call(view, p,
                                                         maps),
              calls, "block_transfer_call edges")


@NEEDS_S1A
def test_case_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.case_chain(insns, p),
              lambda p: _accel._rust.case_chain(view, p),
              calls, "case_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_case_chain_edges():
    hit = [ins(b"\x3d\x01\x00", mnemonic="cmp", addr=0x100),
           ins(b"\x75\x04", mnemonic="jne", addr=0x103,
               branch_target=0x109),
           ins(b"\x90", mnemonic="nop", addr=0x105),
           ins(b"\xeb\x18", mnemonic="jmp", addr=0x106,
               branch_target=0x120),
           ins(b"\x3d\x02\x00", mnemonic="cmp", addr=0x109),
           ins(b"\x75\x12", mnemonic="jne", addr=0x10C,
               branch_target=0x120),
           ins(b"\x90", mnemonic="nop", addr=0x120)]
    want = (((1, False, 0x100, 0x105, 0x106, 0x106),
             (2, False, 0x109, 0x10E, 0x120, None)),
            0x120, None, 0x20)
    assert disasm.case_chain(hit, 0) == want
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.case_chain(hit, p),
          lambda p: _accel._rust.case_chain(view, p),
          calls, "case_chain edges")


@NEEDS_S1A
def test_str_expr_chain_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("str_copy", "str_copy_fn", "str_append", "str_insert",
                 "str_of_char", "str_upcase")
        maps = {o: HelperShape(names[o % 6], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_expr_chain(insns, p, maps),
              lambda p: _accel._rust.str_expr_chain(view, p, maps, None,
                                                    None, None),
              calls, "str_expr_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_expr_chain_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_copy", 0, False, ""),
            0x201: HelperShape("str_insert", 0, False, "")}
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
           ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200)),
           ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x201))]
    assert disasm.str_expr_chain(hit, 0, maps) == (
        8, [("src", "lit", 0x555, 5)], "mov", 0x244, 0xFF, 29)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.str_expr_chain(hit, p, maps),
          lambda p: _accel._rust.str_expr_chain(view, p, maps, None,
                                                None, None),
          calls, "str_expr_chain edges")


@NEEDS_S1A
def test_str_eq_cmp_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_eq", 0, False, "") for o in offs}
        for local in (False, True):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_eq_cmp(insns, p, maps, local),
                  lambda p: _accel._rust.str_eq_cmp(view, p, maps,
                                                    local, None),
                  calls, "str_eq_cmp %s" % (local,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_eq_cmp_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_eq", 0, False, "")}
    glob = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
            ins(b"\x0e", mnemonic="push"), ins(b"\x57", mnemonic="push"),
            ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200)),
            ins(b"\x75\x10", mnemonic="jne", branch_target=0x500)]
    frame = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
             ins(b"\x16", mnemonic="push"), ins(b"\x57", mnemonic="push"),
             ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
             ins(b"\x57", mnemonic="push"),
             ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                 far_call=(0x3000, 0x200)),
             ins(b"\x74\x10", mnemonic="je", branch_target=0x500)]
    assert disasm.str_eq_cmp(glob, 0, maps) == (
        0x134, 0x555, 0x500, 17, "=")
    assert disasm.str_eq_cmp(frame, 0, maps, True) == (
        8, 0x555, 0x500, 17, "<>")
    for tiny, local in ((glob, False), (frame, True)):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.str_eq_cmp(tiny, p, maps, local),
              lambda p: _accel._rust.str_eq_cmp(view, p, maps, local,
                                                None),
              calls, "str_eq_cmp edges")


# ---- B15: chains, texts, funccall ----

def _funccall_oracle(insns, span_set, ret_of, ctx):
    """Rebind the real `_longexpr_funccall` closure (same bytecode)."""
    import types
    import tpdecomp.unit_reconstruct as unit
    outer = unit._span_shapes
    code = next(c for c in outer.__code__.co_consts
                if hasattr(c, "co_name")
                and c.co_name == "_longexpr_funccall")
    vals = {"ctx": ctx, "instructions": insns, "ret_of": ret_of,
            "span_set": span_set}
    cells = tuple((lambda v: (lambda: v).__closure__[0])(vals[name])
                  for name in code.co_freevars)
    return types.FunctionType(code, unit.__dict__, closure=cells)


def _funccall_ctx(paragraph=0x50, body_start=0x60):
    from types import SimpleNamespace
    return SimpleNamespace(params={}, results={}, entries={},
                           paragraph=paragraph, body_start=body_start,
                           cross_bytes=None)


@NEEDS_S1A
def test_str_idx_char_cmp_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("str_copy_fn", "str_copy")
        maps = {o: HelperShape(names[o % 2], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_idx_char_cmp(insns, p, maps),
              lambda p: _accel._rust.str_idx_char_cmp(view, p, maps),
              calls, "str_idx_char_cmp")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_str_idx_char_cmp_edges():
    from tpdecomp.helpers import HelperShape
    var = [ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
           ins(b"\x8b\xf8"),
           ins(b"\x80\xbd\x10\x00\x41", mnemonic="cmp", addr=0x200),
           ins(b"\x75\x03", mnemonic="jne", addr=0x205,
               branch_target=0x20A),
           ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x207,
               branch_target=0x300)]
    assert disasm.str_idx_char_cmp(var, 0, {}) == (
        None, "var", ("global", 0x134), "global", 0x10, 0x41,
        0x300, "=", 17)
    maps = {0x200: HelperShape("str_copy_fn", 0, False, "")}
    copylen = [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
               ins(b"\x16", mnemonic="push"),
               ins(b"\x57", mnemonic="push"),
               ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
               ins(b"\x57", mnemonic="push"),
               ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
               ins(b"\xb8\x04\x00"), ins(b"\x50", mnemonic="push"),
               ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                   far_call=(0x3000, 0x200)),
               ins(b"\x5f", mnemonic="pop"),
               ins(b"\x07", mnemonic="pop"),
               ins(b"\x26\x8a\x05"), ins(b"\x30\xe4", mnemonic="xor"),
               ins(b"\x8b\xf8"),
               ins(b"\x80\xbd\x10\x00\x41", mnemonic="cmp", addr=0x200),
               ins(b"\x75\x03", mnemonic="jne", addr=0x205,
                   branch_target=0x20A),
               ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x207,
                   branch_target=0x300)]
    inputs = (("lit", 0x555, 5), ("imm", 1, 4, 2), ("imm", 4, 4, 2))
    assert disasm.str_idx_char_cmp(copylen, 0, maps) == (
        8, "copylen", inputs, "global", 0x10, 0x41, 0x300, "=",
        42)
    for tiny, hit_maps in ((var, {}), (copylen, maps)):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.str_idx_char_cmp(tiny, p, hit_maps),
              lambda p: _accel._rust.str_idx_char_cmp(view, p,
                                                      hit_maps),
              calls, "str_idx_char_cmp edges")


@NEEDS_S1A
def test_computed_value_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        n = len(insns)
        for pos in positions(n):
            for width in range(1, 9):
                end = min(pos + width, n)
                want = disasm._computed_value(insns[pos:end])
                got = _accel._rust.computed_value(view, pos, end)
                assert got == want, (pos, end)
                checked += 1
    assert checked > 10000


@NEEDS_S1A
def test_computed_value_battery():
    mem = ("mem", 0x134)
    cases = [
        ([b"\xa1\x34\x01", b"\xd1\xe0"], ("shl", 0x134)),
        ([b"\xa1\x34\x01", b"\x2d\x0a\x00"],
         ("sub", mem, ("imm", 10))),
        ([b"\xa1\x34\x01", b"\x05\x0a\x00"],
         ("add", mem, ("imm", 10))),
        ([b"\xb8\x05\x00", b"\x05\x0a\x00"], None),
        ([b"\xb8\x05\x00", b"\xf7\x26\x44\x02"],
         ("div1", ("imm", 5), ("mem", 0x244))),
        ([b"\xa1\x34\x01", b"\xd1\xe0", b"\xd1\xe0"],
         ("shl4", 0x134)),
        ([b"\xa1\x34\x01", b"\x40", b"\x40"], ("inc2", 0x134)),
        ([b"\xa0\x34\x01", b"\x98", b"\x2d\x0a\x00"],
         ("sub", ("byte", 0x134), ("imm", 10))),
        ([b"\xa1\x34\x01", b"\x2b\x06\x44\x02", b"\xba\x04\x00",
          b"\xf7\xe2"],
         ("mul", mem, ("mem", 0x244), 4)),
        ([b"\xa1\x34\x01", b"\x05\x0a\x00", b"\xd1\xe0",
          b"\xd1\xe0"],
         ("add4", mem, ("imm", 10))),
        ([b"\xa1\x34\x01", b"\x99", b"\xb9\x06\x00", b"\xf7\xf9"],
         ("div", mem, ("imm", 6))),
        ([b"\xa0\x34\x01", b"\x98", b"\x8b\xd0", b"\xb8\x20\x00",
          b"\x2b\x06\x44\x02", b"\x03\xc2"],
         ("dxsub", ("byte", 0x134), ("imm", 32), ("mem", 0x244))),
        ([b"\xa0\x34\x01", b"\x98", b"\xd1\xe0", b"\x8b\xd0",
          b"\xb8\x20\x00", b"\x2b\x06\x44\x02", b"\x03\xc2"],
         ("dxshl", ("byte", 0x134), ("imm", 32), ("mem", 0x244))),
        ([b"\x90"], None),
    ]
    for raws, exp in cases:
        tiny = [ins(raw) for raw in raws]
        assert disasm._computed_value(tiny) == exp, raws
        view = view_of(tiny)
        assert _accel._rust.computed_value(view, 0, len(tiny)) == \
            exp, raws
    reloc = [ins(b"\xa1\x34\x01", reloc=True), ins(b"\xd1\xe0")]
    assert disasm._computed_value(reloc) is None
    view = view_of(reloc)
    assert _accel._rust.computed_value(view, 0, 2) is None


@NEEDS_S1A
def test_repeat_cond_near_end_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.repeat_cond_near_end(insns, p),
              lambda p: _accel._rust.repeat_cond_near_end(view, p),
              calls, "repeat_cond_near_end")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_repeat_cond_near_end_edges():
    bare = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x200),
            ins(b"\x75\xe0", mnemonic="jne", addr=0x205,
                branch_target=0x100),
            ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x207),
            ins(b"\x75\xe0", mnemonic="jne", addr=0x20C,
                branch_target=0x100)]
    far = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x200),
           ins(b"\x75\x03", mnemonic="jne", addr=0x205,
               branch_target=0x20A),
           ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x207,
               branch_target=0x100),
           ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x20A),
           ins(b"\x75\xe0", mnemonic="jne", addr=0x20F,
               branch_target=0x100)]
    xfer = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x200),
            ins(b"\x75\xe0", mnemonic="jne", addr=0x205,
                branch_target=0x100),
            ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x207),
            ins(b"\x74\x03", mnemonic="je", addr=0x20C,
                branch_target=0x211),
            ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x20E,
                branch_target=0x100)]
    assert disasm.repeat_cond_near_end(bare, 0) == (
        [("mem", 0x144, 10, True, 1, "jne", 0x100, 0),
         ("mem", 0x244, 11, True, 1, "jne", 0x100, 0)],
        0x100, 14, False)
    assert disasm.repeat_cond_near_end(far, 0) == (
        [("mem", 0x144, 10, True, 1, "je", 0x100, 0),
         ("mem", 0x244, 11, True, 1, "jne", 0x100, 0)],
        0x100, 17, False)
    assert disasm.repeat_cond_near_end(xfer, 0) == (
        [("mem", 0x144, 10, True, 1, "jne", 0x100, 0),
         ("mem", 0x244, 11, True, 1, "je", 0x211, 0)],
        0x100, 17, True)
    for tiny in (bare, far, xfer):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.repeat_cond_near_end(tiny, p),
              lambda p: _accel._rust.repeat_cond_near_end(view, p),
              calls, "repeat_cond_near_end edges")


def _trivial_sig(nargs, arg_bytes=None):
    from types import SimpleNamespace
    return SimpleNamespace(nargs=nargs, arg_bytes=arg_bytes)


@NEEDS_S1A
def test_trivial_call_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = sorted({off for _, off in
                       (i.far_call for i in insns
                        if i.far_call is not None)})
        segs = sorted({seg for seg, _ in
                       (i.far_call for i in insns
                        if i.far_call is not None)})
        entries = {seg: {off: "R%x" % off for off in offs}
                   for seg in segs}
        for custom in (False, True):
            sigs = {seg: {off: _trivial_sig(o % 2, None)
                           for o, off in enumerate(offs)}
                    for seg in segs}
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.trivial_call(insns, p, entries,
                                                sigs, custom),
                  lambda p: _accel._rust.trivial_call(view, p, entries,
                                                      sigs, custom),
                  calls, "trivial_call %s" % (custom,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_trivial_call_edges(native_alignment):
    entries = {0x3000: {0x200: "Halt"}}
    call = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, 0x200))
    bare = [call]
    assert disasm.trivial_call(bare, 0, entries, {}, True) == (
        "Halt", (), 5)
    assert disasm.trivial_call(bare, 0, entries, {}) is None
    imm = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           call]
    sigs = {0x3000: {0x200: _trivial_sig(1, 2)}}
    assert disasm.trivial_call(imm, 0, entries, sigs, False) == (
        "Halt", (("imm", 10),), 9)
    bad = {0x3000: {0x200: _trivial_sig(0, 0)}}
    assert disasm.trivial_call(imm, 0, entries, bad, False) is None
    for tiny, sig, custom in ((bare, {}, True), (imm, sigs, False)):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.trivial_call(tiny, p, entries, sig,
                                            custom),
              lambda p: _accel._rust.trivial_call(view, p, entries,
                                                  sig, custom),
              calls, "trivial_call edges")
    if native_alignment is not None:
        cases = ((bare, {}, False, [0]), (imm, bad, False, [0]),
                 (bare, {}, True, range(-1, len(bare) + 1)),
                 (imm, sigs, False, range(-1, len(imm) + 1)))
        native_alignment("native_inputs", "trivial_call_edges", {
            "entries": entries,
            "cases": [{
                "rows": [(i.addr, list(i.raw), i.mnemonic, i.op_str, i.reloc,
                          i.branch_target, i.far_call, i.id) for i in tiny],
                "signatures": {
                    segment: {offset: (value.nargs, value.arg_bytes)
                              for offset, value in table.items()}
                    for segment, table in sig.items()
                },
                "custom": custom,
                "calls": [(pos, disasm.trivial_call(tiny, pos, entries, sig, custom))
                          for pos in positions],
            } for tiny, sig, custom, positions in cases],
        })


@NEEDS_S1A
def test_num_or_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.num_or_chain(insns, p),
              lambda p: _accel._rust.num_or_chain(view, p),
              calls, "num_or_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_num_or_chain_edges():
    hit = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x100),
           ins(b"\x74\x07", mnemonic="je", addr=0x105,
               branch_target=0x10E),
           ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x107),
           ins(b"\x75\x12", mnemonic="jne", addr=0x10C,
               branch_target=0x120),
           ins(b"\x90", mnemonic="nop", addr=0x10E)]
    assert disasm.num_or_chain(hit, 0) == (
        [("mem", 0x144, 10, True, 1, "je", 0x10E, 7),
         ("mem", 0x244, 11, True, 1, "jne", 0x120, 7)],
        0x10E, 0x120, 14)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.num_or_chain(hit, p),
          lambda p: _accel._rust.num_or_chain(view, p),
          calls, "num_or_chain edges")


@NEEDS_S1A
def test_if_cond_text_sweep():
    checked = 0
    kinds = ("word", "integer", "byte", "shortint", "string",
             "char", "longint")
    for path in GAMES:
        insns = image_of(path)
        for pos in positions(len(insns)):
            got = disasm.num_cond(insns, pos)
            if got is None:
                continue
            form, a, b = got[0], got[1], got[2]
            addrs = {a, b} if isinstance(b, int) else {a}
            variables = {addr: ("V%x" % addr,
                                kinds[addr % len(kinds)])
                         for addr in addrs}
            for prefix in ("", "U."):
                want = disasm.if_cond_text(got, variables, prefix)
                rust = _accel._rust.if_cond_text
                assert rust(got, variables, prefix) == want, got
                checked += 1
    assert checked > 100


@NEEDS_S1A
def test_if_cond_text_battery():
    variables = {0x134: ("W", "word"), 0x144: ("X", "word"),
                 0x200: ("I", "integer"), 0x300: ("B", "byte"),
                 0x304: ("S", "shortint"), 0x308: ("T", "string"),
                 0x30C: ("C", "char"), 0x400: ("L", "longint")}
    cases = [
        (("mem", 0x134, 10, True, 1, "jne", 0, 10), "", "W = 10"),
        (("mem", 0x200, 0xFF80, True, 2, "jl", 0, 10), "",
         "I >= -128"),
        (("mem", 0x300, 250, True, 0, "ja", 0, 10), "", "B <= 250"),
        (("mem", 0x308, 0, True, 0, "jne", 0, 10), "", "T = ''"),
        (("long", 0x400, 5, True, 2, "gt", 0, 10), "", "L > 5"),
        (("mem", 0x134, 0x200, False, 1, "jne", 0, 10), "", None),
        (("mem", 0x30C, 65, True, 0, "jne", 0, 10), "",
         "C = 'A'"),
        (("mem", 0x304, 250, True, 0, "jne", 0, 10), "",
         "S = -6"),
        (("mem", 0x134, 0x144, False, 1, "jne", 0, 10), "",
         "W = X"),
        (("mem", 0x134, 0x144, False, 1, "jne", 0, 10), "U.",
         "U.W = U.X"),
        (("mem", 0x134, 10, True, 1, "jo", 0, 10), "", None),
    ]
    for got, prefix, exp in cases:
        assert disasm.if_cond_text(got, variables, prefix) == exp, got
        assert _accel._rust.if_cond_text(got, variables,
                                         prefix) == exp, got


@NEEDS_S1A
def test_long_expr_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        from tpdecomp.helpers import HelperShape
        maps = {o: HelperShape("ioresult", 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_expr_chain(insns, p, maps),
              lambda p: _accel._rust.long_expr_chain(
                  view, p, maps, False, set(), {}, {}, {}, {}, 0,
                  0, None),
              calls, "long_expr_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_expr_chain_edges():
    hit = [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cdq"),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
           ins(b"\xa1\x44\x02"), ins(b"\x99", mnemonic="cdq"),
           ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc"),
           ins(b"\xa3\x54\x03")]
    tree = ("bin", "+",
            ("mem", 0x244, "", 0, "cwd"),
            ("mem", 0x134, "", 0, "cwd"))
    assert disasm.long_expr_chain(hit, 0, {}) == (0x354, tree, 19)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.long_expr_chain(hit, p, {}),
          lambda p: _accel._rust.long_expr_chain(
              view, p, {}, False, set(), {}, {}, {}, {}, 0, 0,
              None),
          calls, "long_expr_chain edges")


@NEEDS_S1A
def test_longexpr_funccall_edges():
    call = ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100)
    bare = [call, ins(b"\x31\xd2", mnemonic="xor")]
    fold = [call, ins(b"\x03\x06\x44\x02", mnemonic="add"),
            ins(b"\x99", mnemonic="cwd")]
    base = dict(paragraph=0x50, body_start=0x60)
    ctx_obs = _funccall_ctx(**base)
    ctx_obs.params = {0x100: []}
    ctx_obs.results = {0x100: "Word"}
    ctx_obs.entries = {0x50: {0x100: "F"}}
    ctx_back = _funccall_ctx(paragraph=0x50, body_start=0x200)
    ctx_back.params = {0x100: []}
    ctx_back.results = {0x100: "Word"}
    ctx_int = _funccall_ctx(**base)
    ctx_int.params = {0x100: []}
    ctx_int.results = {0x100: "Integer"}
    ctx_int.entries = {0x50: {0x100: "F"}}
    cases = [
        (bare, {0x100}, {0x100: 0}, ctx_obs,
         (("funccall", 0x100, []), 5)),
        (bare, {0x100}, {0x100: 0}, ctx_back,
         (("funccall", 0x100, []), 5)),
        (fold, {0x100}, {0x100: 0}, ctx_int,
         (("bin", "+", ("funccall", 0x100, []),
           ("fmem", 0x244)), 8)),
    ]
    for tiny, starts, rets, ctx, exp in cases:
        oracle = _funccall_oracle(tiny, starts, rets, ctx)
        assert oracle(0) == exp, tiny
        view = view_of(tiny)
        got = _accel._rust.longexpr_funccall(
            view, 0, {}, starts, rets, ctx.params, ctx.results,
            ctx.entries, ctx.paragraph, ctx.body_start,
            ctx.cross_bytes)
        assert got == exp, tiny
        for pos in range(-1, len(tiny)):
            want_kind, want = outcome(oracle, pos)
            assert want_kind == "ok", (tiny, pos, want)
            probe = _accel._rust.longexpr_funccall(
                view, pos, {}, starts, rets, ctx.params,
                ctx.results, ctx.entries, ctx.paragraph,
                ctx.body_start, ctx.cross_bytes)
            assert probe == want, (tiny, pos)
        with pytest.raises(IndexError):
            oracle(len(tiny))
        with pytest.raises(BaseException):
            _accel._rust.longexpr_funccall(
                view, len(tiny), {}, starts, rets, ctx.params,
                ctx.results, ctx.entries, ctx.paragraph,
                ctx.body_start, ctx.cross_bytes)


# ---- B16: or chains, long cond, trunc ----

@NEEDS_S1A
def test_or_rung_text_battery():
    variables = {0x134: ("W", "word"), 0x200: ("I", "integer")}
    cases = [
        (("mem", 0x134, 10, True, 1, "je", 0, 10), "", "W = 10"),
        (("mem", 0x134, 10, True, 1, "jo", 0, 10), "", None),
        (("mem", 0x200, 5, True, 1, "jl", 0, 10), "",
         "I < 5"),
        (("mem", 0x134, 10, True, 1, "je", 0, 10), "U.",
         "U.W = 10"),
    ]
    for got, prefix, exp in cases:
        assert disasm.or_rung_text(got, variables, prefix) == exp, got
        assert _accel._rust.or_rung_text(got, variables,
                                         prefix) == exp, got


@NEEDS_S1A
def test_repeat_exit_text_battery():
    variables = {0x134: ("W", "word"), 0x144: ("X", "word"),
                 0x200: ("I", "integer")}
    cases = [
        (("mem", 0x134, 10, 1, "je", 0, 0, 10), "", "W = 10"),
        (("reg", 0x134, 0x144, 0, "ja", 0, 0, 10), "", "W > X"),
        (("x", 0x134, 10, 1, "je", 0, 0, 10), "", None),
        (("mem", 0x134, 10, 1, "jo", 0, 0, 10), "", None),
    ]
    for got, prefix, exp in cases:
        assert disasm.repeat_exit_text(got, variables,
                                       prefix) == exp, got
        assert _accel._rust.repeat_exit_text(got, variables,
                                             prefix) == exp, got


@NEEDS_S1A
def test_random_pushed_trunc_long_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        names = ("int_to_real", "real_mul", "real_trunc",
                 "random_limit")
        maps = {o: HelperShape(names[o % 4], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.random_pushed_trunc_long(insns, p,
                                                        maps),
              lambda p: _accel._rust.random_pushed_trunc_long(
                  view, p, maps),
              calls, "random_pushed_trunc_long")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_random_pushed_trunc_long_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("int_to_real", 0, False, ""),
            0x201: HelperShape("real_mul", 0, False, ""),
            0x202: HelperShape("real_trunc", 0, False, ""),
            0x203: HelperShape("random_limit", 0, False, "")}
    widen = [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cdq")]
    const = [ins(b"\xb9\x01\x00"), ins(b"\xbe\x02\x00"),
             ins(b"\xbf\x03\x00")]
    call = lambda off: ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                           far_call=(0x3000, off))
    hit = widen + [call(0x200)] + const + [call(0x201), call(0x202),
           ins(b"\x50", mnemonic="push"), call(0x203),
           ins(b"\x40", mnemonic="inc"),
           ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\x52", mnemonic="push"), ins(b"\x50", mnemonic="push")] + \
        widen + [call(0x200)] + const + [call(0x201), call(0x202),
           ins(b"\x8b\xc8"), ins(b"\x8b\xda")] + \
        widen + [ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc"),
           ins(b"\x59", mnemonic="pop"), ins(b"\x5b", mnemonic="pop"),
           ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc")]
    const6 = b"\x01\x00\x02\x00\x03\x00"
    assert disasm.random_pushed_trunc_long(hit, 0, maps) == (
        ("mem", 0x134), True, const6, const6, 1, True, 85)
    view = view_of(hit)
    calls = [(pos,) for pos in range(0, len(hit) + 1)]
    check(lambda p: disasm.random_pushed_trunc_long(hit, p, maps),
          lambda p: _accel._rust.random_pushed_trunc_long(view, p,
                                                          maps),
          calls, "random_pushed_trunc_long edges")
    with pytest.raises(ValueError):
        disasm.random_pushed_trunc_long(hit, -1, maps)
    with pytest.raises(BaseException):
        _accel._rust.random_pushed_trunc_long(view, -1, maps)


@NEEDS_S1A
def test_or_ands_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        n = len(insns)
        calls = [(pos,) for pos in positions(n)]
        check(lambda p: disasm.or_ands_chain(insns, p),
              lambda p: _accel._rust.or_ands_chain(view, p, None),
              calls, "or_ands_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_or_ands_chain_edges():
    hit = [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp", addr=0x100),
           ins(b"\x75\x0a", mnemonic="jne", addr=0x105,
               branch_target=0x111),
           ins(b"\x83\x3e\x44\x02\x0b", mnemonic="cmp", addr=0x107),
           ins(b"\x75\x03", mnemonic="jne", addr=0x10C,
               branch_target=0x111),
           ins(b"\xe9\x00\x10", mnemonic="jmp", addr=0x10E,
               branch_target=0x130),
           ins(b"\x90", mnemonic="nop", addr=0x111),
           ins(b"\x90", mnemonic="nop", addr=0x130)]
    g1 = ("mem", 0x144, 10, True, 1, "jne", 0x111, 7)
    g2 = ("mem", 0x244, 11, True, 1, "jne", 0x111, 7)
    assert disasm.or_ands_chain(hit, 0) == (
        [[("num", g1, "true", 7)], [("num", g2, "true", 7)]],
        0x111, 0x130, 17)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.or_ands_chain(hit, p),
          lambda p: _accel._rust.or_ands_chain(view, p, None),
          calls, "or_ands_chain edges")


@NEEDS_S1A
def test_or_chain_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        maps = {o: HelperShape("str_eq", 0, False, "") for o in offs}
        for local in (False, True):
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.or_chain(insns, p, maps, local),
                  lambda p: _accel._rust.or_chain(view, p, maps,
                                                  local),
                  calls, "or_chain %s" % (local,))
            checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_or_chain_edges():
    from tpdecomp.helpers import HelperShape
    maps = {0x200: HelperShape("str_eq", 0, False, "")}

    def rung(base, jcc, target):
        call = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                   addr=base + 10, far_call=(0x3000, 0x200))
        return [ins(b"\xbf\x34\x01", addr=base),
                ins(b"\x1e", mnemonic="push", addr=base + 3),
                ins(b"\x57", mnemonic="push", addr=base + 4),
                ins(b"\xbf\x55\x05", addr=base + 5),
                ins(b"\x0e", mnemonic="push", addr=base + 8),
                ins(b"\x57", mnemonic="push", addr=base + 9),
                call,
                ins(b"\x75\x10", mnemonic=jcc, addr=base + 15,
                    branch_target=target)]

    hit = rung(0x100, "je", 0x122) + rung(0x111, "jne", 0x130)
    assert disasm.or_chain(hit, 0, maps) == (
        [(0x134, 0x555), (0x134, 0x555)], 0x122, 0x130, 34)
    view = view_of(hit)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.or_chain(hit, p, maps),
          lambda p: _accel._rust.or_chain(view, p, maps, False),
          calls, "or_chain edges")


@NEEDS_S1A
def test_long_cond_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.long_cond(insns, p),
              lambda p: _accel._rust.long_cond(view, p),
              calls, "long_cond")
        checked += len(calls)
    assert checked > 10000


@NEEDS_S1A
def test_long_cond_edges():
    zero = [ins(b"\xa1\x34\x01"),
            ins(b"\x0b\x06\x36\x01", mnemonic="or"),
            ins(b"\x75\x10", mnemonic="jne", branch_target=0x500)]
    gt = [ins(b"\x83\x3e\x36\x01\x00", mnemonic="cmp", addr=0x100),
          ins(b"\x7f\x09", mnemonic="jg", addr=0x105,
              branch_target=0x110),
          ins(b"\x7c\x10", mnemonic="jl", addr=0x107,
              branch_target=0x140),
          ins(b"\x83\x3e\x34\x01\x0a", mnemonic="cmp", addr=0x109),
          ins(b"\x76\x10", mnemonic="jbe", addr=0x10E,
              branch_target=0x140),
          ins(b"\x90", mnemonic="nop", addr=0x110)]
    assert disasm.long_cond(zero, 0) == (
        "long", 0x134, 0, True, 2, "eq", 0x500, 9)
    assert disasm.long_cond(gt, 0) == (
        "long", 0x134, 10, True, 2, "gt", 0x140, 16)
    for tiny in (zero, gt):
        view = view_of(tiny)
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.long_cond(tiny, p),
              lambda p: _accel._rust.long_cond(view, p),
              calls, "long_cond edges")


# ---- B17: write_stmt ----

def _ws_lcall(off=0x200):
    return ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
               far_call=(0x3000, off))


def _ws_file(frame=False):
    if frame:
        return [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
                ins(b"\x16", mnemonic="push"),
                ins(b"\x57", mnemonic="push")]
    return [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]


def _ws_tail(writeln=False):
    from tpdecomp.helpers import HelperShape  # noqa: F401
    first = 0x204 if writeln else 0x202
    return [_ws_lcall(first), _ws_lcall(0x205)]


def _ws_maps():
    from tpdecomp.helpers import HelperShape
    return {0x200: HelperShape("text_write_long", 0, False, ""),
            0x201: HelperShape("text_write_str", 0, False, ""),
            0x202: HelperShape("text_write_close", 0, False, ""),
            0x203: HelperShape("text_write_char", 0, False, ""),
            0x204: HelperShape("text_writeln", 0, False, ""),
            0x205: HelperShape("io_check", 0, False, ""),
            0x206: HelperShape("int_to_real", 0, False, ""),
            0x207: HelperShape("real_mul", 0, False, ""),
            0x208: HelperShape("real_trunc", 0, False, ""),
            0x209: HelperShape("random_limit", 0, False, ""),
            0x20A: HelperShape("long_mul", 0, False, ""),
            0x20B: HelperShape("str_copy_fn", 0, False, "")}


@NEEDS_S1A
def test_write_stmt_sweep():
    from tpdecomp.helpers import HelperShape
    checked = 0
    names = ("text_write_long", "text_write_str", "text_write_char",
             "text_write_close", "text_writeln", "io_check",
             "int_to_real", "real_mul", "real_trunc", "random_limit",
             "long_mul", "str_copy_fn")
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = [off for _, off in
                (i.far_call for i in insns if i.far_call is not None)]
        maps = {o: HelperShape(names[o % len(names)], 0, False, "")
                for o in offs}
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.write_stmt(insns, p, maps),
              lambda p: _accel._rust.write_stmt(view, p, maps, None,
                                                None, None, None),
              calls, "write_stmt")
        checked += len(calls)
        # Wordcall-arm integration on a sparse sample (span maps
        # are image-sized; converting them per call is too slow
        # for a dense sweep).
        starts = {i.branch_target for i in insns
                  if i.branch_target is not None}
        rets = {t: 4 for t in starts}
        for pos in positions(len(insns))[::89]:
            want = disasm.write_stmt(insns, pos, maps, starts, rets,
                                     None)
            got = _accel._rust.write_stmt(view, pos, maps, starts,
                                          rets, None, None)
            assert got == want, (path, pos)
            checked += 1
    assert checked > 10000


@NEEDS_S1A
def test_write_stmt_edges():
    maps = _ws_maps()
    file = _ws_file()
    tail = _ws_tail()
    width0 = [ins(b"\x31\xc0", mnemonic="xor"),
              ins(b"\x50", mnemonic="push")]

    def wl():
        return _ws_lcall(0x200)

    cases = []
    # char
    tiny = file + [ins(b"\xb0\x41"), ins(b"\x50", mnemonic="push"),
                   ins(b"\x31\xc0", mnemonic="xor"),
                   ins(b"\x50", mnemonic="push"),
                   _ws_lcall(0x203)] + tail
    cases.append((tiny, (0x134, (("char", 0x41),), False, 26)))
    # long
    tiny = file + [ins(b"\xa1\x44\x02"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("long", 0x244, 0),), False, 29)))
    # str
    tiny = file + [ins(b"\xbf\x55\x05"),
                   ins(b"\x0e", mnemonic="push"),
                   ins(b"\x57", mnemonic="push"),
                   ins(b"\x31\xc0", mnemonic="xor"),
                   ins(b"\x50", mnemonic="push"),
                   _ws_lcall(0x201)] + tail
    cases.append((tiny, (0x134, (("str", "cs", 0x555),), False, 28)))
    # computed shl
    tiny = file + [ins(b"\xa1\x34\x01"),
                   ins(b"\xd1\xe0", mnemonic="shl"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("shl", 0x134, 0),), False, 31)))
    # longstar
    tiny = file + [ins(b"\x90", mnemonic="nop"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("long*", ("90",)),), False, 27)))
    # multi + writeln
    tiny = file + [ins(b"\xa1\x44\x02"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl(),
         ins(b"\xb0\x41"), ins(b"\x50", mnemonic="push"),
         ins(b"\x31\xc0", mnemonic="xor"), ins(b"\x50", mnemonic="push"),
         _ws_lcall(0x203)] + _ws_tail(True)
    cases.append((tiny, (0x134, (("long", 0x244, 0), ("char", 0x41)),
                         True, 40)))
    # lea file
    tiny = _ws_file(True) + [ins(b"\xb0\x41"),
                             ins(b"\x50", mnemonic="push"),
                             ins(b"\x31\xc0", mnemonic="xor"),
                             ins(b"\x50", mnemonic="push"),
                             _ws_lcall(0x203)] + tail
    cases.append((tiny, (-8, (("char", 0x41),), False, 26)))
    # bare (no groups)
    tiny = file + tail
    cases.append((tiny, (0x134, (), False, 15)))
    # wordcall
    tiny = file + [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
                   ins(b"\x16", mnemonic="push", op_str="ss"),
                   ins(b"\x57", mnemonic="push", op_str="di"),
                   ins(b"\xe8\x00\x10", mnemonic="call",
                       branch_target=0x100),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    arg = ("wordcall", 0x100, (("far", 2, 3),), 0)
    cases.append((tiny, (0x134, (arg,), False, 35), {0x100}, {0x100: 4}))
    # farparam
    tiny = file + [ins(b"\xc4\x7e\x04", mnemonic="les"),
                   ins(b"\x26\x8b\x05"),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("farparam", 4),), False, 33)))
    # str-table
    tiny = file + [ins(b"\xa0\x44\x02"),
                   ins(b"\x30\xe4", mnemonic="xor"),
                   ins(b"\xba\x04\x00"),
                   ins(b"\xf7\xe2", mnemonic="mul"),
                   ins(b"\x8b\xf8"),
                   ins(b"\x81\xc7\x10\x00", mnemonic="add"),
                   ins(b"\x1e", mnemonic="push"),
                   ins(b"\x57", mnemonic="push"),
                   ins(b"\x31\xc0", mnemonic="xor"),
                   ins(b"\x50", mnemonic="push"),
                   _ws_lcall(0x201)] + tail
    part = ("table", "global", 0x244, 0, 4, 0x10)
    cases.append((tiny, (0x134, (part,), False, 41)))
    # real
    tiny = file + [ins(b"\xa1\x34\x01"),
                   ins(b"\x99", mnemonic="cwd"),
                   _ws_lcall(0x206),
                   ins(b"\xb9\x01\x00"), ins(b"\xbe\x02\x00"),
                   ins(b"\xbf\x03\x00"), _ws_lcall(0x207),
                   _ws_lcall(0x208),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl(), _ws_lcall(0x204), _ws_lcall(0x205)]
    group = ("realtrunc", ("int", 0x134), "*",
             b"\x01\x00\x02\x00\x03\x00", 0)
    cases.append((tiny, (0x134, (group,), True, 53)))
    # farstr
    tiny = file + [ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
                   ins(b"\xf7\xe2", mnemonic="mul"),
                   ins(b"\x8b\xf8"),
                   ins(b"\xc4\xbd\x10\x00", mnemonic="les"),
                   ins(b"\x06", mnemonic="push"),
                   ins(b"\x57", mnemonic="push"),
                   ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
                   _ws_lcall(0x201)] + tail
    group = ("farstr", "global", 0x134, 0, 4, 0x10, 0, 0xFF)
    cases.append((tiny, (0x134, (group,), False, 40)))
    # tablefield
    tiny = file + [ins(b"\xa0\x44\x02"),
                   ins(b"\x30\xe4", mnemonic="xor"),
                   ins(b"\xba\x04\x00"),
                   ins(b"\xf7\xe2", mnemonic="mul"),
                   ins(b"\x8b\xf8"), ins(b"\x8b\x85\x10\x00"),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    group = ("tablefield", "global", 0x244, 0, 4, None, 0x10, 2, 0)
    cases.append((tiny, (0x134, (group,), False, 43)))
    # recfield
    tiny = file + [ins(b"\xa1\x34\x01"), ins(b"\xba\x04\x00"),
                   ins(b"\xf7\xe2", mnemonic="mul"),
                   ins(b"\x8b\xf8"), ins(b"\xb8\x14\x00"),
                   ins(b"\xf7\xa5\xc3\x46", mnemonic="mul"),
                   ins(b"\x99", mnemonic="cwd"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    inner = ("counter", "global", 0x134, 0)
    group = ("recfield", True, ("ifield", inner, 4, 0x46C3, 2),
             20, 0)
    cases.append((tiny, (0x134, (group,), False, 43)))
    # charat
    tiny = file + [ins(b"\xa0\x44\x02"),
                   ins(b"\x50", mnemonic="push"),
                   ins(b"\x31\xc0", mnemonic="xor"),
                   ins(b"\x50", mnemonic="push"),
                   _ws_lcall(0x203)] + tail
    cases.append((tiny, (0x134, (("charat", "global", 0x244, 0),),
                         False, 27)))
    # wordlong
    tiny = file + [ins(b"\xa1\x44\x02"),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("wordlong", 0x244, 0),), False,
                         30)))
    # bytelong
    tiny = file + [ins(b"\xa0\x44\x02"),
                   ins(b"\x30\xe4", mnemonic="xor"),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    group = ("bytelong", "global", 0x244, 0)
    cases.append((tiny, (0x134, (group,), False, 32)))
    # longpair
    tiny = file + [ins(b"\xff\x36\x46\x02", mnemonic="push"),
                   ins(b"\xff\x36\x44\x02", mnemonic="push")] + \
        width0 + [wl()] + tail
    cases.append((tiny, (0x134, (("long", 0x244, 0),), False, 31)))
    # cbw
    tiny = file + [ins(b"\xa0\x44\x02"),
                   ins(b"\x98", mnemonic="cwde"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("cbw", 0x244, 0),), False, 30)))
    # lmul
    tiny = file + [ins(b"\xa1\x34\x01"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x8b\x0e\x44\x02"), ins(b"\x8b\x1e\x46\x02"),
                   _ws_lcall(0x20A),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("lmul", 0x134, 0x244, 0),),
                         False, 42)))
    # randsub
    nop = ins(b"\x90", mnemonic="nop")
    tiny = file + [ins(b"\xa1\x34\x01"),
                   ins(b"\xd1\xe0", mnemonic="shl"),
                   ins(b"\x50", mnemonic="push"),
                   _ws_lcall(0x209),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
                   ins(b"\xb8\x0a\x00"),
                   ins(b"\xf7\x26\x34\x01", mnemonic="mul"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x2b\xc1", mnemonic="sub"),
                   ins(b"\x1b\xd3", mnemonic="sbb"),
                   nop, nop] + width0 + [wl()] + tail
    cases.append((tiny, (0x134, (("randsub", 0x134, 10, 0),),
                         False, 54)))
    # llocal / wordlocal
    tiny = file + [ins(b"\x8b\x46\xf8"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("llocal", 8, 0),), False, 29)))
    tiny = file + [ins(b"\x8b\x46\xf8"),
                   ins(b"\x31\xd2", mnemonic="xor"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("wordlocal", 8, 0),), False, 30)))
    # incmulsub
    tiny = file + [ins(b"\xa1\x34\x01"),
                   ins(b"\x40", mnemonic="inc"),
                   ins(b"\xba\x04\x00"),
                   ins(b"\xf7\xe2", mnemonic="mul"),
                   ins(b"\x99", mnemonic="cdq"),
                   ins(b"\x2b\x06\x44\x02", mnemonic="sub"),
                   ins(b"\x1b\x16\x46\x02", mnemonic="sbb"),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl()] + tail
    cases.append((tiny, (0x134, (("incmulsub", 0x134, 4, 0x244, 0),),
                         False, 43)))
    # realtruncx
    tiny = file + [ins(b"\xa1\x34\x01"),
                   ins(b"\x99", mnemonic="cwd"),
                   _ws_lcall(0x206), _ws_lcall(0x208),
                   ins(b"\x52", mnemonic="push"),
                   ins(b"\x50", mnemonic="push")] + width0 + \
        [wl(), _ws_lcall(0x204), _ws_lcall(0x205)]
    cases.append((tiny, (0x134, (("realtruncx", 3, 6, 0),), True,
                         39)))
    for entry in cases:
        tiny, exp = entry[0], entry[1]
        spans = entry[2] if len(entry) > 2 else None
        rets = entry[3] if len(entry) > 3 else None
        assert disasm.write_stmt(tiny, 0, maps, spans, rets,
                                 None) == exp, tiny
        view = view_of(tiny)
        got = _accel._rust.write_stmt(view, 0, maps, spans, rets,
                                      None, None)
        assert got == exp, tiny
        calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
        check(lambda p: disasm.write_stmt(tiny, p, maps, spans,
                                          rets, None),
              lambda p: _accel._rust.write_stmt(view, p, maps, spans,
                                                rets, None, None),
              calls, "write_stmt edges")
    with pytest.raises(ValueError):
        disasm.write_stmt([ins(b"\x90", mnemonic="nop"),
                           ins(b"\xbf\x34\x01")], -1, {})
    view = view_of([ins(b"\x90", mnemonic="nop"),
                    ins(b"\xbf\x34\x01")])
    with pytest.raises(BaseException):
        _accel._rust.write_stmt(view, -1, {}, None, None, None,
                                None)
