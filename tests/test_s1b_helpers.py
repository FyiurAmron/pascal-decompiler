"""Differential tests for S1b-1a module-helper twins.

Same style as the S1a tests: corpus sweeps over the live
captured spans plus hand hit/miss/edge batteries, calling
Rust probes directly. Helpers take a converted ctx per call.
"""
import copy
import importlib
import random

import pytest

pytestmark = pytest.mark.xdist_group("helpers")

from test_accel_m1 import check, ins, positions
from test_s1b_rows import _rows_of, captured_spans
from tpdecomp import _accel
from tpdecomp import unit_reconstruct as U

_reconstruct_mod = importlib.import_module("tpdecomp.reconstruct")
_ParamSlot = _reconstruct_mod.ParamSlot

NEEDS_S1B_HELP = pytest.mark.skipif(
    _accel._rust is None or not hasattr(_accel._rust, "h_var_text"),
    reason="S1b helper probes not built")


def _slot_depths(ctx):
    depths = set()
    for slot in ctx.slots:
        for delta in (-2, -1, 0, 1, 2):
            depths.add(slot.offset + delta)
    depths.update((-1, 0, 1, 99))
    return sorted(depths)


def _sample(items, cap):
    # First/last plus a stride: ctx probes convert the whole
    # ctx per call, so wide sweeps sample instead.
    items = sorted(items)
    if len(items) <= cap:
        return items
    stride = max(1, len(items) // cap)
    picks = items[::stride][:cap]
    if items[-1] not in picks:
        picks[-1] = items[-1]
    return picks


@NEEDS_S1B_HELP
def test_param_slot_name():
    rust = _accel._rust.h_param_slot_name
    py = _reconstruct_mod.param_slot_name
    check(py, rust, [(i,) for i in range(-2, 30)],
          "param_slot_name")


@NEEDS_S1B_HELP
def test_far_param_name_sweep():
    rust = _accel._rust.h_far_param_name
    checked = 0
    for _, ctx, _ in captured_spans():
        calls = [(ctx, d) for d in _slot_depths(ctx)]
        check(lambda c, d: U._far_param_name(c, d),
              lambda c, d: rust(c, d), calls, "far_param_name")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_var_text_sweep():
    rust = _accel._rust.h_var_text
    checked = 0
    for _, ctx, _ in captured_spans():
        calls = [(ctx, off, entry)
                 for off, entry in ctx.variables.items()]
        check(lambda c, o, e: U._var_text(c, o, e),
              lambda c, o, e: rust(c, o, e), calls, "var_text")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_value_param_sweep():
    rust = _accel._rust.h_value_param
    checked = 0
    for _, ctx, _ in captured_spans():
        for depth in _slot_depths(ctx):
            want = U._value_param(ctx, depth)
            got = rust(ctx, depth)
            if want is None:
                assert got is None, depth
            else:
                assert got[0] == want[0], depth
                slot = want[1]
                assert got[1] == (slot.offset, slot.size,
                                  slot.is_var, slot.typename,
                                  slot.capacity, slot.is_link,
                                  slot.is_result), depth
            checked += 1
    assert checked > 100


@NEEDS_S1B_HELP
def test_ctx_memos():
    for _, ctx, _ in captured_spans():
        live = copy.deepcopy(ctx)
        want_ret = U._ctx_ret_of(live)
        got_ret, got_memo = _accel._rust.h_ctx_ret_of(ctx)
        assert dict(got_ret) == want_ret
        assert got_ret == list(want_ret.items())
        assert dict(got_memo) == live.ret_of_memo
        assert got_memo == list(live.ret_of_memo.items())
        live2 = copy.deepcopy(ctx)
        want_set = U._ctx_span_set(live2)
        got_set, got_memo = _accel._rust.h_ctx_span_set(ctx)
        assert sorted(got_set) == sorted(want_set)
        assert sorted(got_memo) == sorted(live2.span_set_memo)
    # Both entry shapes occur: fresh ctxs compute the memos,
    # retry ctxs reuse the earlier call's memos.
    memos = [c.ret_of_memo is not None for _, c, _ in captured_spans()]
    assert any(memos) and not all(memos)


@NEEDS_S1B_HELP
def test_real_helper_sweep():
    rust = _accel._rust.h_real_helper
    checked = 0
    for insns, ctx, _ in captured_spans():
        rows = _rows_of(insns)
        calls = [(ctx, rows[pos], pos)
                 for pos in _sample(positions(len(rows)), 40)]
        check(lambda c, r, p: U._real_helper(c, insns[p]),
              lambda c, r, p: rust(c, r), calls, "real_helper")
        checked += len(calls)
    assert checked > 1000


@NEEDS_S1B_HELP
def test_fed_numer_text_sweep():
    rust = _accel._rust.h_fed_numer_text
    checked = 0
    for _, ctx, _ in captured_spans():
        limits = _sample(set(ctx.variables) | {0, 1, 255}, 10)
        calls = [(ctx, lim, var, add)
                 for lim in limits
                 for var in (False, True)
                 for add in (0, 1, -5)]
        check(lambda c, l, v, a: U._fed_numer_text(c, l, v, a),
              lambda c, l, v, a: rust(c, l, v, a),
              calls, "fed_numer_text")
        checked += len(calls)
    assert checked > 1000


@NEEDS_S1B_HELP
def test_record_name_sweep():
    rust = _accel._rust.h_record_name
    checked = 0
    for _, ctx, _ in captured_spans():
        bases = sorted(set(ctx.variables) | {0xFFFF, -1, 0})
        calls = [(ctx, b) for b in bases]
        check(lambda c, b: U._record_name(c, b),
              lambda c, b: rust(c, b), calls, "record_name")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_file_names_sweep():
    rust_t = _accel._rust.h_text_file_name
    rust_u = _accel._rust.h_untyped_file_name
    checked = 0
    for _, ctx, _ in captured_spans():
        offs = sorted({-d for d in ctx.frame_locals}
                      | set(ctx.variables) | {0, -1, 99, -99})
        calls = [(ctx, o) for o in offs]
        check(lambda c, o: U._text_file_name(c, o),
              lambda c, o: rust_t(c, o), calls, "text_file_name")
        check(lambda c, o: U._untyped_file_name(c, o),
              lambda c, o: rust_u(c, o), calls, "untyped_file_name")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_far_string_param_sweep():
    rust = _accel._rust.h_far_string_param
    checked = 0
    for _, ctx, _ in captured_spans():
        calls = [(ctx, d, v) for d in _slot_depths(ctx)
                 for v in (False, True)]
        check(lambda c, d, v: U._far_string_param(c, d, v),
              lambda c, d, v: rust(c, d, v),
              calls, "far_string_param")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_counter_kind_sweep():
    rust = _accel._rust.h_counter_kind
    checked = 0
    for _, ctx, _ in captured_spans():
        idents = _sample(set(ctx.frame_locals)
                           | {s.offset for s in ctx.slots}
                           | set(ctx.variables) | {-1, 0, 99}, 8)
        calls = [(ctx, (t, s, i, 0))
                 for t in ("counter", "ifield", "")
                 for s in ("local", "param", "global", "bogus")
                 for i in idents]
        check(lambda c, k: U._counter_kind(c, k),
              lambda c, k: rust(c, k), calls, "counter_kind")
        checked += len(calls)
    assert checked > 1000


@NEEDS_S1B_HELP
def test_move_buf_text_sweep():
    rust = _accel._rust.h_move_buf_text
    checked = 0
    for _, ctx, _ in captured_spans():
        targets = _sample(set(ctx.arrays) | set(ctx.variables)
                            | {-d for d in ctx.frame_locals}, 8)
        targets += [(0, 0), (0x40, 0x17), (1, 2)]
        targets += ["s", None, 1.5, [1, 2], (True, False),
                    (1, "b")]
        calls = [(ctx, k, t)
                 for k in ("global", "frame", "gles", "fles",
                           "abs", "bogus", "")
                 for t in targets]
        check(lambda c, k, t: U._move_buf_text(c, k, t),
              lambda c, k, t: rust(c, k, t), calls, "move_buf_text")
        checked += len(calls)
    assert checked > 1000


@NEEDS_S1B_HELP
def test_move_buf_text_crashes():
    # Only the abs arm unpacks/formats: mistargeted tuples
    # raise ValueError there and decline everywhere else.
    rust = _accel._rust.h_move_buf_text
    _, ctx, _ = captured_spans()[0]
    for target in [(1, 2, 3), (1,), ("a", "b"), (1.5, 2)]:
        with pytest.raises(ValueError):
            U._move_buf_text(ctx, "abs", target)
        with pytest.raises(ValueError):
            rust(ctx, "abs", target)
    with pytest.raises(TypeError):
        U._move_buf_text(ctx, "abs", (None, 1))
    with pytest.raises(TypeError):
        rust(ctx, "abs", (None, 1))
    for target in [(1, 2, 3), (1,), ("a", "b"), (None, 1)]:
        for kind in ("global", "frame", "gles", "fles", "bogus"):
            assert U._move_buf_text(ctx, kind, target) is None
            assert rust(ctx, kind, target) is None


@NEEDS_S1B_HELP
def test_deep_scaled_index_sweep():
    rust = _accel._rust.h_deep_scaled_index
    checked = 0
    for insns, _, _ in captured_spans():
        rows = _rows_of(insns)
        for scope in (None, "main", "unit"):
            calls = [(rows, pos, scope)
                     for pos in positions(len(rows))]
            check(lambda r, p, s: U._deep_scaled_index(insns, p, s),
                  lambda r, p, s: rust(r, p, s),
                  calls, "deep_scaled_index %r" % (scope,))
            checked += len(calls)
    assert checked > 1000


@NEEDS_S1B_HELP
def test_real_literal_targeted(native_alignment):
    rust = _accel._rust.h_real_literal
    cases = [b"\x00\x00\x00\x00\x00\x00",
             b"\x81\x00\x00\x00\x00\x00",
             b"\x81\x00\x00\x00\x00\x80",
             b"\x7f\x00\x00\x00\x00\x00",
             b"\xff\xff\xff\xff\xff\x7f",
             b"\x01\x00\x00\x00\x00\x00",
             b"\x90\xcd\xcc\xcc\xcc\x0c",
             b"\x84\x00\x00\x00\x00\x40",
             b"\x81",
             b"\x81\x01\x02",
             b"\x81\x00\x00\x00\x00\x00\xff\xff"]
    for raw in cases:
        assert rust(bytes(raw)) == U._real_literal(bytes(raw)), raw
    assert U._real_literal(b"\x00\x00\x00\x00\x00\x00") == "0.0"
    raw = b""
    with pytest.raises(IndexError):
        U._real_literal(raw)
    # The extension reports IndexError before calling the Rust leaf, which
    # panics on the same empty input in standalone tests.
    with pytest.raises(IndexError, match="index out of range"):
        rust(raw)
    if native_alignment is not None:
        native_alignment(None, "s1b_help::native_render_helpers::s1b_real_literal_targeted",
                         (list(raw), "missing_real_exponent"))


@NEEDS_S1B_HELP
def test_real_literal_fuzz():
    rust = _accel._rust.h_real_literal
    rng = random.Random(0x51B)
    checked = 0
    for _ in range(20000):
        raw = bytes(rng.randrange(256) for _ in range(6))
        want = U._real_literal(raw)
        got = rust(raw)
        assert got == want, raw.hex()
        checked += 1
    assert checked == 20000


@NEEDS_S1B_HELP
def test_char_src_text_sweep():
    rust = _accel._rust.h_char_src_text
    checked = 0
    for _, ctx, _ in captured_spans():
        idents = _sample(set(ctx.frame_locals) | set(ctx.variables)
                           | set(ctx.param_temps) | {-1, 0, 1, 99}, 4)
        indexes = _sample(set(ctx.frame_locals) | {-1, 99}, 2)
        calls = [(ctx, s, i, a, x)
                 for s in ("indexed", "local", "global", "bogus",
                           "")
                 for i in idents
                 for a in (0, 5)
                 for x in [None] + indexes]
        check(lambda c, s, i, a, x: U._char_src_text(c, s, i, a, x),
              lambda c, s, i, a, x: rust(c, s, i, a, x),
              calls, "char_src_text")
        checked += len(calls)
    assert checked > 1000


def _slot_tuple(slot):
    return (slot.offset, slot.size, slot.is_var, slot.typename,
            slot.capacity, slot.is_link, slot.is_result)


def _pat_both(insns, rows, pos, slot, ctx, order, maps_on, own_on,
              sink_on, vsink_on, temps_on):
    py_order = list(order)
    py_sink = [] if sink_on else None
    py_vsink = [] if vsink_on else None
    want = U._param_arg_text(
        insns, pos, slot, ctx.variables, ctx.record_text,
        ctx.prefix, py_order,
        ctx.frame_locals if maps_on else None,
        ctx.slots if own_on else (),
        ctx.table_layouts if maps_on else None,
        ctx.frame_caps if maps_on else None,
        ctx.string_caps if maps_on else None,
        sink=py_sink, vsink=py_vsink,
        param_temps=ctx.param_temps if temps_on else None)
    got, got_order, got_sink, got_vsink = \
        _accel._rust.h_param_arg_text(
            rows, pos, _slot_tuple(slot), ctx, list(order),
            maps_on, own_on, sink_on, vsink_on, temps_on)
    where = "pos %d slot %r maps %d own %d sink %d vsink %d temps %d" % (
        pos, _slot_tuple(slot), maps_on, own_on, sink_on,
        vsink_on, temps_on)
    assert got == want, "text at %s" % where
    assert got_order == py_order, "order at %s" % where
    assert got_sink == py_sink, "sink at %s" % where
    assert got_vsink == py_vsink, "vsink at %s" % where
    return (want is not None, len(py_order) > len(order),
            bool(py_sink), bool(py_vsink))


_HAND_SLOTS = [
    _ParamSlot(6, 2, False, "Word"),
    _ParamSlot(6, 2, False, "Byte"),
    _ParamSlot(6, 2, False, "Boolean"),
    _ParamSlot(6, 2, True, "Word"),
    _ParamSlot(4, 4, False, "LongInt"),
    _ParamSlot(8, 4, False, "string"),
    _ParamSlot(8, 4, True, "string"),
    _ParamSlot(8, 4, False, "Pointer"),
    _ParamSlot(8, 4, True, "Pointer"),
    _ParamSlot(8, 4, False, "Text"),
    _ParamSlot(6, 6, False, "Word"),
    _ParamSlot(6, 2, False, "bogus"),
]


@NEEDS_S1B_HELP
def test_pas_string_literal():
    rust = _accel._rust.h_pas_string_literal
    py = _reconstruct_mod._pas_string_literal
    rng = random.Random(0x9A5)
    cases = [b"", b"abc", b"a'b", b"'", b"\x00\x01\x1f\x7f\x80\xff",
             b"a\x00b\xffcd", bytes(range(256))]
    cases += [bytes(rng.randrange(256) for _ in range(rng.randrange(40)))
              for _ in range(2000)]
    for text in cases:
        assert rust(bytes(text)) == py(bytes(text)), text
    assert py(b"") == "''"


@NEEDS_S1B_HELP
def test_param_arg_text_sweep():
    hits = [0, 0, 0, 0]
    checked = 0
    for span_idx, (insns, ctx, _) in enumerate(captured_spans()):
        if not insns:
            continue
        rows = _rows_of(insns)
        slots = list(ctx.slots)[:2]
        for group in list(ctx.params.values())[:1]:
            slots.extend(group[:1])
        for group in list(ctx.cross_slots.values())[:1]:
            slots.extend(group[:1])
        slots += _HAND_SLOTS[:3]
        for pos in _sample(positions(len(insns)), 8):
            for slot in slots:
                for vsink_on, temps_on in ((False, False),
                                                 (True, True)):
                    seen = _pat_both(insns, rows, pos, slot, ctx,
                                     [], True, True, True,
                                     vsink_on, temps_on)
                    for i, flag in enumerate(seen):
                        hits[i] += flag
                    checked += 1
                if span_idx < 10:
                    seen = _pat_both(insns, rows, pos, slot, ctx,
                                     [], False, False, False,
                                     False, False)
                    checked += 1
    print("param_arg hits (text, order, sink, votes):", hits)
    assert checked > 1000
    assert hits[0] > 0


@NEEDS_S1B_HELP
def test_param_arg_text_hand_slots():
    checked = 0
    for insns, ctx, _ in captured_spans()[:4]:
        if not insns:
            continue
        rows = _rows_of(insns)
        for pos in _sample(positions(len(insns)), 12):
            for slot in _HAND_SLOTS:
                _pat_both(insns, rows, pos, slot, ctx, [], True,
                          True, True, True, True)
                checked += 1
    assert checked > 100


@NEEDS_S1B_HELP
def test_param_arg_text_pos_edges():
    rust = _accel._rust.h_param_arg_text
    insns, ctx, _ = next(
        span for span in captured_spans() if span[0])
    rows = _rows_of(insns)
    slot = _HAND_SLOTS[0]
    # Negative positions wrap like the original's indexing.
    _pat_both(insns, rows, -1, slot, ctx, [], True, True,
              True, True, True)
    _pat_both(insns, rows, -len(insns), slot, ctx, [], True,
              True, True, True, True)
    # Out-of-range positions fail with IndexError both sides.
    with pytest.raises(IndexError):
        U._param_arg_text(insns, len(insns), slot, ctx.variables,
                          ctx.record_text, ctx.prefix, [])
    with pytest.raises(IndexError, match="out of range"):
        rust(rows, len(insns), _slot_tuple(slot), ctx, [],
             True, True, True, True, True)
    with pytest.raises(IndexError):
        U._param_arg_text(insns, -len(insns) - 1, slot,
                          ctx.variables, ctx.record_text,
                          ctx.prefix, [])
    with pytest.raises(IndexError, match="out of range"):
        rust(rows, -len(insns) - 1, _slot_tuple(slot), ctx, [],
             True, True, True, True, True)


def _hand_ctx(**kw):
    base = dict(helpers={}, variables={}, prefix="", record_text={},
                run_order=(), run_ranges=(), spans=(), entries={},
                own_entries={}, code_units={}, system_seg=None,
                paragraph=0, body_start=0, body_end=99)
    base.update(kw)
    return U._SpanCtx(**base)


def _fix(name, raws, ctx, slot, want):
    hit = [ins(raw, mnemonic=mn, op_str=op)
           for raw, mn, op in raws]
    for i, addr in zip(hit, range(0, 5 * len(hit), 5)):
        i.addr = addr
    order, sink, vsink = [], [], []
    text = U._param_arg_text(
        hit, 0, slot, ctx.variables, ctx.record_text, ctx.prefix,
        order, ctx.frame_locals, ctx.slots, ctx.table_layouts,
        ctx.frame_caps, ctx.string_caps, sink=sink, vsink=vsink,
        param_temps=ctx.param_temps)
    assert (text, order, sink, vsink) == want, name
    got, got_order, got_sink, got_vsink = \
        _accel._rust.h_param_arg_text(
            _rows_of(hit), 0, _slot_tuple(slot), ctx, [],
            True, True, True, True, True)
    assert (got, got_order, got_sink, got_vsink) == want, name


@NEEDS_S1B_HELP
def test_param_arg_text_fixtures():
    var_str = _ParamSlot(8, 4, True, "string")
    val_str = _ParamSlot(8, 4, False, "string")
    # Sized frame-local string under var string: names plus
    # records the V- relaxation.
    _fix("lea-sink",
         [(b"\x8d\x7e\xf8", "lea", "di, [bp - 8]"),
          (b"\x16", "push", "ss"),
          (b"\x57", "push", "di")],
         _hand_ctx(frame_locals={8: ("S", "string")},
                   frame_caps={8: 10}),
         var_str, ("S", [], [True], []))
    # Sized global string under var string: same via push ds.
    _fix("ds-sink",
         [(b"\xbf\x00\x01", "mov", "di, 0x100"),
          (b"\x1e", "push", "ds"),
          (b"\x57", "push", "di")],
         _hand_ctx(variables={0x100: ("G", "string")},
                   string_caps={0x100: 5}),
         var_str, ("G", [], [True], []))
    # Same-width sign mismatch votes the cell, then declines.
    _fix("ds-vote",
         [(b"\xbf\x00\x01", "mov", "di, 0x100"),
          (b"\x1e", "push", "ds"),
          (b"\x57", "push", "di")],
         _hand_ctx(variables={0x100: ("W", "word")}),
         _ParamSlot(8, 4, True, "Integer"),
         (None, [], [], [("var", 0x100, "integer")]))
    # Caller parameter through its own slot.
    _fix("push-bp",
         [(b"\xff\x76\x06", "push", "word ptr [bp + 6]")],
         _hand_ctx(slots=(_ParamSlot(6, 2, False, "Word"),)),
         _ParamSlot(6, 2, False, "Word"), ("A0", [], [], []))
    # Named global word through a mov setup.
    _fix("word-mem",
         [(b"\xa1\x00\x01", "mov", "ax, [0x100]"),
          (b"\x50", "push", "ax")],
         _hand_ctx(variables={0x100: ("W", "word")}),
         _ParamSlot(6, 2, False, "Word"), ("W", [], [], []))
    # LongInt immediate through cwd/push pair.
    _fix("long-imm",
         [(b"\xb8\x05\x00", "mov", "ax, 5"),
          (b"\x99", "cwd", ""),
          (b"\x52", "push", "dx"),
          (b"\x50", "push", "ax")],
         _hand_ctx(),
         _ParamSlot(4, 4, False, "LongInt"), ("5", [], [], []))
    # Boolean setup spells TRUE.
    _fix("bool-true",
         [(b"\xb8\x01\x00", "mov", "ax, 1"),
          (b"\x50", "push", "ax")],
         _hand_ctx(),
         _ParamSlot(6, 2, False, "Boolean"), ("True", [], [], []))
    # Frame byte cell with a 0x-prefixed disp (OTCHLAN flip).
    _fix("byte-cell-frame",
         [(b"\x8a\x86\xff\xf4", "mov",
           "al, byte ptr [bp - 0xb01]"),
          (b"\x50", "push", "ax")],
         _hand_ctx(frame_locals={2817: ("L2817", "byte")}),
         _ParamSlot(6, 2, False, "Byte"), ("L2817", [], [], []))
    # Scaled string-table element (shape mined from DIGIWARR).
    from test_accel_m1 import image_of
    win = image_of("corpus/DIGIWARR.EXE")[37477:37477 + 5]
    tctx = _hand_ctx(variables={34536: ("T", "table")}, prefix="P",
                     frame_locals={2: ("I", "word")},
                     table_layouts={34536: (34536, 2, "string",
                                             None)})
    order = []
    assert U._param_arg_text(
        win, 0, val_str, tctx.variables, tctx.record_text,
        tctx.prefix, order, tctx.frame_locals, tctx.slots,
        tctx.table_layouts, tctx.frame_caps, tctx.string_caps,
        sink=[], vsink=[], param_temps=tctx.param_temps) == "PT[I]"
    got = _accel._rust.h_param_arg_text(
        _rows_of(win), 0, _slot_tuple(val_str), tctx, [], True,
        True, True, True, True)
    assert got == ("PT[I]", [], [], [])


@NEEDS_S1B_HELP
def test_param_arg_text_real_spans():
    # Mined live arms: push-cs literal (noted into order) and
    # the push-ds value spelling.
    insns, ctx, _ = captured_spans()[0]
    rows = _rows_of(insns)
    val_str = _ParamSlot(8, 4, False, "string")
    seen = _pat_both(insns, rows, 12, val_str, ctx, [], True,
                     True, True, True, True)
    assert seen == (True, True, False, False)
    order = [0]
    seen = _pat_both(insns, rows, 12, val_str, ctx, order,
                     True, True, True, True, True)
    assert seen == (True, False, False, False)
    seen = _pat_both(insns, rows, 9, val_str, ctx, [], True,
                     True, True, True, True)
    assert seen == (True, False, False, False)


def _layout_ctx():
    from tpdecomp.helpers import HelperShape
    rec0 = U.RecordLayout(4, 8, ((0, "word", None),
                                 (2, "byte", None),
                                 (4, "string", 10)), 0)
    rec1 = U.RecordLayout(3, 8, ((0, "integer", None),
                                 (4, "string", None)), 1)
    return _hand_ctx(
        variables={0x100: ("R0", "record"), 0x200: ("R1", "record"),
                   0x300: ("T", "table"), 0x400: ("P", "table"),
                   0x500: ("W", "word"), 0x501: ("B", "byte"),
                   0x502: ("S", "string")},
        prefix="G",
        record_text={},
        arrays={0x600: ("A", 10), 0x610: ("C", 4)},
        frame_locals={8: ("L", "byte"), 12: ("M", "word"),
                      16: ("AR", "array:6:2:0")},
        slots=(_ParamSlot(6, 2, False, "Byte"),
               _ParamSlot(8, 4, True, "Real")),
        table_layouts={0x300: (10, 2, "word", None),
                       0x400: (5, 4, "pointer", None),
                       0x410: (8, 2, "string", 20)},
        record_layouts={0x100: rec0, 0x200: rec1},
        pointer_layouts={0x400: {0: ("string", None)}},
        string_caps={0x502: 12},
        helpers={0x118: HelperShape("real_trunc", 0, False, "")},
        system_seg=0x90)


@NEEDS_S1B_HELP
def test_array_element():
    rust = _accel._rust.h_array_element
    ctx = _layout_ctx()
    offs = [0x5FF, 0x600, 0x605, 0x609, 0x60A, 0x610, 0x613,
            0x614, 0, -1]
    calls = [(ctx, o) for o in offs]
    check(lambda c, o: _reconstruct_mod._array_element(c.arrays, o),
          lambda c, o: rust(c, o), calls, "array_element")
    assert rust(ctx, 0x607) == ("A", 7)


@NEEDS_S1B_HELP
def test_own_name():
    rust = _accel._rust.h_own_name
    ctx = _layout_ctx()
    ctx.entries = {7: {0x10: "PROC"}}
    ctx.paragraph = 7
    for target, want in ((0x10, "PROC"), (0x20, "P0020"), (0, "P0000")):
        assert rust(ctx, target) == ctx.own_name(target) == want
    ctx.paragraph = 9
    assert rust(ctx, 0x10) == "P0010"


@NEEDS_S1B_HELP
def test_byte_target():
    rust = _accel._rust.h_byte_target
    ctx = _layout_ctx()
    offs = [0x500, 0x501, 0x502, 0x600, 0x607, 0x610, 0x613,
            0x700, 0, -1]
    calls = [(ctx, o) for o in offs]
    check(lambda c, o: U._byte_target(c, o),
          lambda c, o: rust(c, o), calls, "byte_target")
    assert rust(ctx, 0x501) == "GB"


@NEEDS_S1B_HELP
def test_widen_name():
    rust = _accel._rust.h_widen_name
    ctx = _layout_ctx()
    kinds = [("byte",), ("word", "integer"), ("byte", "word"),
             (), ("bogus",)]
    keys = [0x500, 0x501, 8, 12, 6, 8, 99, -1]
    calls = [(ctx, (s, k), list(ks))
             for s in ("global", "local", "param", "bogus")
             for k in keys for ks in kinds]
    check(lambda c, p, k: U._widen_name(c, p, tuple(k)),
          lambda c, p, k: rust(c, p, k), calls, "widen_name")


@NEEDS_S1B_HELP
def test_ifield_kind():
    rust = _accel._rust.h_ifield_kind
    ctx = _layout_ctx()
    parts = [("ifield", ("counter", "local", 8, 0), 8, 0x100, 2),
             ("ifield", ("counter", "local", 8, 0), 8, 0x100, 1),
             ("ifield", ("counter", "local", 8, 0), 8, 0x102, 1),
             ("ifield", ("counter", "local", 8, 0), 8, 0x104, 2),
             ("ifield", ("counter", "local", 8, 0), 8, 0x200, 2),
             ("ifield", ("counter", "local", 8, 0), 8, 0x204, 2),
             ("ifield", ("counter", "local", 8, 0), 4, 0x100, 2),
             ("ifield", ("counter", "local", 8, 0), 8, 0x999, 2),
             ("ifield", ("counter", "local", 8, 0), 8, 0x100, 3),
             ("ifield", ("counter", "local", 8, 0), 8, 0x101, 1)]
    calls = [(ctx, p) for p in parts]
    check(lambda c, p: U._ifield_kind(c, p),
          lambda c, p: rust(c, p), calls, "ifield_kind")
    assert rust(ctx, parts[0]) == "word"
    assert rust(ctx, parts[2]) == "byte"
    with pytest.raises(ValueError):
        rust(ctx, ("ifield", 8, 0x100, 2))


@NEEDS_S1B_HELP
def test_word_ref_entry():
    rust = _accel._rust.h_word_ref_entry
    ctx = _layout_ctx()
    refs = [(t, v) for t in ("mem", "frame", "imm", "bogus", 7)
            for v in (0x500, 0x501, 0x999, 8, 12, 6, -8, -12,
                      -99, 0)]
    for tag, val in refs:
        want = U._word_ref_entry(ctx, (tag, val))
        assert rust(ctx, tag, val) == want, (tag, val)
    assert rust(ctx, "mem", 0x500) == ("GW", "word")
    assert rust(ctx, "frame", -8) == ("L", "byte")


@NEEDS_S1B_HELP
def test_real_const():
    rust = _accel._rust.h_real_const
    checked = 0
    for insns, _, _ in captured_spans():
        if not insns:
            continue
        rows = _rows_of(insns)
        for regs in ((0, 1, 2), (0, 1, 3), (3, 4, 5)):
            calls = [(rows, pos, regs)
                     for pos in _sample(positions(len(rows)), 20)]
            check(lambda r, p, g: U._real_const(insns, p, g),
                  lambda r, p, g: rust(r, p, g),
                  calls, "real_const")
            checked += len(calls)
    assert checked > 100
    hit = [ins(b"\xb8\x00\x81", mnemonic="mov", op_str="ax, 0x8100"),
           ins(b"\x31\xc9", mnemonic="xor", op_str="cx, cx"),
           ins(b"\xba\x00\x00", mnemonic="mov", op_str="dx, 0")]
    for i, addr in zip(hit, (0, 3, 5)):
        i.addr = addr
    assert U._real_const(hit, 0, (0, 1, 2)) == \
        rust(_rows_of(hit), 0, (0, 1, 2)) != None


@NEEDS_S1B_HELP
def test_real_reg_leaf():
    rust = _accel._rust.h_real_reg_leaf
    ctx = _layout_ctx()
    ctx.slots = (_ParamSlot(8, 4, False, "Real"),)
    hit = [ins(b"\x8b\x86\x08\x00", mnemonic="mov",
               op_str="ax, word ptr [bp + 8]"),
           ins(b"\x8b\x8e\x0a\x00", mnemonic="mov",
               op_str="cx, word ptr [bp + 10]"),
           ins(b"\x8b\x96\x0c\x00", mnemonic="mov",
               op_str="dx, word ptr [bp + 12]")]
    for i, addr in zip(hit, (0, 4, 8)):
        i.addr = addr
    rows = _rows_of(hit)
    want = U._real_reg_leaf(ctx, hit, 0, (0, 1, 2))
    assert rust(rows, 0, (0, 1, 2), ctx) == want == ("A0", 3)
    for regs in ((0, 1, 3), (1, 0, 2)):
        assert U._real_reg_leaf(ctx, hit, 0, regs) is None
        assert rust(rows, 0, regs, ctx) is None
    checked = 0
    for insns, ictx, _ in captured_spans():
        if not insns:
            continue
        irows = _rows_of(insns)
        calls = [(irows, pos, (0, 1, 2), ictx)
                 for pos in _sample(positions(len(irows)), 10)]
        check(lambda r, p, g, c: U._real_reg_leaf(c, insns, p, g),
              lambda r, p, g, c: rust(r, p, g, c),
              calls, "real_reg_leaf")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_record_field_at():
    rust = _accel._rust.h_record_field_at
    ctx = _layout_ctx()
    addrs = [0x100, 0x102, 0x104, 0x108, 0x110, 0x118, 0x11F,
             0x120, 0x200, 0x204, 0x208, 0x210, 0x218, 0xFF,
             0, -1, 0x300]
    calls = [(ctx, a) for a in addrs]
    check(lambda c, a: U._record_field_at(c, a),
          lambda c, a: rust(c, a), calls, "record_field_at")
    assert rust(ctx, 0x100) == ("GR0[0].F0000", "word", None)
    assert rust(ctx, 0x204) == ("GR1[1].F0004", "string", None)
    assert rust(ctx, 0x104) == ("GR0[0].F0004", "string", 10)


@NEEDS_S1B_HELP
def test_frame_array_element():
    rust = _accel._rust.h_frame_array_element
    ctx = _layout_ctx()
    args = [(f, s, c) for f in (6, 7) for s in (2, 3)
            for c in (("local", 8), ("local", 12), ("local", 99),
                      ("global", 0x501), ("global", 0x500),
                      ("global", 0x999), ("bogus", 8))]
    calls = [(ctx, f, s, c) for f, s, c in args]
    check(lambda c, f, s, k: U._frame_array_element(c, f, s, k),
          lambda c, f, s, k: rust(c, f, s, k),
          calls, "frame_array_element")
    assert rust(ctx, 6, 2, ("local", 8)) == "AR[L]"


@NEEDS_S1B_HELP
def test_call_args_text():
    rust = _accel._rust.h_call_args_text
    hit = [ins(b"\xb8\x05\x00", mnemonic="mov", op_str="ax, 5"),
           ins(b"\x50", mnemonic="push", op_str="ax"),
           ins(b"\xb8\x01\x00", mnemonic="mov", op_str="ax, 1"),
           ins(b"\x50", mnemonic="push", op_str="ax")]
    for i, addr in zip(hit, (0, 3, 4, 7)):
        i.addr = addr
    rows = _rows_of(hit)
    ctx = _hand_ctx(variables={})
    declarable = [_ParamSlot(6, 2, False, "Word"),
                  _ParamSlot(8, 2, False, "Boolean")]
    raw_args = [("word", 1, 0), ("word", 1, 2)]
    order, vrelax = [], []
    want = U._call_args_text(ctx, hit, declarable, raw_args, order)
    # Note: the original appends vrelax into ctx.vrelax.
    py_relax = list(ctx.vrelax)
    got, got_order, got_relax = rust(
        rows, [_slot_tuple(s) for s in declarable], raw_args,
        ctx, [])
    assert (got, got_order, got_relax) == (want, order, py_relax)
    assert want == ["5", "True"]
    # Length and shape gates decline without touching sinks.
    for bad_decl, bad_args in (
            (declarable[:1], raw_args),
            (declarable, [("far", 2, 0), ("word", 1, 2)]),
            (declarable, [("word", 1, 0), ("word", 2, 2)])):
        order2 = []
        assert U._call_args_text(ctx, hit, bad_decl, bad_args,
                                 order2) is None
        got2 = rust(rows, [_slot_tuple(s) for s in bad_decl],
                    bad_args, ctx, [])
        assert got2 == (None, [], [])


@NEEDS_S1B_HELP
def test_record_field_ref():
    rust = _accel._rust.h_record_field_ref
    ctx = _layout_ctx()
    calls = [(ctx, cnt, 8, addr, w)
             for cnt in ("I", "I + 1", "X-2")
             for addr in (0x100, 0x102, 0xF8, 0xFA, 0x200,
                         0x1F8, 0x999)
             for w in (1, 2, 3)]
    check(lambda c, n, f, a, w: U._record_field_ref(c, n, f, a, w),
          lambda c, n, f, a, w: rust(c, n, f, a, w),
          calls, "record_field_ref")
    assert rust(ctx, "I", 8, 0x100, 2) == "GR0[I].F0000"
    assert rust(ctx, "I + 1", 8, 0xF8, 2) == "GR0[(I + 1) - 1].F0000"


@NEEDS_S1B_HELP
def test_word_table_text():
    rust = _accel._rust.h_word_table_text
    ctx = _layout_ctx()
    parts = [("table", s, i, a, f, b)
             for s in ("local", "param", "global", "bogus")
             for i in (8, 12, 6, 0x501, 0x500, 99)
             for a in (0, 1, -1)
             for f in (2, 4)
             for b in (0x300, 0x400, 0x410, 0x999)]
    calls = [(ctx, p) for p in parts]
    check(lambda c, p: U._word_table_text(c, p),
          lambda c, p: rust(c, p), calls, "word_table_text")
    assert rust(ctx, ("table", "local", 8, 0, 2, 0x300)) == \
        ("GT[L]", "word")
    with pytest.raises(ValueError):
        rust(ctx, ("table", "local", 8, 0, 2))


@NEEDS_S1B_HELP
def test_ptr_table_field():
    rust = _accel._rust.h_ptr_table_field
    ctx = _layout_ctx()
    parts = [("ptable", s, i, a, f, 0x400, fld)
             for s in ("local", "global", "bogus")
             for i in (8, 12, 0x500, 99)
             for a in (0, 2, -2)
             for f in (4, 2)
             for fld in (0, 3, 19, 20, -1)]
    calls = [(ctx, p) for p in parts]
    check(lambda c, p: U._ptr_table_field(c, p),
          lambda c, p: rust(c, p), calls, "ptr_table_field")
    assert rust(ctx, ("ptable", "local", 8, 0, 4, 0x400, 0)) == \
        ("GP[L]^", "string", None)
    assert rust(ctx, ("ptable", "local", 8, 0, 4)) is None


@NEEDS_S1B_HELP
def test_table_source_text():
    rust = _accel._rust.h_table_source_text
    ctx = _layout_ctx()
    calls = [(ctx, ("table", s, i, a, 8, b), cap)
             for s in ("local", "global", "bogus")
             for i in (8, 12, 0x500, 99)
             for a in (0, 1, -1)
             for b in (0x104, 0xFC, 0x204, 0x410, 0x999)
             for cap in (None, 10, 20, 7)]
    check(lambda c, p, k: U._table_source_text(c, p, k),
          lambda c, p, k: rust(c, p, k), calls,
          "table_source_text")
    assert rust(ctx, ("table", "local", 8, 0, 8, 0x104),
                None) == "GR0[L].F0004"
    assert rust(ctx, ("table", "local", 8, 0, 8, 0xFC),
                None) == "GR0[L - 1].F0004"


@NEEDS_S1B_HELP
def test_trunccall_at():
    rust = _accel._rust.h_trunccall_at
    ctx = _layout_ctx()
    ctx.entries = {7: {0x40: "F"}}
    ctx.paragraph = 7
    ctx.body_start = 0
    ctx.params = {0x40: (_ParamSlot(6, 2, False, "Word"),)}
    ctx.spans = (0x40,)
    hit = [ins(b"\x9a\x18\x01\x90\x00", mnemonic="lcall",
               op_str="0x90, 0x118", far_call=(0x90, 0x118)),
           ins(b"\x50", mnemonic="push", op_str="ax"),
           ins(b"\xe8\x00\x00", mnemonic="call", op_str="0x40",
               branch_target=0x40)]
    for i, addr in zip(hit, (0, 5, 6)):
        i.addr = addr
    rows = _rows_of(hit)
    want = U._trunccall_at(ctx, hit, 0, "X", {0x40}, {0x40: 2})
    assert rust(rows, 0, "X", ctx) == want
    assert want == ("F(Trunc(X))", 3, None)
    # Misses: bad helper, missing push, ret mismatch.
    assert U._trunccall_at(ctx, hit, 1, "X", {0x40},
                           {0x40: 2}) is None
    assert rust(rows, 1, "X", ctx) is None
    ctx.params = {0x40: (_ParamSlot(8, 4, False, "string"),)}
    assert U._trunccall_at(ctx, hit, 0, "X", {0x40},
                           {0x40: 4}) is None
    assert rust(rows, 0, "X", ctx) is None


def _ifield_ctx():
    ctx = _layout_ctx()
    ctx.frame_locals[20] = ("K", "integer")
    ctx.slots = (_ParamSlot(6, 2, False, "Word"),
                 _ParamSlot(10, 2, False, "Byte"))
    return ctx


@NEEDS_S1B_HELP
def test_ifield_counter_text():
    rust = _accel._rust.h_ifield_counter_text
    ctx = _ifield_ctx()
    counters = [(t, s, i, a)
                for t in ("counter", "bogus")
                for s in ("local", "param", "global", "bogus")
                for i in (8, 12, 20, 6, 10, 0x500, 99)
                for a in (0, 2, -3)]
    # Nested parts recurse through the field renderer.
    counters += [("ifield", ("counter", "local", 8, 0), 8, 0x100,
                  2),
                 ("ifield", ("counter", "global", 0x500, 0), 8,
                  0x100, 2)]
    calls = [(ctx, c) for c in counters]
    check(lambda c, k: U._ifield_counter_text(c, k),
          lambda c, k: rust(c, k), calls, "ifield_counter_text")
    assert rust(ctx, ("counter", "local", 8, 0)) == "L"
    assert rust(ctx, ("counter", "param", 6, 0)) == "A0"
    assert rust(ctx, ("counter", "param", 6, -3)) == "A0 - 3"
    with pytest.raises(ValueError):
        rust(ctx, ("counter", "local", 8))
    with pytest.raises(ValueError):
        U._ifield_counter_text(ctx, ("ifield", "local", 8, 0))
    with pytest.raises(ValueError):
        rust(ctx, ("ifield", "local", 8, 0))


@NEEDS_S1B_HELP
def test_indexed_field_text():
    rust = _accel._rust.h_indexed_field_text
    ctx = _ifield_ctx()
    parts = [("ifield", c, 8, d, w)
             for c in (("counter", "local", 8, 0),
                       ("counter", "global", 0x500, 1),
                       ("bogus", "local", 8, 0))
             for d in (0x100, 0xF8, 0x200, 0x999)
             for w in (1, 2, 3)]
    calls = [(ctx, p) for p in parts]
    check(lambda c, p: U._indexed_field_text(c, p),
          lambda c, p: rust(c, p), calls, "indexed_field_text")
    assert rust(ctx, ("ifield", ("counter", "local", 8, 0), 8,
                      0x100, 2)) == "GR0[L].F0000"


@NEEDS_S1B_HELP
def test_real_second():
    rust = _accel._rust.h_real_second
    checked = 0
    for insns, ctx, _ in captured_spans():
        if not insns:
            continue
        rows = _rows_of(insns)
        calls = [(rows, pos, ctx)
                 for pos in _sample(positions(len(rows)), 20)]
        check(lambda r, p, c: U._real_second(c, insns, p),
              lambda r, p, c: rust(r, p, c), calls, "real_second")
        checked += len(calls)
    assert checked > 100
    hit = [ins(b"\xb9\x05\x00", mnemonic="mov", op_str="cx, 5"),
           ins(b"\xbe\x00\x00", mnemonic="mov", op_str="si, 0"),
           ins(b"\xbf\x00\x00", mnemonic="mov", op_str="di, 0")]
    for i, addr in zip(hit, (0, 3, 6)):
        i.addr = addr
    ctx = _hand_ctx()
    want = U._real_second(ctx, hit, 0)
    assert rust(_rows_of(hit), 0, ctx) == want != None


@NEEDS_S1B_HELP
def test_word_ref_text():
    rust = _accel._rust.h_word_ref_text
    ctx = _layout_ctx()
    calls = [(ctx, t, v, k)
             for t in ("mem", "frame", "imm", "bogus")
             for v in (0x500, 0x501, 8, 12, 6, -8, 99)
             for k in ("word", "integer", "byte", "bogus")]
    check(lambda c, t, v, k: U._word_ref_text(c, (t, v), k),
          lambda c, t, v, k: rust(c, t, v, k),
          calls, "word_ref_text")


@NEEDS_S1B_HELP
def test_ptr_table_text():
    rust = _accel._rust.h_ptr_table_text
    ctx = _layout_ctx()
    parts = [("ptable", s, i, a, 4, 0x400, f)
             for s in ("local", "global", "bogus")
             for i in (8, 12, 0x500, 99)
             for a in (0, 1)
             for f in (0, 1)]
    calls = [(ctx, p, cap) for p in parts
             for cap in (None, 10)]
    check(lambda c, p, k: U._ptr_table_text(c, p, k),
          lambda c, p, k: rust(c, p, k), calls, "ptr_table_text")
    assert rust(ctx, ("ptable", "local", 8, 0, 4, 0x400, 0),
                None) == "GP[L]^"


@NEEDS_S1B_HELP
def test_table_field_text():
    rust = _accel._rust.h_table_field_text
    ctx = _layout_ctx()
    groups = [("tablefield", s, i, a, 8, ab, fd, w, ex)
              for s in ("local", "global", "bogus")
              for i in (8, 12, 0x500, 99)
              for a in (0, 1)
              for ab in (None, 0, 8)
              for fd in (0x100, 0xF8, 0x104)
              for w in (1, 2)
              for ex in (False, True)]
    calls = [(ctx, g) for g in groups]
    check(lambda c, g: U._table_field_text(c, g),
          lambda c, g: rust(c, g), calls, "table_field_text")
    with pytest.raises(ValueError):
        rust(ctx, ("tablefield", "local", 8, 0, 8, None, 0x100,
                   2))


@NEEDS_S1B_HELP
def test_word_signed_text():
    rust = _accel._rust.h_word_signed_text
    ctx = _layout_ctx()
    calls = [(ctx, t, v, k)
             for t in ("mem", "frame", "imm")
             for v in (0x500, 0x501, 8, 12, 6, -8, 99)
             for k in ("word", "integer", "byte", "shortint",
                       "longint", "bogus")]
    check(lambda c, t, v, k: U._word_signed_text(c, (t, v), k),
          lambda c, t, v, k: rust(c, t, v, k),
          calls, "word_signed_text")
    assert rust(ctx, "mem", 0x500, "integer") == "Integer(GW)"
    assert rust(ctx, "mem", 0x500, "word") == "GW"


def _leaf_both(rust_fn, py_fn, insns, rows, pos, ctx):
    live = ctx
    want = py_fn(live, insns, pos)
    want_relax = list(live.vrelax)
    got, got_relax = rust_fn(rows, pos, ctx)
    assert (got, got_relax) == (want, want_relax), pos
    return want is not None


@NEEDS_S1B_HELP
def test_call_fed_leaf():
    rust = _accel._rust.h_call_fed_leaf
    hits = 0
    checked = 0
    for insns, ctx, _ in captured_spans():
        if not insns:
            continue
        rows = _rows_of(insns)
        for pos in _sample(positions(len(rows)), 12):
            live_ctx = ctx
            # Fresh relax sink per call (the twin appends).
            import copy
            probe_ctx = copy.deepcopy(ctx)
            probe_ctx.vrelax = []
            want = U._call_fed_leaf(probe_ctx, insns, pos)
            got, got_relax = rust(rows, pos, probe_ctx)
            assert (got, got_relax) == (want, probe_ctx.vrelax), pos
            hits += want is not None
            checked += 1
    print("call_fed hits:", hits)
    assert checked > 100
    # Hand: push arg, near Word call, xor widening.
    ctx = _hand_ctx(variables={0x100: ("W", "word")},
                    spans=(0x40,),
                    params={0x40: (_ParamSlot(6, 2, False, "Word"),)},
                    results={0x40: "Word"},
                    entries={7: {0x40: "F"}}, paragraph=7,
                    body_start=0)
    hit = [ins(b"\xff\x36\x00\x01", mnemonic="push",
               op_str="word ptr [0x100]"),
           ins(b"\xe8\x00\x00", mnemonic="call", op_str="0x40",
               branch_target=0x40),
           ins(b"\x31\xd2", mnemonic="xor", op_str="dx, dx")]
    for i, addr in zip(hit, (0, 4, 7)):
        i.addr = addr
    want = U._call_fed_leaf(ctx, hit, 0)
    got, _ = rust(_rows_of(hit), 0, ctx)
    assert got == want == ("F(W)", "word", 3)


@NEEDS_S1B_HELP
def test_int_leaf_load():
    rust = _accel._rust.h_int_leaf_load
    hits = 0
    checked = 0
    for insns, ctx, _ in captured_spans():
        if not insns:
            continue
        import copy
        rows = _rows_of(insns)
        for pos in _sample(positions(len(rows)), 12):
            probe_ctx = copy.deepcopy(ctx)
            probe_ctx.vrelax = []
            want = U._int_leaf_load(probe_ctx, insns, pos)
            got, got_relax = rust(rows, pos, probe_ctx)
            assert (got, got_relax) == (want, probe_ctx.vrelax), pos
            hits += want is not None
            checked += 1
    print("int_leaf hits:", hits)
    assert checked > 100
    assert hits > 0
    # Widening families by hand.
    ctx = _hand_ctx(variables={0x100: ("W", "word"),
                               0x102: ("I", "integer"),
                               0x104: ("B", "byte"),
                               0x106: ("S", "shortint"),
                               0x108: ("L", "longint"),
                               0x10A: ("H", "word")})
    fams = [
        ([(b"\xa1\x00\x01", "mov", "ax, word ptr [0x100]"),
          (b"\x99", "cwd", "")], ("Integer(W)", "integer", 2)),
        ([(b"\xa1\x02\x01", "mov", "ax, word ptr [0x102]"),
          (b"\x31\xd2", "xor", "dx, dx")], ("Word(I)", "word", 2)),
        ([(b"\xa1\x08\x01", "mov", "ax, word ptr [0x108]"),
          (b"\x8b\x16\x0a\x01", "mov", "dx, word ptr [0x10a]")],
         ("L", "longint", 2)),
        ([(b"\x8a\x06\x04\x01", "mov", "al, byte ptr [0x104]"),
          (b"\x30\xe4", "xor", "ah, ah"),
          (b"\x31\xd2", "xor", "dx, dx")], ("B", "byte", 3)),
        ([(b"\x8a\x06\x06\x01", "mov", "al, byte ptr [0x106]"),
          (b"\x98", "cbw", ""),
          (b"\x99", "cwd", "")], ("S", "shortint", 3)),
    ]
    for raws, want in fams:
        hit = [ins(raw, mnemonic=mn, op_str=op)
               for raw, mn, op in raws]
        for i, addr in zip(hit, range(len(hit))):
            i.addr = addr
        assert U._int_leaf_load(ctx, hit, 0) == want
        got, _ = rust(_rows_of(hit), 0, ctx)
        assert got == want


@NEEDS_S1B_HELP
def test_long_leaf():
    rust = _accel._rust.h_long_leaf
    checked = 0
    for insns, ctx, _ in captured_spans():
        if not insns:
            continue
        import copy
        rows = _rows_of(insns)
        for pos in _sample(positions(len(rows)), 8):
            probe_ctx = copy.deepcopy(ctx)
            probe_ctx.vrelax = []
            want = U._long_leaf(probe_ctx, insns, pos)
            got, got_relax = rust(rows, pos, probe_ctx)
            assert (got, got_relax) == (want, probe_ctx.vrelax), pos
            checked += 1
    assert checked > 100
    # Far var LongInt through les plus es loads.
    ctx = _hand_ctx(slots=(_ParamSlot(6, 4, True, "LongInt"),))
    hit = [ins(b"\xc4\x7e\x06", mnemonic="les", op_str="di, [bp + 6]"),
           ins(b"\x26\x8b\x05", mnemonic="mov", op_str="ax, es:[di]"),
           ins(b"\x26\x8b\x55\x02", mnemonic="mov",
               op_str="dx, es:[di + 2]")]
    for i, addr in zip(hit, (0, 3, 6)):
        i.addr = addr
    assert U._long_leaf(ctx, hit, 0) == ("A0", "longint", 3)
    got, _ = rust(_rows_of(hit), 0, ctx)
    assert got == ("A0", "longint", 3)


def _real_ctx():
    from tpdecomp.helpers import HelperShape
    return _hand_ctx(
        variables={0x200: ("I", "integer")},
        helpers={0x100: HelperShape("real_mul", 0, False, "")},
        system_seg=0x90)


def _lcall(off, seg=0x90):
    return ins(bytes([0x9a]) + off.to_bytes(2, "little")
               + seg.to_bytes(2, "little"),
               mnemonic="lcall", op_str=f"0x{seg:x}, 0x{off:x}",
               far_call=(seg, off))


def _real_prog():
    prog = [ins(b"\xa1\x00\x02", mnemonic="mov",
                op_str="ax, word ptr [0x200]"),
            ins(b"\x99", mnemonic="cwd", op_str=""),
            _lcall(0x114),
            ins(b"\xb9\x05\x00", mnemonic="mov", op_str="cx, 5"),
            ins(b"\xbe\x00\x00", mnemonic="mov", op_str="si, 0"),
            ins(b"\xbf\x00\x00", mnemonic="mov", op_str="di, 0"),
            _lcall(0x100)]
    for i, addr in zip(prog, range(len(prog))):
        i.addr = addr
    return prog


@NEEDS_S1B_HELP
def test_real_int_leaf():
    rust = _accel._rust.h_real_int_leaf
    ctx = _real_ctx()
    prog = _real_prog()
    rows = _rows_of(prog)
    want = U._real_int_leaf(ctx, prog, 0)
    assert rust(rows, 0, ctx) == want == ("I", 3)
    assert U._real_int_leaf(ctx, prog, 1) is None
    assert rust(rows, 1, ctx) is None
    checked = 0
    for insns, ictx, _ in captured_spans():
        if not insns:
            continue
        irows = _rows_of(insns)
        calls = [(irows, pos, ictx)
                 for pos in _sample(positions(len(irows)), 12)]
        check(lambda r, p, c: U._real_int_leaf(c, insns, p),
              lambda r, p, c: rust(r, p, c), calls,
              "real_int_leaf")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_real_parses():
    rust = _accel._rust.h_real_parses
    ctx = _real_ctx()
    prog = _real_prog()
    rows = _rows_of(prog)
    want = U._real_parses(ctx, prog, 0)
    assert rust(rows, 0, ctx) == want
    assert len(want) == 3
    assert want[0] == ("I", 3, 0)
    # Fed-numerator arm, spliced from a mined Random shape.
    insns, fctx, _ = captured_spans()[4]
    end, seen = 83, 0
    while seen < 11:
        seen += len(insns[end].raw)
        end += 1
    import copy
    from tpdecomp.helpers import HelperShape
    hit = list(insns[83:end]) + [_lcall(0x118, fctx.system_seg)]
    live = copy.deepcopy(fctx)
    live.helpers[0x118] = HelperShape("int_to_real", 0, False, "")
    want = U._real_parses(live, hit, 0)
    assert rust(_rows_of(hit), 0, live) == want == \
        [("Random(50)", 5, 0)]
    checked = 0
    for sinsns, ictx, _ in captured_spans():
        if not sinsns:
            continue
        irows = _rows_of(sinsns)
        calls = [(irows, pos, ictx)
                 for pos in _sample(positions(len(irows)), 8)]
        check(lambda r, p, c: U._real_parses(c, sinsns, p),
              lambda r, p, c: rust(r, p, c), calls, "real_parses")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_real_cmp_at():
    rust = _accel._rust.h_real_cmp_at
    ctx = _real_ctx()
    prog = _real_prog()[:6] + [
        _lcall(0x110),
        ins(b"\x75\x02", mnemonic="jne", op_str="0x9",
            branch_target=9)]
    for i, addr in zip(prog, range(len(prog))):
        i.addr = addr
    rows = _rows_of(prog)
    want = U._real_cmp_at(ctx, prog, 0)
    assert rust(rows, 0, ctx) == want
    assert want is not None and want[2] == "="
    checked = 0
    for insns, ictx, _ in captured_spans():
        if not insns:
            continue
        irows = _rows_of(insns)
        calls = [(irows, pos, ictx)
                 for pos in _sample(positions(len(irows)), 8)]
        check(lambda r, p, c: U._real_cmp_at(c, insns, p),
              lambda r, p, c: rust(r, p, c), calls, "real_cmp_at")
        checked += len(calls)
    assert checked > 100


@NEEDS_S1B_HELP
def test_realtruncx_text():
    rust = _accel._rust.h_realtruncx_text
    ctx = _real_ctx()
    prog = _real_prog()
    rows = _rows_of(prog)
    assert U._realtruncx_text(ctx, prog, 0, 3) == "Trunc(I)"
    assert rust(rows, 0, 3, ctx) == "Trunc(I)"
    for start, end in ((0, 0), (2, 2), (-1, 3), (0, 99), (3, 0)):
        assert U._realtruncx_text(ctx, prog, start, end) is None
        assert rust(rows, start, end, ctx) is None


def _computed_ctx():
    return _hand_ctx(variables={0x100: ("I", "integer"),
                                 0x102: ("J", "integer"),
                                 0x104: ("L", "longint"),
                                 0x106: ("B", "byte"),
                                 0x108: ("S", "shortint"),
                                 0x10A: ("W", "word")},
                     prefix="G")


@NEEDS_S1B_HELP
def test_computed_text():
    rust = _accel._rust.h_computed_text
    ctx = _computed_ctx()
    imm = ("imm", 5)
    big = ("imm", 0x8001)
    var_i = ("var", 0x100)
    var_j = ("var", 0x102)
    var_l = ("var", 0x104)
    var_b = ("var", 0x106)
    var_s = ("var", 0x108)
    var_w = ("var", 0x10A)
    var_x = ("var", 0x999)
    groups = [
        ("shl", 0x100, 0), ("shl", 0x100, 8), ("shl", 0x10A, 0),
        ("shl4", 0x100, 0), ("inc2", 0x100, 0),
        ("sub", var_i, var_j, 0), ("sub", var_i, imm, 6),
        ("sub", var_i, var_b, 0), ("sub", var_i, var_s, 0),
        ("sub", var_i, var_w, 0), ("sub", var_i, var_x, 0),
        ("mul", var_i, big, 3, 0), ("div", var_i, var_j, 0),
        ("div1", var_i, var_j, 0), ("add", var_i, imm, 0),
        ("add4", var_i, var_j, 2),
        ("dxsub", var_i, imm, var_j, 0),
        ("dxsub", var_x, imm, var_j, 0),
        ("dxshl", var_i, imm, var_j, 0),
        ("randsub", 0x100, 7, 0), ("randsub", 0x100, 0x8002, 0),
        ("lmul", 0x100, 0x104, 0), ("lmul", 0x100, 0x102, 0),
        ("incmulsub", 0x100, 9, 0x104, 0),
        ("incmulsub", 0x10A, 9, 0x104, 0),
    ]
    for group in groups:
        names = {off: (ctx.prefix + name, kind)
                 for off, (name, kind) in ctx.variables.items()}
        want = _reconstruct_mod._computed_text(group, names)
        assert rust(group, ctx) == want, group
    assert rust(("shl", 0x100, 0), ctx) == ("GI * 2", 0x100)
    assert rust(("sub", var_i, big, 0), ctx) == \
        ("GI - -32767", 0x100)


@NEEDS_S1B_HELP
def test_render_write():
    rust = _accel._rust.h_render_write
    ctx = _computed_ctx()
    ctx.frame_locals = {8: ("F", "text"), 12: ("N", "word"),
                        16: ("C", "byte")}
    ctx.record_text = {0: b"hi"}
    ctx.slots = (_ParamSlot(6, 2, False, "Word"),)
    rows = []
    def run(groups, file_off=-8, writeln=False):
        order = []
        want = U._render_write(ctx, file_off, groups, writeln,
                               [], order)
        got, got_order, got_relax = rust(ctx, file_off, groups,
                                         writeln, rows, [])
        assert (got, got_order) == (want, order), groups
        return want
    assert run([("long", 0x100, 0)]) == ["  Write(F, GI);"]
    assert run([("long", 0x100, 0)], writeln=True) == \
        ["  WriteLn(F, GI);"]
    assert run([("long", 0x100, 5)]) == ["  Write(F, GI:5);"]
    assert run([("long", 0x104, 0)]) == ["  Write(F, GL);"]
    assert run([("long", 0x10A, 0)]) is None
    assert run([("wordlong", 0x10A, 0)]) == ["  Write(F, GW);"]
    assert run([("wordlocal", 12, 0)]) == ["  Write(F, N);"]
    assert run([("bytelong", "local", 16, 0)]) == \
        ["  Write(F, C);"]
    assert run([("bytelong", "global", 0x106, 0)]) == \
        ["  Write(F, GB);"]
    assert run([("cbw", 0x106, 0)]) == \
        ["  Write(F, ShortInt(GB));"]
    assert run([("cbw", 0x108, 0)]) == ["  Write(F, GS);"]
    assert run([("llocal", 12)]) is None
    assert run([("str", "cs", 0)]) == ["  Write(F, 'hi');"]
    assert run([("char", 65)]) == ["  Write(F, 'A');"]
    assert run([("char", 0)]) == ["  Write(F, #0);"]
    assert run([("bogus", 1)]) is None
    assert run([]) == ["  Write(F);"]
    # Standard files ride implicit (the global is
    # bundle-mutable, so pin it for the test).
    std = _reconstruct_mod.STANDARD_FILES
    saved = set(std)
    _reconstruct_mod.set_standard_files([0x6A2])
    try:
        assert run([("long", 0x100, 0)], file_off=0x6A2) is None
        ctx.variables[0x6A2] = ("Out", "text")
        got = run([("long", 0x100, 0)], file_off=0x6A2)
        assert got == ["  Write(GI);"], got
    finally:
        _reconstruct_mod.set_standard_files(sorted(saved))


@NEEDS_S1B_HELP
def test_render_write_arms():
    rust = _accel._rust.h_render_write
    ctx = _computed_ctx()
    ctx.frame_locals = {8: ("F", "text"), 12: ("N", "word")}
    ctx.record_text = {}
    ctx.slots = (_ParamSlot(6, 2, True, "Word"),)
    ctx.variables.update({0x200: ("R", "record"),
                          0x300: ("T", "table")})
    ctx.record_layouts = {
        0x200: U.RecordLayout(4, 8, ((0, "word", None),), 0)}
    ctx.table_layouts = {0x300: (10, 8, "string", None)}
    rows = []
    def run(groups, file_off=-8):
        order = []
        want = U._render_write(ctx, file_off, groups, False,
                               [], order)
        got, got_order, _ = rust(ctx, file_off, groups, False,
                                 rows, [])
        assert (got, got_order) == (want, order), groups
        return want
    assert run([("table", "local", 12, 0, 8, 0x300)]) == \
        ["  Write(F, GT[N]);"]
    assert run([("farparam", 6)]) == ["  Write(F, A0);"]
    assert run([("tablefield", "local", 12, 0, 8, None, 0x200,
                 2, False)]) == ["  Write(F, GR[N].F0000);"]
    assert run([("recfield", True,
                 ("ifield", ("counter", "local", 12, 0), 8,
                  0x200, 2), 1, 0)]) == \
        ["  Write(F, Integer(GR[N].F0000));"]
    assert run([("recfield", False,
                 ("ifield", ("counter", "local", 12, 0), 8,
                  0x200, 2), 2, 0)]) == \
        ["  Write(F, 2 * GR[N].F0000);"]
    assert run([("charat", "local", 12, 0)]) is None
    assert run([("wordcall", 0x40, [("word", 1, 0)], 0)]) is None
    assert run([("wordcall", 0x40, [("word", 1, 0)], 5)]) is None
    # A single over-long item declines (fold cannot split it).
    ctx.record_text = {1: b"x" * 130}
    assert run([("str", "cs", 1)]) is None
    # Multi-item folds instead.
    big = [("long", 0x100, 0)] * 30
    assert len(run(big)) == 2
    # Multi-group composes.
    assert run([("long", 0x100, 0), ("char", 65)]) == \
        ["  Write(F, GI, 'A');"]


@NEEDS_S1B_HELP
def test_pool_statement_lines():
    from tpdecomp.reconstruct import _pool_statement_lines
    rust = _accel._rust.h_pool_statement_lines
    cases = [b"", b"a", b"hi", b"it's", b"\x01\x02\xff",
             b"x" * 90, b"y" * 200, b"z" * 300,
             bytes(range(1, 64)), b"mix\x00ed\x7f\x80bytes" * 6]
    for raw in cases:
        for var in (None, "S", "G" + "S" * 100):
            assert rust(bytes(raw), var) == \
                _pool_statement_lines(bytes(raw), var), (raw, var)


@NEEDS_S1B_HELP
def test_run_pool_lines():
    rust = _accel._rust.h_run_pool_lines
    checked = 0
    for _, ctx, _ in captured_spans():
        assert rust(ctx) == U._run_pool_lines(ctx)
        checked += 1
    assert checked > 40
    base = _hand_ctx(variables={0x134: ("S", "string"),
                                0x200: ("T[0]", "string")},
                     record_text={1: b"hi", 2: b"a", 3: b"x" * 200},
                     run_order=(1, 2, 3))
    assert rust(base) == U._run_pool_lines(base)
    dup = _hand_ctx(record_text={1: b"same", 2: b"same"},
                    run_order=(1, 2))
    assert rust(dup) is None
    assert U._run_pool_lines(dup) is None
    missing = _hand_ctx(record_text={1: b"hi"}, run_order=(1, 9))
    assert rust(missing) is None
    assert U._run_pool_lines(missing) is None


@pytest.mark.extra
def test_native_context_helper_alignment(native_alignment, monkeypatch):
    if native_alignment is None:
        pytest.skip("requires --native-alignment")
    assert _accel._rust is not None and hasattr(_accel._rust, "h_var_text"), (
        "build the Python extension with S1b helper probes"
    )
    import sys
    from s1b_helper_oracle import HelperOracle

    oracle = HelperOracle(sys.modules[__name__])
    oracle.capture(monkeypatch)
    native_alignment(None, oracle.tests(), oracle.payload())
