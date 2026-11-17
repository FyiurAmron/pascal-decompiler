"""Lockstep tests for S1b-2 nested-helper twins.

Same machinery as the row lockstep: the instrumented
`_span_shapes` hands back its live nested closures, the
harness injects the live scan state into the Rust engine
before each call, and compares the return plus the full
state after. Hand states cover what corpus spans lack
(slots, frame locals, layouts, string records).
"""
import copy

import pytest

pytestmark = pytest.mark.xdist_group("nest")

from test_accel_m1 import ins, positions
from test_s1b_helpers import (_HAND_SLOTS, _hand_ctx, _layout_ctx,
                              _sample, _slot_tuple)
from test_s1b_rows import (_capture_fn, _rows_of, assert_same_found,
                           assert_same_sinks, captured_spans)
from tpdecomp import _accel
from tpdecomp import unit_reconstruct as U
from tpdecomp.reconstruct import ParamSlot as _ParamSlot

NEEDS_S1B_NEST = pytest.mark.skipif(
    _accel._rust is None or not hasattr(_accel._rust,
                                        "LockstepEngine"),
    reason="S1b probes not built")


def _live_pair(insns, ctx, soft=False):
    """(live ctx, engine, capture) over the given span data."""
    live = copy.deepcopy(ctx)
    engine = _accel._rust.LockstepEngine(_rows_of(insns), live,
                                         soft)
    cap = _capture_fn()(insns, live, soft)
    return live, engine, cap


def _nest_both(engine, live, found, consumed, py_fn, rs_name,
               args, where, rs_args=None):
    """Call both sides and compare return plus full state."""
    engine.sync(found, sorted(consumed), live)
    want = py_fn(*args)
    got = getattr(engine, rs_name)(*(args if rs_args is None
                                      else rs_args))
    assert got == want, "return at %s: %r != %r" % (
        where, got, want)
    assert_same_found(engine.found(), found, where)
    assert engine.consumed() == sorted(consumed), \
        "consumed at %s" % where
    assert_same_sinks(engine, live, where)
    return want is not None


def _row_nested(row_name, fn_name):
    """A row-nested helper as a standalone oracle function.

    `slot_of`/`want_depth` live inside a row, so the capture
    cannot see them; their bodies reference only their args,
    the ctx, and `param_slot_name`, so the extracted source
    runs faithfully standalone.
    """
    import ast
    import inspect
    import textwrap
    from tpdecomp.reconstruct import param_slot_name
    src = textwrap.dedent(inspect.getsource(U._span_shapes))
    tree = ast.parse(src)
    fn = tree.body[0]
    row = next(n for n in ast.walk(fn)
               if isinstance(n, ast.FunctionDef)
               and n.name == row_name)
    target = next(n for n in ast.walk(row)
                  if isinstance(n, ast.FunctionDef)
                  and n.name == fn_name)
    ns = {"param_slot_name": param_slot_name}
    exec(compile(ast.Module(body=[target], type_ignores=[]),
                 "<s1b_row_nested>", "exec"), ns)
    fn = ns[fn_name]

    def call(ctx, *args):
        ns["ctx"] = ctx
        return fn(*args)

    return call


def _nest_ctx():
    ctx = _layout_ctx()
    ctx.frame_locals.update({20: ("K", "integer"),
                             24: ("S", "string"),
                             28: ("T", "string")})
    ctx.slots = (_ParamSlot(6, 2, False, "Word"),
                 _ParamSlot(10, 2, True, "string"),
                 _ParamSlot(12, 4, False, "string", 20))
    ctx.param_temps = {30: "P"}
    ctx.frame_caps = {24: 10}
    ctx.string_caps = {0x502: 12}
    ctx.record_text = {0: b"hi", 4: b"there"}
    ctx.funct = "Word"
    return ctx


@NEEDS_S1B_NEST
def test_nest_note_literal():
    checked = hits = 0
    for span in (captured_spans()[0], captured_spans()[4]):
        insns, ctx, soft = span
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        offs = sorted(set(ctx.record_text) | {0, 1, 99, -1})
        for off in offs:
            where = "note_literal %d" % off
            if _nest_both(engine, live, found, consumed,
                          cap["nest"]["note_literal"],
                          "nest_note_literal", (off,), where):
                hits += 1
            checked += 1
        # Preloaded order dedups.
        found.order.append(offs[0])
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["note_literal"],
                   "nest_note_literal", (offs[0],), "dedup")
    assert checked > 0


@NEEDS_S1B_NEST
def test_nest_slot_want():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    slot_of = _row_nested("attempt_param_copy", "slot_of")
    want_depth = _row_nested("attempt_param_copy", "want_depth")
    for param in (6, 10, 12, 99, -1, 0):
        _nest_both(engine, live, found, consumed,
                   slot_of, "nest_slot_of",
                   (live, param), "slot_of %d" % param,
                   rs_args=(param,))
    assert engine.nest_slot_of(12) == ("A2", 20)
    for capacity in (0, 1, 9, 10, 11, 254, 255):
        _nest_both(engine, live, found, consumed,
                   want_depth, "nest_want_depth",
                   (live, capacity), "want_depth %d" % capacity,
                   rs_args=(capacity,))
    assert engine.nest_want_depth(10) == 14


@NEEDS_S1B_NEST
def test_nest_frame_string():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for depth in (30, 24, 28, 8, 12, 99, -1, 0):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["_frame_string"],
                   "nest_frame_string", (depth,),
                   "frame_string %d" % depth)
    assert engine.nest_frame_string(30) == ("temp", "P")


@NEEDS_S1B_NEST
def test_nest_counter_text():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for space in ("local", "global", "bogus"):
        for ident in (8, 12, 20, 24, 0x500, 0x501, 0x502, 99):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_counter_text"],
                       "nest_counter_text", (space, ident),
                       "counter %s %d" % (space, ident))


@NEEDS_S1B_NEST
def test_nest_pointer_dest():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    layouts = [{0: ("string", None)},
               {0: ("string", None), 2: ("word", None)},
               {0: ("word", None)}, {2: ("string", 5)}, {}]
    for layout in layouts:
        for field in (0, 2, 4, -1):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_pointer_dest"],
                       "nest_pointer_dest",
                       ("P", layout, field),
                       "ptr_dest %r %d" % (layout, field))
    assert engine.nest_pointer_dest(
        "P", {0: ("string", None)}, 0) == "P^"


@NEEDS_S1B_NEST
def test_nest_frame_disp():
    checked = 0
    for insns, ctx, soft in captured_spans()[:8]:
        if not insns:
            continue
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        for pos in _sample(positions(len(insns)), 15):
            for opcode, reg in ((0x8B, 0), (0x89, 3), (0x8D, 7),
                                (0x00, 0)):
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["frame_disp"],
                           "nest_frame_disp",
                           (insns[pos], opcode, reg),
                           "disp %d" % pos,
                           rs_args=(pos, opcode, reg))
                checked += 1
    assert checked > 100


@NEEDS_S1B_NEST
def test_nest_real_parses():
    checked = 0
    for insns, ctx, soft in captured_spans():
        if not insns:
            continue
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        for pos in _sample(positions(len(insns)), 6):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["real_parses"],
                       "nest_real_parses", (pos,),
                       "parses %d" % pos)
            # Twice: the second call hits the cache.
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["real_parses"],
                       "nest_real_parses", (pos,),
                       "parses cached %d" % pos)
            checked += 1
    assert checked > 100


@NEEDS_S1B_NEST
def test_nest_random_self_acc():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for space in ("global", "local", "bogus"):
        for ident in (8, 12, 0x500, 0x501, 99):
            for kind in ("word", "byte", "integer", "bogus"):
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["_random_self_acc"],
                           "nest_random_self_acc",
                           (space, ident, kind),
                           "self_acc %s %d %s" % (space, ident,
                                                 kind))


@NEEDS_S1B_NEST
def test_nest_str_dst():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for kind in ("mov", "lea", "bogus"):
        for val in (0x502, 0x500, 24, 28, 30, 99):
            for maxlen in (0xFF, 10, 12, 0):
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["_str_dst_text"],
                           "nest_str_dst_text",
                           (kind, val, maxlen),
                           "dst %s %d %d" % (kind, val, maxlen))


@NEEDS_S1B_NEST
def test_nest_frame_file_arm():
    checked = 0
    for insns, ctx, soft in captured_spans()[:10]:
        if not insns:
            continue
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        for pos in _sample(positions(len(insns)), 15):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_frame_file_arm"],
                       "nest_frame_file_arm", (pos,),
                       "file_arm %d" % pos)
            checked += 1
    assert checked > 100
    hit = [ins(b"\x8d\x76\xf8", mnemonic="lea",
               op_str="si, [bp - 8]"),
           ins(b"\x16", mnemonic="push", op_str="ss"),
           ins(b"\x56", mnemonic="push", op_str="si")]
    for i, addr in zip(hit, (0, 4, 5)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _hand_ctx())
    found, consumed = cap["found"], cap["consumed"]
    _nest_both(engine, live, found, consumed,
               cap["nest"]["_frame_file_arm"],
               "nest_frame_file_arm", (0,), "file_arm hand")
    assert engine.nest_frame_file_arm(0) == (8, 3)


@NEEDS_S1B_NEST
def test_nest_temp_scratch():
    hit = [ins(b"\x8b\x46\xf8", mnemonic="mov",
               op_str="ax, word ptr [bp - 8]"),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 3)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for depth in (8, 30, 24, 40, 200, 300):
        for stop in (None, 0, 1, 2):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_temp_scratch_free"],
                       "nest_temp_scratch_free", (depth, stop),
                       "scratch %d %r" % (depth, stop))


@NEEDS_S1B_NEST
def test_nest_str_src():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    ptable = ("ptable", "local", 8, 0, 4, 0x400, 0)
    for kind in ("lit", "mov", "ptable", "ptr", "lea", "bogus"):
        vals = [0, 4, 99, 0x502, 0x500, 24, 30, 6, 10]
        if kind == "ptable":
            vals = [ptable, ("ptable", "local", 8, 0, 4)]
        for val in vals:
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_str_src_text"],
                       "nest_str_src_text", (kind, val),
                       "src %s %r" % (kind, val))


@NEEDS_S1B_NEST
def test_nest_str_side():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    table = ("table", "local", 12, 0, 2, 0x300)
    ptable = ("ptable", "local", 8, 0, 4, 0x400, 0)
    for kind in ("mov", "ptr", "table", "ptable", "lea", "bogus"):
        vals = [0x502, 0x500, 24, 30, 6, 10, 99]
        if kind == "table":
            vals = [table]
        elif kind == "ptable":
            vals = [ptable]
        for val in vals:
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_str_side_text"],
                       "nest_str_side_text", (kind, val),
                       "side %s %r" % (kind, val))


@NEEDS_S1B_NEST
def test_nest_render_bool_call():
    hit = [ins(b"\xb8\x05\x00", mnemonic="mov", op_str="ax, 5"),
           ins(b"\x50", mnemonic="push", op_str="ax")]
    for i, addr in zip(hit, (0, 3)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _hand_ctx())
    found, consumed = cap["found"], cap["consumed"]
    word = _ParamSlot(6, 2, False, "Word")
    args = [("word", 1, 0)]
    _nest_both(engine, live, found, consumed,
               cap["nest"]["render_bool_call"],
               "nest_render_bool_call",
               ("F", args, [word]), "bool_call hit",
               rs_args=("F", args, [_slot_tuple(word)]))
    assert engine.nest_render_bool_call(
        "F", args, [_slot_tuple(word)]) == "F(5)"
    # Shape mismatch rolls the order back.
    found.order.append(7)
    _nest_both(engine, live, found, consumed,
               cap["nest"]["render_bool_call"],
               "nest_render_bool_call",
               ("F", [("far", 2, 0)], [word]), "bool_call miss",
               rs_args=("F", [("far", 2, 0)], [_slot_tuple(word)]))
    assert found.order == [7]


@NEEDS_S1B_NEST
def test_nest_frame_upcase():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for depth in (12, 23, 24, 27, 28, 29, 30, 99):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["_frame_upcase_text"],
                   "nest_frame_upcase_text", (depth,),
                   "upcase %d" % depth)
    # The byte-cell path raises NameError on both sides: the
    # original calls a global `upcase_text` that does not
    # exist (latent upstream bug, preserved bit-exact).
    for depth in (8,):
        with pytest.raises(NameError, match="upcase_text"):
            cap["nest"]["_frame_upcase_text"](depth)
        with pytest.raises(NameError, match="upcase_text"):
            engine.nest_frame_upcase_text(depth)


@NEEDS_S1B_NEST
def test_nest_temp_slot_write():
    checked = 0
    for insns, ctx, soft in captured_spans()[:10]:
        if not insns:
            continue
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        for pos in _sample(positions(len(insns)), 12):
            for depth in (8, 30, 99):
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["_temp_slot_write"],
                           "nest_temp_slot_write", (pos, depth),
                           "slot_write %d %d" % (pos, depth))
                checked += 1
    assert checked > 100


@NEEDS_S1B_NEST
def test_nest_temp_dead_slot():
    hit = [ins(b"\x8b\x46\xf8", mnemonic="mov",
               op_str="ax, word ptr [bp - 8]"),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 3)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for depth in (8, 30, 24, 40, 200):
        for pos, stop in ((0, 0), (0, 1), (0, 2), (1, 2)):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_temp_dead_slot"],
                       "nest_temp_dead_slot", (depth, pos, stop),
                       "dead %d %d %d" % (depth, pos, stop))


@NEEDS_S1B_NEST
def test_nest_pointer_cell():
    insns, _, _ = captured_spans()[0]
    ctx = _nest_ctx()
    ctx.variables[0x500] = ("PV", "pointer")
    ctx.pointer_layouts[0x500] = {0: ("string", None)}
    live, engine, cap = _live_pair(insns, ctx)
    found, consumed = cap["found"], cap["consumed"]
    for addr in (0x500, 0x400, 0x404, 0x408, 0x410, 0x414,
                 0x300, 0x999, 0):
        engine.sync(found, sorted(consumed), live)
        want = cap["nest"]["_pointer_cell"](addr)
        got = engine.nest_pointer_cell(addr)
        if want is None:
            assert got is None, addr
        else:
            assert got[0] == want[0], addr
            assert {k: tuple(v) for k, *v in got[1]} == {
                k: tuple(v) for k, v in want[1].items()}, addr
            assert [k for k, *_ in got[1]] == list(want[1]), addr
        assert_same_found(engine.found(), found, addr)
    assert engine.nest_pointer_cell(0x500)[0] == "GPV"


@NEEDS_S1B_NEST
def test_nest_commit_upcase():
    hit = [ins(b"\x8a\x06\x00\x05", mnemonic="mov",
               op_str="al, byte ptr [0x500]"),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 4)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    live.variables[0x502] = ("S", "string")
    gots = [(k, o, b, n) for k in ("mem", "frame", "bogus")
            for o in (0x501, 8, 99)
            for b in (0x502, 0x500, 99)
            for n in (4, 5, 99)]
    for got in gots:
        engine.sync(found, sorted(consumed), live)
        want = cap["nest"]["_commit_upcase_indexed"](0, got)
        rs = engine.nest_commit_upcase_indexed(0, got)
        assert rs == want, got
        assert_same_found(engine.found(), found, got)
        assert engine.consumed() == sorted(consumed), got
    live2, engine2, cap2 = _live_pair(hit, live)
    found2, consumed2 = cap2["found"], cap2["consumed"]
    engine2.sync(found2, sorted(consumed2), live2)
    want = cap2["nest"]["_commit_upcase_indexed"](
        0, ("mem", 0x501, 0x502, 4))
    assert engine2.nest_commit_upcase_indexed(
        0, ("mem", 0x501, 0x502, 4)) == want == ("commit", 1)


@NEEDS_S1B_NEST
def test_nest_ifield_cmp_head():
    hit = [ins(b"\x8b\x7e\xfc", mnemonic="mov",
               op_str="di, [bp - 4]"),
           ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
           ins(b"\x83\xbd\x00\x01\x05", mnemonic="cmp",
               op_str="word ptr [di + 0x100], 5")]
    for i, addr in zip(hit, (0, 3, 5)):
        i.addr = addr
    ctx = _hand_ctx(variables={0x100: ("R", "record")},
                    frame_locals={4: ("K", "word")},
                    record_layouts={0x100: U.RecordLayout(
                        4, 2, ((0, "word", None),), 0)})
    live, engine, cap = _live_pair(hit, ctx)
    found, consumed = cap["found"], cap["consumed"]
    for width in (1, 2, 3):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["_ifield_cmp_head"],
                   "nest_ifield_cmp_head", (0, width),
                   "cmp_head %d" % width)
    assert engine.nest_ifield_cmp_head(0, 2) == \
        ("R[K].F0000", "word", 5, 2)
    checked = 0
    for insns, ictx, soft in captured_spans()[:10]:
        if not insns:
            continue
        ilive, iengine, icap = _live_pair(insns, ictx, soft)
        ifound, iconsumed = icap["found"], icap["consumed"]
        for pos in _sample(positions(len(insns)), 10):
            _nest_both(iengine, ilive, ifound, iconsumed,
                       icap["nest"]["_ifield_cmp_head"],
                       "nest_ifield_cmp_head", (pos, 2),
                       "cmp_head sweep %d" % pos)
            checked += 1
    assert checked > 0


@NEEDS_S1B_NEST
def test_nest_random_limit():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for kind in ("imm", "mem", "varpush", "byte", "cbwbyte",
                 "local", "frame", "bogus"):
        for value in (5, 0x500, 0x501, 8, 12, 6, 99):
            for addend, computed in ((0, 0), (3, 0), (0, 7)):
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["_random_limit_text"],
                           "nest_random_limit_text",
                           (kind, value, addend, computed),
                           "limit %s" % kind)


@NEEDS_S1B_NEST
def test_nest_random_tail():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    opss = [[("inc",)], [("dec",)], [("add", 5, None)],
            [("sub", 5, None)], [("add", None, 0x500)],
            [("sub", None, 0x501)], [("add", None, 99)],
            [("shl",)], [("shr",)], [("mul", 0x500)],
            [("mul", 99)], [("bogus",)],
            [("inc",), ("add", 2, None), ("mul", 0x500)], []]
    for ops in opss:
        for dest in (None, "word", "integer"):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_random_tail_text"],
                       "nest_random_tail_text", (ops, dest),
                       "tail %r" % (ops,))
    assert engine.nest_random_tail_text(
        [("inc",), ("mul", 0x500)], "word") == " + 1 * GW"
    with pytest.raises(IndexError):
        engine.nest_random_tail_text([()], "word")


@NEEDS_S1B_NEST
def test_nest_random_sink():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _nest_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for kind in ("global", "frame", "far", "push", "bogus"):
        for value in (0x500, 0x501, 8, 12, 6, 10, 99):
            for width in (1, 2, 3):
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["_random_sink_text"],
                           "nest_random_sink_text",
                           ((kind, value, width),),
                           "sink %s" % kind)
    with pytest.raises(ValueError):
        engine.nest_random_sink_text(("global", 0x500))


@NEEDS_S1B_NEST
def test_nest_resolve_bool_call():
    checked = 0
    for insns, ctx, soft in captured_spans():
        if not insns:
            continue
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        for pos in _sample(positions(len(insns)), 8):
            engine.sync(found, sorted(consumed), live)
            want = cap["nest"]["resolve_bool_call"](pos)
            got = engine.nest_resolve_bool_call(pos)
            if want is None:
                assert got is None, pos
            else:
                assert got is not None, pos
                assert (got[0], got[1], got[2], got[4],
                        got[5]) == (want[0], want[1], want[2],
                                    want[4], want[5]), pos
                assert [tuple(s) for s in got[3]] == [
                    (s.offset, s.size, s.is_var, s.typename,
                     s.capacity, s.is_link, s.is_result)
                    for s in want[3]], pos
            assert_same_found(engine.found(), found, pos)
            checked += 1
    assert checked > 100
    # Hand Boolean call: params + results + entries agree.
    ctx = _hand_ctx(spans=(0x40,),
                    params={0x40: (_ParamSlot(6, 2, False,
                                              "Word"),)},
                    results={0x40: "Boolean"},
                    entries={7: {0x40: "F"}}, paragraph=7,
                    body_start=0)
    hit = [ins(b"\xff\x36\x00\x01", mnemonic="push",
               op_str="word ptr [0x100]"),
           ins(b"\xe8\x00\x00", mnemonic="call", op_str="0x40",
               branch_target=0x40)]
    for i, addr in zip(hit, (0, 4)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, ctx)
    found, consumed = cap["found"], cap["consumed"]
    engine.sync(found, sorted(consumed), live)
    want = cap["nest"]["resolve_bool_call"](0)
    got = engine.nest_resolve_bool_call(0)
    assert want is not None and got is not None
    assert got[0] == want[0] == 0x40
    assert got[4] == want[4] == "F"


def _alloc_ctx():
    from tpdecomp.helpers import HelperShape
    return _hand_ctx(
        variables={0x400: ("T", "table")},
        frame_locals={4: ("K", "word")},
        table_layouts={0x400: (8, 2, "pointer", None)},
        pointer_layouts={0x400: {0: ("word", None)}},
        helpers={0x100: HelperShape("getmem", 0, False, ""),
                 0x110: HelperShape("freemem", 0, False, "")},
        system_seg=0x90)


@NEEDS_S1B_NEST
def test_nest_alloc_element():
    insns, _, _ = captured_spans()[0]
    live, engine, cap = _live_pair(insns, _alloc_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for kind in ("local", "global", "bogus"):
        for value in (4, 0x400, 99):
            for factor, base, size in ((2, 0x400, 2),
                                       (4, 0x400, 2),
                                       (2, 0x300, 2),
                                       (2, 0x400, 9)):
                counter = ("stbl", kind, value)
                _nest_both(engine, live, found, consumed,
                           cap["nest"]["_alloc_element"],
                           "nest_alloc_element",
                           (counter, factor, base, size),
                           "alloc_elem %r" % (counter,))
    assert engine.nest_alloc_element(
        ("stbl", "local", 4), 2, 0x400, 2) == "T[K]"
    with pytest.raises(ValueError):
        engine.nest_alloc_element(("stbl", "local"), 2, 0x400, 2)


@NEEDS_S1B_NEST
def test_nest_alloc_shape():
    def lcall(off):
        return ins(bytes([0x9a]) + off.to_bytes(2, "little")
                   + b"\x90\x00", mnemonic="lcall", op_str="x",
                   far_call=(0x90, off))
    new = [ins(b"\xb8\x02\x00", mnemonic="mov", op_str="ax, 2"),
           ins(b"\x50", mnemonic="push", op_str="ax"),
           lcall(0x100),
           ins(b"\x8b\x7e\xfc", mnemonic="mov",
               op_str="di, [bp - 4]"),
           ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
           ins(b"\x89\x85\x00\x04", mnemonic="mov",
               op_str="ax, [bp + 0x400]"),
           ins(b"\x89\x95\x02\x04", mnemonic="mov",
               op_str="dx, [bp + 0x402]")]
    for i, addr in zip(new, range(len(new))):
        i.addr = addr * 4
    live, engine, cap = _live_pair(new, _alloc_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for pos in range(len(new)):
        for dispose in (False, True):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_alloc_shape"],
                       "nest_alloc_shape", (pos, dispose),
                       "alloc new %d %r" % (pos, dispose))
    assert engine.nest_alloc_shape(0, False) == ("T[K]", 7)
    dis = [ins(b"\x8b\x7e\xfc", mnemonic="mov",
               op_str="di, [bp - 4]"),
           ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
           ins(b"\xff\xb5\x02\x04", mnemonic="push", op_str="x"),
           ins(b"\xff\xb5\x00\x04", mnemonic="push", op_str="x"),
           ins(b"\xb8\x02\x00", mnemonic="mov", op_str="ax, 2"),
           ins(b"\x50", mnemonic="push", op_str="ax"),
           lcall(0x110)]
    for i, addr in zip(dis, range(len(dis))):
        i.addr = addr * 4
    live, engine, cap = _live_pair(dis, _alloc_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for pos in range(len(dis)):
        for dispose in (False, True):
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_alloc_shape"],
                       "nest_alloc_shape", (pos, dispose),
                       "alloc dis %d %r" % (pos, dispose))
    assert engine.nest_alloc_shape(0, True) == ("T[K]", 7)


@NEEDS_S1B_NEST
def test_nest_loop_ok():
    hit = [ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x75\xf8", mnemonic="jne", op_str="0x0",
               branch_target=0),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 1, 2, 5)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _hand_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for top, test, stop in ((0, 2, 5), (0, 3, 5), (1, 2, 5),
                            (5, 2, 9), (0, 2, 2), (2, 2, 5)):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["loop_ok"], "nest_loop_ok",
                   (top, test, stop),
                   "loop %d %d %d" % (top, test, stop))
    assert engine.nest_loop_ok(0, 2, 5) is True
    # Consumed top outside any statement fails.
    consumed.add(0)
    _nest_both(engine, live, found, consumed,
               cap["nest"]["loop_ok"], "nest_loop_ok",
               (0, 2, 5), "loop consumed")
    assert engine.nest_loop_ok(0, 2, 5) is False
    with pytest.raises(IndexError):
        engine.nest_loop_ok(0, 99, 5)


@NEEDS_S1B_NEST
def test_nest_param_cond():
    ctx = _hand_ctx(slots=(_ParamSlot(6, 2, False, "Word"),
                           _ParamSlot(8, 2, False, "Boolean"),
                           _ParamSlot(10, 2, False, "Char"),
                           _ParamSlot(12, 2, False, "Byte"),
                           _ParamSlot(14, 2, False, "Integer")))
    cmps = [("cmp byte ptr [bp + 6], 5", b"\x80\x7e\x06\x05"),
            ("cmp word ptr [bp + 6], 5", b"\x83\x7e\x06\x05"),
            ("cmp word ptr [bp + 8], 0", b"\x83\x7e\x08\x00"),
            ("cmp byte ptr [bp + 10], 65",
             b"\x80\x7e\x0a\x41"),
            ("cmp byte ptr [bp + 12], 0x10",
             b"\x80\x7e\x0c\x10"),
            ("cmp word ptr [bp + 14], 0x1234",
             b"\x81\x7e\x0e\x34\x12")]
    jccs = ["je", "jne", "ja", "jb", "jg", "jl", "jo", "jmp"]
    for text, raw in cmps:
        hit = [ins(raw, mnemonic="cmp", op_str=text[4:]),
               ins(b"\x74\x00", mnemonic="je", op_str="x",
                   branch_target=9)]
        for i, addr in zip(hit, (0, 4)):
            i.addr = addr
        live, engine, cap = _live_pair(hit, ctx)
        found, consumed = cap["found"], cap["consumed"]
        for jcc in jccs:
            hit[1] = ins(b"\x74\x00", mnemonic=jcc, op_str="x",
                         branch_target=9)
            hit[1].addr = 4
            live2, engine2, cap2 = _live_pair(hit, ctx)
            found2, consumed2 = cap2["found"], cap2["consumed"]
            _nest_both(engine2, live2, found2, consumed2,
                       cap2["nest"]["_param_cond_text"],
                       "nest_param_cond_text", (hit[0], hit[1]),
                       "cond %s %s" % (text, jcc),
                       rs_args=(0, 1))
    hit = [ins(b"\x83\x7e\x06\x05", mnemonic="cmp",
               op_str="word ptr [bp + 6], 5"),
           ins(b"\x74\x00", mnemonic="je", op_str="x",
               branch_target=9)]
    for i, addr in zip(hit, (0, 4)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, ctx)
    assert engine.nest_param_cond_text(0, 1) == "A0 <> 5"
    assert cap["nest"]["_param_cond_text"](
        hit[0], hit[1]) == "A0 <> 5"


@NEEDS_S1B_NEST
def test_nest_real_store():
    raws = [(b"\xa3\x00\x01", 0), (b"\xa2\x00\x01", 0),
            (b"\x89\x06\x00\x01", 0), (b"\x88\x06\x00\x01", 0),
            (b"\x89\x46\xf8", 0), (b"\x88\x46\xf8", 0),
            (b"\x89\x86\x00\x01", 0), (b"\x88\x86\x00\x01", 0),
            (b"\xc4\x7e\x06", 0), (b"\xc4\xbe\x00\x01", 0),
            (b"\x90", 0)]
    tails = [[], [ins(b"\x89\x16\x02\x01", mnemonic="mov",
                      op_str="x")],
             [ins(b"\x26\x89\x05", mnemonic="mov", op_str="x")],
             [ins(b"\x26\x89\x05", mnemonic="mov", op_str="x"),
              ins(b"\x26\x89\x55\x02", mnemonic="mov",
                  op_str="x")],
             [ins(b"\x90", mnemonic="nop", op_str="")]]
    for raw, _ in raws:
        for tail in tails:
            hit = [ins(raw, mnemonic="mov", op_str="x")] + [
                ins(t.raw, mnemonic=t.mnemonic, op_str=t.op_str)
                for t in tail]
            for i, addr in zip(hit, range(len(hit))):
                i.addr = addr
            live, engine, cap = _live_pair(hit, _hand_ctx())
            found, consumed = cap["found"], cap["consumed"]
            _nest_both(engine, live, found, consumed,
                       cap["nest"]["_real_store_at"],
                       "nest_real_store_at", (0,),
                       "store %r" % (raw,))


@NEEDS_S1B_NEST
def test_nest_else_tail():
    hit = [ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\xeb\x02", mnemonic="jmp", op_str="x",
               branch_target=6),
           ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 1, 4, 6)):
        i.addr = addr
    ctx = _hand_ctx(body_start=0, body_end=99)
    live, engine, cap = _live_pair(hit, ctx)
    found, consumed = cap["found"], cap["consumed"]
    for first, body, els in ((0, 0, 4), (0, 0, 6), (0, 0, 99),
                             (0, 2, 4), (0, 0, 0), (9, 0, 4)):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["else_tail_ok"],
                   "nest_else_tail_ok", (first, body, els),
                   "else %d" % els)
    assert engine.nest_else_tail_ok(0, 0, 4) == (4, 6, 1)


@NEEDS_S1B_NEST
def test_nest_or_chain():
    hit = [ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 2, 4, 6)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _hand_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for pos, stop, join, head in ((0, 2, 6, 0), (0, 2, 4, 0),
                                  (0, 4, 6, 0), (1, 2, 6, 0)):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["or_chain_ok"],
                   "nest_or_chain_ok", (pos, stop, 0, join,
                                        head),
                   "chain %d %d" % (pos, stop))
    assert engine.nest_or_chain_ok(0, 2, 0, 6, 0) is True


def _chain_ctx():
    from tpdecomp.helpers import HelperShape
    return _hand_ctx(
        spans=(0x100,),
        params={0x100: (_ParamSlot(6, 4, False, "string", None,
                                   False, True),)},
        helpers={0x200: HelperShape("str_insert", 10, False, "")},
        system_seg=0x90)


def _chain_hit():
    lcall = ins(b"\x9a\x00\x02\x90\x00", mnemonic="lcall",
                op_str="x", far_call=(0x90, 0x200))
    hit = [ins(b"\x8d\x7e\xf8", mnemonic="lea",
               op_str="di, [bp - 8]"),
           ins(b"\x16", mnemonic="push", op_str="ss"),
           ins(b"\x57", mnemonic="push", op_str="di"),
           ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100),
           ins(b"\x8d\x7e\xf0", mnemonic="lea",
               op_str="di, [bp - 16]"),
           ins(b"\x16", mnemonic="push", op_str="ss"),
           ins(b"\x57", mnemonic="push", op_str="di"),
           ins(b"\xb8\xff\x00", mnemonic="mov", op_str="ax, 255"),
           ins(b"\x50", mnemonic="push", op_str="ax"),
           lcall]
    for i, addr in zip(hit, range(len(hit))):
        i.addr = addr
    return hit


@NEEDS_S1B_NEST
def test_nest_calldef_chain():
    hit = _chain_hit()
    live, engine, cap = _live_pair(hit, _chain_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for pos in range(len(hit)):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["_calldef_chain"],
                   "nest_calldef_chain", (pos,),
                   "calldef %d" % pos)
    assert engine.nest_calldef_chain(0) == (
        8, [("call", 0x100, ())], "lea", 16, 255, 22)
    checked = 0
    for insns, ctx, soft in captured_spans():
        if not insns:
            continue
        ilive, iengine, icap = _live_pair(insns, ctx, soft)
        ifound, iconsumed = icap["found"], icap["consumed"]
        for pos in _sample(positions(len(insns)), 8):
            _nest_both(iengine, ilive, ifound, iconsumed,
                       icap["nest"]["_calldef_chain"],
                       "nest_calldef_chain", (pos,),
                       "calldef sweep %d" % pos)
            checked += 1
    assert checked > 100


@NEEDS_S1B_NEST
def test_nest_index_text():
    insns, _, _ = captured_spans()[0]
    ctx = _nest_ctx()
    ctx.variables[0x600] = ("W", "word")
    live, engine, cap = _live_pair(insns, ctx)
    found, consumed = cap["found"], cap["consumed"]
    vals = [
        ("imm", 5, False), ("imm", -3, False),
        ("adj2", ("local", 8, 0, 2, "byte"), False),
        ("adj2", ("local", 8, 0, -1, "byte"), False),
        ("adj2", ("local", 8, 0, 0, "byte"), False),
        ("sub2", (("imm", 9), ("local", 8)), False),
        ("sub2a", (("imm", 9), ("local", 8), 4), False),
        ("local", 8, False), ("local", 12, False),
        ("local", 99, False),
        ("adj", ("local", 8, 0, "byte"), False),
        ("adj", ("local", 8, 2, "byte"), False),
        ("adj", ("local", 8, -2, "byte"), False),
        ("adj", ("local", 24, 0, "byte"), True),
        ("adj", ("global", 0x502, 0, "byte"), True),
        ("adj", ("farray", (6, 2, ("local", 8)), 0, "byte"),
         True),
        ("global", 0x600, False), ("global", 0x999, False),
        ("bogus", 1, False),
    ]
    for kind, val, length_ok in vals:
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["_index_text"],
                   "nest_index_text", (kind, val, length_ok),
                   "index %s" % kind)
    assert engine.nest_index_text("imm", 5, False) == "5"
    assert engine.nest_index_text(
        "adj2", ("local", 8, 0, 2, "byte"), False) == \
        "Succ(Succ(L))"


@NEEDS_S1B_NEST
def test_nest_far_then_body():
    hit = [ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str=""),
           ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(hit, (0, 4, 8, 12)):
        i.addr = addr
    live, engine, cap = _live_pair(hit, _hand_ctx())
    found, consumed = cap["found"], cap["consumed"]
    for first, body, join in ((0, 0, 12), (0, 4, 12), (0, 0, 8),
                              (0, 8, 8), (0, 0, 99), (0, 4, 4)):
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["far_then_body_ok"],
                   "nest_far_then_body_ok",
                   (first, body, join),
                   "far %d %d %d" % (first, body, join))
    assert engine.nest_far_then_body_ok(0, 0, 12) is True


@NEEDS_S1B_NEST
def test_nest_longexpr_text():
    insns, _, _ = captured_spans()[0]
    ctx = _nest_ctx()
    ctx.variables.update({0x600: ("W", "word"),
                          0x602: ("I", "integer"),
                          0x604: ("L", "longint")})
    live, engine, cap = _live_pair(insns, ctx)
    found, consumed = cap["found"], cap["consumed"]
    nodes = [
        ("mem", 0x600, "", 0, "cwd"),
        ("mem", 0x600, "+", 3, "cwd"),
        ("mem", 0x602, "", 0, "cwd"),
        ("mem", 0x600, "", 0, ""),
        ("const", 5), ("const", 0x8001),
        ("random", "imm", 10, 0, 0, 0),
        ("random", "mem", 0x602, 1, 4, 7),
        ("helpercall", "F"),
        ("fmem", 0x602), ("fmem", 0x600),
        ("param", 6, "+", 2),
        ("byteprod", 0x501, 3, True),
        ("byteprod", 0x501, 3, False),
        ("funccall", 0x40, []),
        ("bin", "+", ("const", 1), ("const", 2)),
        ("bin", "+", ("const", 1),
         ("bin", "*", ("const", 2), ("const", 3))),
        ("adj", "+", 5, ("const", 1)),
        ("bogus", 1),
    ]
    for node in nodes:
        _nest_both(engine, live, found, consumed,
                   cap["nest"]["_longexpr_text"],
                   "nest_longexpr_text", (node,),
                   "longexpr %r" % (node[0],))
    assert engine.nest_longexpr_text(("const", 0x8001)) == "-32767"


@NEEDS_S1B_NEST
def test_nest_longexpr_funccall():
    checked = 0
    for insns, ctx, soft in captured_spans():
        if not insns:
            continue
        live, engine, cap = _live_pair(insns, ctx, soft)
        found, consumed = cap["found"], cap["consumed"]
        for pos in _sample(positions(len(insns)), 8):
            engine.sync(found, sorted(consumed), live)
            want = cap["nest"]["_longexpr_funccall"](pos)
            got = engine.nest_longexpr_funccall(pos)
            assert got == want, pos
            assert_same_found(engine.found(), found, pos)
            checked += 1
    assert checked > 100
    ctx = _hand_ctx(spans=(0x40,),
                    params={0x40: (_ParamSlot(6, 2, False,
                                              "Word"),)},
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
    live, engine, cap = _live_pair(hit, ctx)
    found, consumed = cap["found"], cap["consumed"]
    engine.sync(found, sorted(consumed), live)
    want = cap["nest"]["_longexpr_funccall"](0)
    assert engine.nest_longexpr_funccall(0) == want is not None
