"""Lockstep tests for S1b span-engine rows.

Each test replays real corpus spans twice: once through the
live Python row closures (captured from an instrumented
`_span_shapes` that returns its row table instead of driving
it), once through the Rust `LockstepEngine`. Before every
ported row the harness injects the live Python scan state
into the engine; after the row it compares the verdict, the
full found, the consumed set, and the ctx write-back sinks.

Ported rows grow batch by batch; unported rows run only on
the Python side, so every ported row already meets real
mid-scan states.
"""
import ast
import copy
import importlib
from pathlib import Path

import pytest

pytestmark = pytest.mark.xdist_group("rows")

from tpdecomp import _accel
from tpdecomp import unit_reconstruct as U
from tpdecomp.reconstruct import ParamSlot

_reconstruct_mod = importlib.import_module("tpdecomp.reconstruct")

NEEDS_S1B = pytest.mark.skipif(
    _accel._rust is None or not hasattr(_accel._rust, "LockstepEngine"),
    reason="S1b probes not built")

TPUS = ("corpus/BOMBKI/PRZEDM.TPU", "corpus/BOMBKI/SWIAT.TPU",
        "corpus/BOMBKI/MONSTRA.TPU")

PORTED = ("bytefed_if", "len_if", "long_if", "new", "dispose",
          "num_if", "randomize", "dword_copy", "byte_copy",
          "word_copy", "word_zero", "long_div", "move",
          "real_if", "write", "byte_self_arith", "fillchar",
          "word_mod", "expr_store", "local_if",
          "real_trunc_callarg", "word_shr_div", "word_div",
          "read_str_local", "repeat_bool_far", "seek",
          "repeat_cond", "param_cond", "random_int_self",
          "random_sub", "close", "random_byte_self",
          "byte_add_word", "far_store", "halt", "long_arith",
          "near_call", "ifield_byte_if", "read_int",
          "read_str_farfield", "ptr_assign",
          "read_str_tablecell", "str_eq_repeat", "str_eq_table",
          "local_repeat", "ptr_source", "read_int_wordcell",
          "word_copy_frame", "ioresult_nonzero", "ifield_word_if",
          "ioresult_zero", "ptr_store", "random_cond",
          "read_int_plaintable", "read_int_tablecell",
          "word_arith", "random_add", "record_str_assign",
          "assign", "long_expr", "long_sub_call", "or_ands",
          "str_repeat", "byte_widen", "delete", "repeat_or",
          "upcase", "long_far", "random_two", "read_char",
          "read_str", "str_eq_local_far", "str_assign",
          "random", "random_divmod", "write_int_plaintable",
          "or", "arith_if", "eof_goto", "num_or",
          "str_eq_local", "str_charelem", "word_table_goto",
          "ifield_zero_store", "ifield_word_goto",
          "ifield_byte_goto", "ifield_byte_const", "param_goto",
          "str_far_assign", "byte_table_store", "repeat_near",
          "word_self_arith", "word_zero_local", "byte_table_if",
          "open", "ifield_word_read", "ptr_empty",
          "repeat_arith", "byte_const", "local_repeat_or",
          "bool_call_if", "if_delete", "arith_far",
          "word_table_if", "call_result", "random_pushed_trunc",
          "word_table_read", "str_repeat_or", "bare_goto",
          "indexed_ptr_store", "blockrw", "real_trunc",
          "indexed_assign", "ioresult_check", "str_pair_repeat",
          "word_table_store", "byte_table_goto",
          "far_call_result", "str_empty_or", "bool_call_or",
          "real_trunc_store", "if_else_near", "random_frame",
          "random_index", "real_trunc_selfop", "trivial", "val",
          "str_idx_cmp", "str_pair_repeat_or", "ioresult_near",
          "random_call_arg", "str_callres", "word_table_sub",
          "far_and", "real_trunc_pushleaf", "str_pair", "str_eq",
          "for_global", "lea_assign", "param_call",
          "real_trunc_arith", "random_arith", "readln",
          "param_copy", "chain_arg_call", "real_trunc_pushop",
          "goto", "case", "char_arg_call", "str_num",
          "word_const", "for_local", "expr_call", "incdec",
          "expr_chain", "for_byte")

_capture_cache = {}


def _capture_fn():
    """Live row closures plus their real cells, per span call.

    Returns a function with `_span_shapes`' signature that runs
    the real prologue and row definitions, then hands back the
    wrapped row table with the live found/consumed cells plus
    every nested helper closure instead of driving the scan.
    Built once per `_span_shapes` identity: re-parsing the
    11K-line driver per call cost ~0.7s each, hundreds of
    times per suite.
    """
    import inspect
    import textwrap
    key = id(U._span_shapes)
    if key in _capture_cache:
        return _capture_cache[key]
    src = textwrap.dedent(inspect.getsource(U._span_shapes))
    tree = ast.parse(src)
    fn = tree.body[0]
    cut = next(i for i, st in enumerate(fn.body)
               if isinstance(st, ast.If)
               and "_drive_scan" in ast.unparse(st.test))
    nest = sorted(
        st.name for st in fn.body
        if isinstance(st, ast.FunctionDef)
        and not st.name.startswith("attempt_")
        and st.name not in ("run", "attempt_soft"))
    ret = ("return {'table': table, 'found': found, "
           "'consumed': consumed, 'nest': {%s}}"
           % ", ".join(f"{name!r}: {name}" for name in nest))
    fn.body[cut:] = ast.parse(ret).body
    ast.fix_missing_locations(tree)
    ns = dict(U.__dict__)
    exec(compile(tree, "<s1b_capture>", "exec"), ns)
    _capture_cache[key] = ns["_span_shapes"]
    return ns["_span_shapes"]


def _rows_of(insns):
    return [(i.addr, i.raw, i.mnemonic, i.op_str, i.reloc,
             i.branch_target, i.far_call, i.id) for i in insns]


_captured = None


def captured_spans():
    """(insns, entry ctx, soft) per span call, cached."""
    global _captured
    if _captured is not None:
        return _captured
    from tpdecomp.tpu import reconstruct_unit
    calls = []
    orig = U._span_shapes_fast

    def hooked(insns, ctx, soft_abort=False):
        calls.append((list(insns), copy.deepcopy(ctx), soft_abort))
        return orig(insns, ctx, soft_abort)

    U._span_shapes_fast = hooked
    try:
        # Capture reference contexts through the Python driver even when the
        # extension can reconstruct a unit without visiting the Python hook.
        with pytest.MonkeyPatch.context() as environment:
            environment.setenv("TPDECOMP_RUST", "0")
            for tpu in TPUS:
                data = Path(tpu).read_bytes()
                reconstruct_unit(data, Path(tpu).stem)
    finally:
        U._span_shapes_fast = orig
    _captured = calls
    return _captured


def _sink_dicts():
    return ("flats", "conds", "elses", "ors", "repeats", "gotos",
            "fors", "cases")


def assert_same_found(rust_found, py_found, where):
    assert rust_found == py_found, "found values differ at %s" % where
    for sink in _sink_dicts():
        rkeys = list(getattr(rust_found, sink))
        pkeys = list(getattr(py_found, sink))
        assert rkeys == pkeys, \
            "%s order differs at %s" % (sink, where)


def assert_same_sinks(engine, ctx, where):
    (frame_ws, param_temps, chain_temps, vrelax, vsink,
     i_minus) = engine.sinks()
    assert frame_ws == ctx.frame_ws, "frame_ws at %s" % where
    assert param_temps == ctx.param_temps, \
        "param_temps at %s" % where
    assert list(param_temps.items()) == \
        list(ctx.param_temps.items()), \
        "param_temps order at %s" % where
    assert chain_temps == ctx.chain_temps, \
        "chain_temps at %s" % where
    assert vrelax == ctx.vrelax, "vrelax at %s" % where
    assert vsink == ctx.vsink, "vsink at %s" % where
    assert i_minus == ctx.i_minus, "i_minus at %s" % where


@NEEDS_S1B
def test_capture_spans():
    spans = captured_spans()
    assert len(spans) == 62


@NEEDS_S1B
def test_ctx_convert():
    for insns, ctx, soft in captured_spans():
        shape = _accel._rust.ctx_shape(ctx)
        assert shape == (len(ctx.variables), len(ctx.helpers),
                         len(ctx.slots)), "ctx shape"


@NEEDS_S1B
def test_found_roundtrip():
    orig = U._span_shapes
    count = 0
    for insns, ctx, soft in captured_spans():
        # Fresh entry ctx: the real call mutates write-backs.
        live = copy.deepcopy(ctx)
        found = orig(insns, live, soft)
        if found is None:
            continue
        back = _accel._rust.found_roundtrip(found)
        assert back == found
        for sink in _sink_dicts():
            assert list(getattr(back, sink)) == \
                list(getattr(found, sink)), sink
        count += 1
    assert count > 0


@NEEDS_S1B
def test_len_if_hand_commit():
    # `len_if` never commits on the corpus spans, so a hand
    # span pins its commit path: `cmp byte [S], 10; jne` over
    # a one-instruction body with a join label.
    from test_accel_m1 import ins
    hit = [ins(b"\x80\x3e\x44\x01\x0a", mnemonic="cmp"),
           ins(b"\x75\x02", mnemonic="jne", branch_target=9),
           ins(b"\x89\x16\x44\x01", mnemonic="mov"),
           ins(b"\x90", mnemonic="nop")]
    for i, addr in zip(hit, (0, 5, 7, 9)):
        i.addr = addr
    ctx = U._SpanCtx({}, {0x144: ("S", "string")}, "", {}, (), (),
                     (), {}, {}, {}, None, 0, 0, 10)
    capture = _capture_fn()
    engine = _accel._rust.LockstepEngine(_rows_of(hit), ctx, False)
    cap = capture(hit, ctx, False)
    table, found, consumed = \
        cap["table"], cap["found"], cap["consumed"]
    attempt = dict(table)["len_if"]
    engine.sync(found, sorted(consumed), ctx)
    verdict = attempt(0)
    assert verdict == ("commit", 2)
    assert engine.step("len_if", 0) == verdict
    assert_same_found(engine.found(), found, "len hand")
    assert engine.consumed() == sorted(consumed)
    assert_same_sinks(engine, ctx, "len hand")


@NEEDS_S1B
def test_vsink_shapes():
    # Entry ctxs carry an empty vsink, so both vote shapes
    # convert through a hand ctx (plus an unknown tag fails).
    from test_accel_m1 import ins
    hit = [ins(b"\x90", mnemonic="nop")]
    hit[0].addr = 0
    ctx = U._SpanCtx({}, {}, "", {}, (), (), (), {}, {}, {},
                     None, 0, 0, 1)
    ctx.vsink = [("var", 10, "word"),
                 ("slot", 1, 2, 3, "Integer", 4)]
    engine = _accel._rust.LockstepEngine(_rows_of(hit), ctx, False)
    assert engine.sinks()[4] == ctx.vsink
    ctx.vsink = [("bogus", 1)]
    with pytest.raises(Exception):
        _accel._rust.LockstepEngine(_rows_of(hit), ctx, False)


@NEEDS_S1B
def _lockstep_span_porcelain(span_idx, insns, ctx, soft):
    """Per-row lockstep over one span; raises at first mismatch.

    Diagnostic path only: the fast loop below runs free and
    calls this to pinpoint a divergent span row by row.
    """
    capture = _capture_fn()
    live = copy.deepcopy(ctx)
    engine = _accel._rust.LockstepEngine(
        _rows_of(insns), live, soft)
    cap = capture(insns, live, soft)
    table, found, consumed = \
        cap["table"], cap["found"], cap["consumed"]
    pos = 0
    count = len(insns)
    while pos < count:
        if pos in consumed:
            pos += 1
            continue
        for name, attempt in table:
            if name in PORTED:
                engine.sync(found, sorted(consumed), live)
            verdict = attempt(pos)
            if name in PORTED:
                where = "span %d pos %d row %s" % (
                    span_idx, pos, name)
                rust = engine.step(name, pos)
                assert rust == verdict, \
                    "verdict %r != %r at %s" % (
                        rust, verdict, where)
                assert_same_found(
                    engine.found(), found, where)
                assert engine.consumed() == sorted(consumed), \
                    "consumed at %s" % where
                assert_same_sinks(engine, live, where)
            if verdict == "next":
                continue
            if verdict == "skip":
                pos += 1
            elif verdict == "abort":
                pos = count
            else:
                pos = verdict[1]
            break
        else:
            pos += 1


def test_lockstep_pilots():
    capture = _capture_fn()
    steps = {name: 0 for name in PORTED}
    commits = {name: 0 for name in PORTED}
    for span_idx, (insns, ctx, soft) in enumerate(captured_spans()):
        live = copy.deepcopy(ctx)
        engine = _accel._rust.LockstepEngine(
            _rows_of(insns), live, soft)
        cap = capture(insns, live, soft)
        table, found, consumed = \
            cap["table"], cap["found"], cap["consumed"]
        # Fast loop: one sync per position, verdicts per row,
        # full state at each position end. Any divergence
        # alters the trajectory or the end state, so it
        # surfaces here; the porcelain rerun then pinpoints
        # the row. Only transient within-position differences
        # that vanish by the position end would pass - the
        # rows have no such path (speculative writes persist
        # in found/lists).
        try:
            pos = 0
            count = len(insns)
            while pos < count:
                if pos in consumed:
                    pos += 1
                    continue
                engine.sync(found, sorted(consumed), live)
                for name, attempt in table:
                    verdict = attempt(pos)
                    if name in PORTED:
                        rust = engine.step(name, pos)
                        assert rust == verdict, \
                            "verdict %r != %r at span %d pos %d row %s" % (
                                rust, verdict, span_idx, pos, name)
                        steps[name] += 1
                        if (isinstance(verdict, tuple)
                                and verdict[0] == "commit"):
                            commits[name] += 1
                    if verdict == "next":
                        continue
                    if verdict == "skip":
                        pos += 1
                    elif verdict == "abort":
                        pos = count
                    else:
                        pos = verdict[1]
                    break
                else:
                    pos += 1
                where = "span %d pos %d end" % (span_idx, pos)
                assert_same_found(engine.found(), found, where)
                assert engine.consumed() == sorted(consumed), \
                    "consumed at %s" % where
                assert_same_sinks(engine, live, where)
        except AssertionError:
            _lockstep_span_porcelain(span_idx, insns, ctx, soft)
            raise
    print("pilot steps:", steps, "commits:", commits)
    assert all(v > 0 for v in steps.values())


def _commit_fixtures():
    from test_accel_m1 import ins
    from test_s1b_helpers import _hand_ctx
    from tpdecomp.helpers import HelperShape
    from tpdecomp.reconstruct import ParamSlot
    from tpdecomp.unit_reconstruct import RecordLayout

    def addressed(hit):
        # Contiguous code: some matchers derive byte length
        # from addresses, so gaps corrupt them.
        addr = 0
        for i in hit:
            i.addr = addr
            addr += len(i.raw)
        return hit

    def lcall(off, seg=0x90):
        return ins(bytes([0x9a]) + off.to_bytes(2, "little")
                   + seg.to_bytes(2, "little"), mnemonic="lcall",
                   op_str="x", far_call=(seg, off))

    def lcall3(off):
        return ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                   far_call=(0x3000, off))

    arm = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    out = []

    def add(row, hit, ctx, pos=0):
        out.append((row, addressed(list(hit)), ctx, pos))

    add("randomize",
        [ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
             far_call=(0x3000, 0x200), reloc=True),
         ins(b"\x90")],
        _hand_ctx(helpers={0x200: HelperShape(
            "randomize", 0, False, "")}))
    add("byte_copy",
        [ins(b"\xa0\x34\x01"), ins(b"\xa2\x54\x02")],
        _hand_ctx(variables={0x254: ("D", "byte"),
                             0x134: ("S", "byte")}))
    add("dword_copy",
        [ins(b"\xa1\x34\x01"), ins(b"\x8b\x16\x36\x01"),
         ins(b"\xa3\x54\x02"), ins(b"\x89\x16\x56\x02")],
        _hand_ctx(variables={0x254: ("D", "longint"),
                             0x134: ("S", "longint")}))
    add("word_mod",
        [ins(b"\xa1\x34\x01"), ins(b"\x99"),
         ins(b"\xb9\x04\x00"), ins(b"\xf7\xf9", mnemonic="idiv"),
         ins(b"\x92"), ins(b"\xa3\x34\x01")],
        _hand_ctx(variables={0x134: ("I", "integer")}))
    add("long_div",
        [ins(b"\xa1\x34\x01"), ins(b"\x99"),
         ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
         ins(b"\xa1\x44\x02"), ins(b"\x8b\x16\x46\x02"),
         lcall3(0x200),
         ins(b"\xa3\x44\x02"), ins(b"\x89\x16\x46\x02")],
        _hand_ctx(variables={0x244: ("L", "longint"),
                             0x134: ("I", "integer")},
                  helpers={0x200: HelperShape(
                      "long_div", 0, False, "")}))
    add("fillchar",
        list(arm) + [ins(b"\x68\x20\x00", mnemonic="push"),
                     ins(b"\x6a\x09", mnemonic="push"),
                     lcall3(0x200)],
        _hand_ctx(arrays={0x134: ("A", 64)},
                  helpers={0x200: HelperShape(
                      "fill_char", 0, False, "")}))
    add("move",
        list(arm) + list(arm)
        + [ins(b"\x68\x20\x00", mnemonic="push"), lcall3(0x200)],
        _hand_ctx(arrays={0x134: ("A", 64)},
                  helpers={0x200: HelperShape(
                      "move", 0, False, "")}))
    real = [ins(b"\xa1\x00\x02", mnemonic="mov",
                op_str="ax, [0x200]"),
            ins(b"\x99", mnemonic="cwd", op_str=""),
            lcall(0x114),
            ins(b"\xb9\x05\x00", mnemonic="mov", op_str="cx, 5"),
            ins(b"\xbe\x00\x00", mnemonic="mov", op_str="si, 0"),
            ins(b"\xbf\x00\x00", mnemonic="mov", op_str="di, 0"),
            lcall(0x110),
            ins(b"\x75\x02", mnemonic="jne", op_str="x",
                branch_target=12),
            ins(b"\x90", mnemonic="nop", op_str="")]
    for i, addr in zip(real, (0, 1, 2, 3, 4, 5, 6, 7, 12)):
        i.addr = addr
    out.append(("real_if", real, _hand_ctx(
        variables={0x200: ("I", "integer")},
        helpers={0x100: HelperShape("real_mul", 0, False, "")},
        system_seg=0x90, body_end=99), 0))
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
    dis = [ins(b"\x8b\x7e\xfc", mnemonic="mov",
               op_str="di, [bp - 4]"),
           ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
           ins(b"\xff\xb5\x02\x04", mnemonic="push", op_str="x"),
           ins(b"\xff\xb5\x00\x04", mnemonic="push", op_str="x"),
           ins(b"\xb8\x02\x00", mnemonic="mov", op_str="ax, 2"),
           ins(b"\x50", mnemonic="push", op_str="ax"),
           lcall(0x110)]
    actx = _hand_ctx(
        variables={0x400: ("T", "table")},
        frame_locals={4: ("K", "word")},
        table_layouts={0x400: (8, 2, "pointer", None)},
        pointer_layouts={0x400: {0: ("word", None)}},
        helpers={0x100: HelperShape("getmem", 0, False, ""),
                 0x110: HelperShape("freemem", 0, False, "")},
        system_seg=0x90)
    add("new", new, actx)
    add("dispose", dis, actx)
    add("expr_store",
        [ins(b"\xa1\x34\x01", addr=0x100),
         ins(b"\xf7\x26\x44\x02", mnemonic="mul", addr=0x103),
         ins(b"\x03\x06\x54\x03", mnemonic="add", addr=0x107),
         ins(b"\xa3\x64\x04", addr=0x10B)],
        _hand_ctx(variables={0x134: ("A", "integer"),
                             0x244: ("B", "integer"),
                             0x354: ("C", "integer"),
                             0x464: ("D", "integer")}))
    add("word_div",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         ins(b"\xb9\x08\x00"), ins(b"\xf7\xf9", mnemonic="idiv"),
         ins(b"\xa3\x54\x02")],
        _hand_ctx(variables={0x254: ("J", "integer"),
                             0x134: ("I", "integer")}))
    add("word_shr_div",
        [ins(b"\xa1\x34\x01"), ins(b"\xd1\xe8"),
         ins(b"\xd1\xe8"), ins(b"\xa3\x34\x01")],
        _hand_ctx(variables={0x134: ("W", "word")}))
    add("local_if",
        [ins(b"\x83\x7e\xf0\x0a", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={16: ("K", "word")}, body_end=99))
    add("real_trunc_callarg",
        [ins(b"\xa1\x00\x02", mnemonic="mov",
             op_str="ax, [0x200]"),
         ins(b"\x99", mnemonic="cwd", op_str=""),
         lcall(0x114), lcall(0x118),
         ins(b"\x50", mnemonic="push", op_str="ax"),
         ins(b"\xe8\x00\x00", mnemonic="call", op_str="0x40",
             branch_target=0x40)],
        _hand_ctx(variables={0x200: ("I", "integer")},
                  helpers={0x100: HelperShape(
                      "real_mul", 0, False, "")},
                  system_seg=0x90, spans=(0x40,),
                  params={0x40: (ParamSlot(6, 2, False, "Word"),)},
                  entries={7: {0x40: "F"}}, paragraph=7,
                  body_start=0))
    add("param_cond",
        [ins(b"\x83\x7e\x06\x05", mnemonic="cmp",
             op_str="word ptr [bp + 6], 5"),
         ins(b"\x74\x02", mnemonic="je", op_str="x",
             branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 2, False, "Word"),),
                  body_end=99))
    add("byte_add_word",
        [ins(b"\xa0\x34\x01"), ins(b"\x98"),
         ins(b"\x03\x06\x44\x02", mnemonic="add"),
         ins(b"\xa3\x54\x03")],
        _hand_ctx(variables={0x134: ("B", "byte"),
                             0x244: ("W", "word"),
                             0x354: ("S", "word")}))
    add("read_str_local",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"), ins(b"\x57",
                                            mnemonic="push"),
         ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), lcall3(0x202), lcall3(0x201)],
        _hand_ctx(variables={0x134: ("F", "text")},
                  frame_locals={8: ("S", "string")},
                  frame_caps={},
                  helpers={0x200: HelperShape(
                               "text_read_str", 0, False, ""),
                           0x202: HelperShape(
                               "text_write_close", 0, False, ""),
                           0x201: HelperShape(
                               "io_check", 0, False, "")}))
    add("seek",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\x00\x00"), ins(b"\x50", mnemonic="push"),
         ins(b"\x6a\x08", mnemonic="push"), lcall3(0x200)],
        _hand_ctx(variables={0x134: ("F", "file")},
                  helpers={0x200: HelperShape(
                      "file_seek", 0, False, "")}))
    pad = [ins(b"\x90", mnemonic="nop") for _ in range(141)]
    add("repeat_cond",
        pad + [ins(b"\x83\x3e\x44\x01\x0a", mnemonic="cmp"),
               ins(b"\x77\x06", mnemonic="ja", branch_target=151),
               ins(b"\xe9\x69\xff", mnemonic="jmp",
                   branch_target=0),
               ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x144: ("A", "word")}, body_end=99),
        pos=141)
    add("random_int_self",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x31\xd2", mnemonic="xor"), ins(b"\x8b\xc8"),
         ins(b"\x8b\xda"), ins(b"\xa1\x34\x01"),
         ins(b"\x99", mnemonic="cwd"), ins(b"\x03\xc1",
                                           mnemonic="add"),
         ins(b"\x13\xd3", mnemonic="adc"), ins(b"\xa3\x34\x01")],
        _hand_ctx(variables={0x134: ("I", "integer")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("random_byte_self",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x8b\xd0"),
         ins(b"\xa0\x34\x01"),
         ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\x03\xc2", mnemonic="add"),
         ins(b"\xa2\x34\x01")],
        _hand_ctx(variables={0x134: ("B", "byte")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("close",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         lcall3(0x201)],
        _hand_ctx(variables={0x134: ("F", "text")},
                  helpers={0x200: HelperShape(
                               "file_close", 0, False, ""),
                           0x201: HelperShape(
                               "io_check", 0, False, "")}))
    add("far_store",
        [ins(b"\xc4\x7e\x04", mnemonic="les"),
         ins(b"\x26\xc6\x05\x07")],
        _hand_ctx(slots=(ParamSlot(4, 2, True, "Word"),)))
    add("halt",
        [ins(b"\x31\xc0", mnemonic="xor"),
         lcall3(0x200)],
        _hand_ctx(helpers={0x200: HelperShape(
            "halt", 0, False, "")}))
    add("ifield_byte_if",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov",
             op_str="di, [bp - 4]"),
         ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
         ins(b"\x80\xbd\x00\x01\x05", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x100: ("R", "record")},
                  frame_locals={4: ("K", "word")},
                  record_layouts={0x100: U.RecordLayout(
                      4, 2, ((0, "byte", None),), 0)},
                  body_end=99))
    file = [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"),
            ins(b"\xa1\x44\x02"), ins(b"\xba\x04\x00"),
            ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8")]
    add("read_str_farfield",
        list(file)
        + [ins(b"\xc4\xbd\x10\x00", mnemonic="les"),
           ins(b"\x81\xc7\x06\x00", mnemonic="add"),
           ins(b"\x06", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           lcall3(0x200), lcall3(0x201), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x244: ("N", "word"),
                             0x10: ("T", "table")},
                  table_layouts={0x10: (8, 4, "pointer", None)},
                  pointer_layouts={0x10: {6: ("string", 0xFF)}},
                  helpers={0x200: HelperShape(
                               "text_read_str", 0, False, ""),
                           0x201: HelperShape(
                               "text_readln", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("ptr_assign",
        [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
         ins(b"\x06", mnemonic="push"), ins(b"\x57",
                                            mnemonic="push"),
         ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200)],
        _hand_ctx(variables={0x134: ("P", "pointer")},
                  pointer_layouts={0x134: {0: ("string", 32)}},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")}))
    add("read_str_tablecell",
        list(file)
        + [ins(b"\x81\xc7\x10\x00", mnemonic="add"),
           ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push"),
           ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
           lcall3(0x200), lcall3(0x201), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x244: ("N", "word"),
                             0x10: ("T", "table")},
                  table_layouts={0x10: (8, 4, "string", 0xFF)},
                  helpers={0x200: HelperShape(
                               "text_read_str", 0, False, ""),
                           0x201: HelperShape(
                               "text_readln", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("str_eq_repeat",
        [ins(b"\x90", mnemonic="nop"),
         ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x75\x10", mnemonic="jne", branch_target=0)],
        _hand_ctx(variables={0x134: ("S", "string")},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99),
        pos=1)
    add("str_eq_table",
        [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
         ins(b"\x81\xc7\x34\x12"),
         ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x44\x01"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x75\x10", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x1234: ("T", "table")},
                  frame_locals={6: ("I", "byte")},
                  table_layouts={0x1234: (8, 2, "string", None)},
                  record_text={0x144: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99))
    add("local_repeat",
        [ins(b"\x90", mnemonic="nop"),
         ins(b"\x83\x7e\xf0\x0a", mnemonic="cmp"),
         ins(b"\x75\x10", mnemonic="jne", branch_target=0)],
        _hand_ctx(frame_locals={16: ("K", "word")},
                  body_end=99),
        pos=1)
    add("ptr_source",
        [ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
         ins(b"\x06", mnemonic="push"), ins(b"\x57",
                                            mnemonic="push"),
         ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), ins(b"\xb8\xff\x00"),
         ins(b"\x50", mnemonic="push"), lcall3(0x200)],
        _hand_ctx(variables={0x134: ("P", "pointer"),
                             0x244: ("S", "string")},
                  pointer_layouts={0x134: {0: ("string", 9)}},
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")}))
    add("read_int_wordcell",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x8b\xc8"),
         ins(b"\xa1\x44\x02"), ins(b"\xba\x04\x00"),
         ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
         ins(b"\x89\x8d\x10\x00"),
         lcall3(0x201), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x244: ("N", "word"),
                             0x10: ("R", "record")},
                  record_layouts={0x10: U.RecordLayout(
                      4, 4, ((0, "word", None),), 0)},
                  helpers={0x200: HelperShape(
                               "text_read_int", 0, False, ""),
                           0x201: HelperShape(
                               "text_readln", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("word_copy_frame",
        [ins(b"\x8b\x46\xf8", mnemonic="mov"),
         ins(b"\xa3\x00\x01", mnemonic="mov")],
        _hand_ctx(frame_locals={8: ("L", "word")},
                  variables={0x100: ("G", "word")}))
    add("byte_widen",
        [ins(b"\xa0\x34\x01"), ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\xa3\x44\x02")],
        _hand_ctx(variables={0x134: ("B", "byte"),
                             0x244: ("W", "word")}))
    add("delete",
        [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
         ins(b"\xb8\x04\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200)],
        _hand_ctx(frame_locals={8: ("S", "string")},
                  helpers={0x200: HelperShape(
                      "str_delete", 0, False, "")}))
    add("upcase",
        [ins(b"\xa0\x34\x01"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\xa2\x34\x01")],
        _hand_ctx(variables={0x134: ("C", "byte")},
                  helpers={0x200: HelperShape(
                      "upcase", 0, False, "")}))
    from tpdecomp.disasm import disassemble
    far = list(disassemble(bytes.fromhex(
        "83 3E 02 05 00 7C 10 7E 03 E9 90 01"
        " 81 3E 00 05 C7 00 72 03 E9 85 01 A1 54 00"),
        0x400, set()))
    join = ins(b"\x90", mnemonic="nop")
    join.addr = 0x59C
    out.append(("long_far", far + [join], _hand_ctx(
        variables={0x500: ("L", "longint")}, body_end=0x600),
        0))
    add("random_two",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xb8\x14\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x5a", mnemonic="pop"),
         ins(b"\x03\xc2", mnemonic="add"),
         ins(b"\xa3\x44\x02")],
        _hand_ctx(variables={0x244: ("W", "word")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("read_char",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x88\x46\xf8"), lcall3(0x201), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text")},
                  frame_locals={8: ("C", "char")},
                  helpers={0x200: HelperShape(
                               "text_read_char", 0, False, ""),
                           0x201: HelperShape(
                               "text_readln", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("read_str",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), ins(b"\xbf\x55\x05"),
         ins(b"\x1e", mnemonic="push"), ins(b"\x57",
                                            mnemonic="push"),
         ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), lcall3(0x203), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x555: ("S", "string")},
                  string_caps={0x555: 0xFF},
                  helpers={0x200: HelperShape(
                               "text_read_str", 0, False, ""),
                           0x203: HelperShape(
                               "text_write_close", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("str_eq_local_far",
        [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"), ins(b"\x57",
                                            mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x74\x03", mnemonic="je", branch_target=20),
         ins(b"\xe9\x00\x10", mnemonic="jmp",
             branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("S", "string")},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99))
    add("str_assign",
        [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200)],
        _hand_ctx(variables={0x134: ("S", "string")},
                  record_text={0x555: b"hi"},
                  string_caps={0x134: 32},
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")}))
    add("random_divmod",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x31\xd2", mnemonic="xor"),
         ins(b"\xb9\x06\x00"),
         ins(b"\xf7\xf1", mnemonic="div"),
         ins(b"\xa3\x44\x02")],
        _hand_ctx(variables={0x244: ("W", "word")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("write_int_plaintable",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\x8b\xf8"), ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x8b\x85\x10\x00"),
         ins(b"\x99", mnemonic="cwd"),
         ins(b"\x52", mnemonic="push"), ins(b"\x50",
                                            mnemonic="push"),
         ins(b"\xb8\x06\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), lcall3(0x203), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x244: ("I", "byte"),
                             0x10: ("T", "table")},
                  table_layouts={0x10: (8, 2, "word", None)},
                  helpers={0x200: HelperShape(
                               "text_write_long", 0, False, ""),
                           0x203: HelperShape(
                               "text_write_close", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    ioctx = _hand_ctx(
        helpers={0x200: HelperShape("ioresult", 0, False, "")},
        body_end=99)
    add("ioresult_nonzero",
        [lcall3(0x200),
         ins(b"\x09\xc0", mnemonic="or"),
         ins(b"\x74\x02", mnemonic="je", branch_target=10),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        ioctx)
    add("ioresult_zero",
        [lcall3(0x200),
         ins(b"\x09\xc0", mnemonic="or"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=10),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        ioctx)
    add("ifield_word_if",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov",
             op_str="di, [bp - 4]"),
         ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
         ins(b"\x83\xbd\x00\x01\x05", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x100: ("R", "record")},
                  frame_locals={4: ("K", "word")},
                  record_layouts={0x100: U.RecordLayout(
                      4, 2, ((0, "word", None),), 0)},
                  body_end=99))
    add("ptr_store",
        [ins(b"\xc4\x3e\x34\x01", mnemonic="les"),
         ins(b"\x26\xc6\x45\x02\x09")],
        _hand_ctx(variables={0x134: ("P", "pointer")},
                  pointer_layouts={0x134: {2: ("byte", None)}}))
    add("random_cond",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x3d\x05\x00", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(helpers={0x200: HelperShape(
            "random_limit", 0, False, "")},
            body_end=99))
    add("read_int_plaintable",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x8b\xd0"),
         ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\x8b\xf8"), ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x89\x95\x10\x00"),
         lcall3(0x201), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x244: ("N", "byte"),
                             0x10: ("T", "table")},
                  table_layouts={0x10: (8, 2, "word", None)},
                  helpers={0x200: HelperShape(
                               "text_read_int", 0, False, ""),
                           0x201: HelperShape(
                               "text_readln", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("read_int_tablecell",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x8a\xc8"),
         ins(b"\xa0\x44\x02"), ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\xba\x04\x00"), ins(b"\xf7\xe2", mnemonic="mul"),
         ins(b"\x8b\xf8"), ins(b"\x88\x8d\x10\x00"),
         lcall3(0x201), lcall3(0x202)],
        _hand_ctx(variables={0x134: ("F", "text"),
                             0x244: ("N", "word"),
                             0x10: ("R", "record")},
                  record_layouts={0x10: U.RecordLayout(
                      4, 4, ((0, "byte", None),), 0)},
                  helpers={0x200: HelperShape(
                               "text_read_int", 0, False, ""),
                           0x201: HelperShape(
                               "text_readln", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("word_arith",
        [ins(b"\xa1\x34\x01"), ins(b"\x03\x06\x44\x02",
                                  mnemonic="add"),
         ins(b"\xa3\x54\x03")],
        _hand_ctx(variables={0x134: ("A", "word"),
                             0x244: ("B", "word"),
                             0x354: ("C", "word")}))
    add("random_add",
        [ins(b"\xa0\x34\x01"), ins(b"\x98"),
         ins(b"\x50", mnemonic="push"), lcall3(0x200),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x5a", mnemonic="pop"),
         ins(b"\x03\xc2", mnemonic="add"),
         ins(b"\xa3\x44\x02")],
        _hand_ctx(variables={0x134: ("B", "byte"),
                             0x244: ("W", "word")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("record_str_assign",
        [ins(b"\xbf\x34\x12"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200)],
        _hand_ctx(record_text={0x1234: b"hi"},
                  variables={0x244: ("R", "record")},
                  record_layouts={0x244: U.RecordLayout(
                      4, 8, ((0, "string", 32),), 0)},
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")}))
    add("assign",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200)],
        _hand_ctx(variables={0x134: ("F", "text")},
                  record_text={0x555: b"f.dat"},
                  helpers={0x200: HelperShape(
                      "file_assign", 0, False, "")}))
    add("long_expr",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cdq"),
         ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
         ins(b"\xa1\x44\x02"), ins(b"\x99", mnemonic="cdq"),
         ins(b"\x03\xc1", mnemonic="add"),
         ins(b"\x13\xd3", mnemonic="adc"),
         ins(b"\xa3\x54\x03")],
        _hand_ctx(variables={0x134: ("A", "integer"),
                             0x244: ("B", "integer"),
                             0x354: ("C", "integer")}))
    add("long_sub_call",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x31\xd2", mnemonic="xor"), ins(b"\x8b\xc8"),
         ins(b"\x8b\xda"),
         ins(b"\xa1\x44\x02"), ins(b"\x8b\x16\x46\x02"),
         ins(b"\x2b\xc1", mnemonic="sub"),
         ins(b"\x1b\xd3", mnemonic="sbb"),
         ins(b"\xa3\x44\x02"), ins(b"\x89\x16\x46\x02")],
        _hand_ctx(variables={0x244: ("L", "longint")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("str_repeat",
        [ins(b"\x90", mnemonic="nop"),
         ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"), ins(b"\x57",
                                            mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x74\x10", mnemonic="je", branch_target=0)],
        _hand_ctx(frame_locals={8: ("S", "string")},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99),
        pos=1)
    add("word_zero_local",
        [ins(b"\x31\xc0", mnemonic="xor"),
         ins(b"\x89\x46\xf8"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("V", "word")}))
    add("word_self_arith",
        [ins(b"\x8b\x46\xf8"),
         ins(b"\x40", mnemonic="inc"),
         ins(b"\x89\x46\xf8"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("V", "word")}))
    add("param_goto",
        [ins(b"\x83\x7e\x06\x05", mnemonic="cmp",
             op_str="word ptr [bp + 6], 5"),
         ins(b"\x74\x02", mnemonic="je", branch_target=8),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=10),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 2, False, "Word"),)))
    add("eof_goto",
        [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200), lcall3(0x202),
         ins(b"\x08\xc0", mnemonic="or"),
         ins(b"\x74\x02", mnemonic="je", branch_target=21),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=23),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("F", "text")},
                  system_seg=0x3000,
                  helpers={0x200: HelperShape(
                               "eof", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("str_eq_local",
        [ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x200),
         ins(b"\x75\x02", mnemonic="jne", branch_target=21),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("S", "string")},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99))
    add("str_charelem",
        [ins(b"\x8d\x7e\x80", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xa0\x44\x02"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\xbf\x55\x05"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"), lcall3(0x201),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x244: ("B", "byte"),
                             0x555: ("S", "string")},
                  body_end=99,
                  helpers={0x200: HelperShape(
                               "str_of_char", 0, False, ""),
                           0x201: HelperShape(
                               "str_eq", 8, False, "")}))
    brec = _hand_ctx(variables={0x100: ("R", "record")},
                     frame_locals={4: ("K", "word")},
                     record_layouts={0x100: U.RecordLayout(
                         4, 2, ((0, "byte", None),), 0)},
                     body_end=99)
    wrec = _hand_ctx(variables={0x100: ("R", "record")},
                     frame_locals={4: ("K", "word")},
                     record_layouts={0x100: U.RecordLayout(
                         4, 2, ((0, "word", None),), 0)},
                     body_end=99)
    ifsetup = [ins(b"\x8b\x7e\xfc", mnemonic="mov",
                   op_str="di, [bp - 4]"),
               ins(b"\xd1\xe7", mnemonic="shl",
                   op_str="di, 1")]
    add("ifield_byte_const",
        ifsetup + [ins(b"\xc6\x85\x00\x01\x07"),
                   ins(b"\x90", mnemonic="nop")],
        brec)
    add("ifield_zero_store",
        ifsetup + [ins(b"\x31\xc0", mnemonic="xor"),
                   ins(b"\x89\x85\x00\x01"),
                   ins(b"\x90", mnemonic="nop")],
        wrec)
    add("ifield_word_goto",
        ifsetup + [ins(b"\x83\xbd\x00\x01\x05", mnemonic="cmp"),
                   ins(b"\x75\x02", mnemonic="jne",
                       branch_target=14),
                   ins(b"\xeb\x02", mnemonic="jmp",
                       branch_target=16),
                   ins(b"\x90", mnemonic="nop"),
                   ins(b"\x90", mnemonic="nop"),
                   ins(b"\x90", mnemonic="nop")],
        wrec)
    add("ifield_byte_goto",
        ifsetup + [ins(b"\x80\xbd\x00\x01\x05", mnemonic="cmp"),
                   ins(b"\x75\x02", mnemonic="jne",
                       branch_target=14),
                   ins(b"\xeb\x02", mnemonic="jmp",
                       branch_target=16),
                   ins(b"\x90", mnemonic="nop"),
                   ins(b"\x90", mnemonic="nop"),
                   ins(b"\x90", mnemonic="nop")],
        brec)
    add("str_far_assign",
        [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xc4\x7e\x06", mnemonic="les"),
         ins(b"\x06", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(record_text={0x555: b"hi"},
                  slots=(ParamSlot(6, 4, True, "string"),),
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")}))
    add("byte_table_store",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xc6\x85\x10\x00\x01"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "word")},
                  variables={0x10: ("T", "table")},
                  table_layouts={0x10: (8, 1, "byte", None)}))
    add("word_table_goto",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x83\xbd\x10\x00\x00", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=14),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=16),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "word")},
                  variables={0x10: ("T", "table")},
                  table_layouts={0x10: (8, 2, "word", None)}))
    btab = _hand_ctx(frame_locals={4: ("C", "word")},
                     variables={0x10: ("T", "table")},
                     table_layouts={0x10: (8, 1, "byte", None)},
                     body_end=99)
    wtab = _hand_ctx(frame_locals={4: ("C", "word")},
                     variables={0x10: ("T", "table")},
                     table_layouts={0x10: (8, 2, "word", None)},
                     body_end=99)
    add("byte_table_if",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\x80\xbd\x10\x00\x00", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        btab)
    add("word_table_if",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x83\xbd\x10\x00\x00", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        wtab)
    add("word_table_read",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x8b\x85\x10\x00"),
         ins(b"\x89\x46\xf8"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "word"), 8: ("L", "word")},
                  variables={0x10: ("T", "table")},
                  table_layouts={0x10: (8, 2, "word", None)},
                  body_end=99))
    add("open",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200), lcall3(0x202),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("F", "text")},
                  helpers={0x200: HelperShape(
                               "file_open_reset", 0, False, ""),
                           0x202: HelperShape(
                               "io_check", 0, False, "")}))
    add("ifield_word_read",
        ifsetup + [ins(b"\x8b\x85\x00\x01"),
                   ins(b"\x89\x46\xf8"),
                   ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x100: ("R", "record")},
                  frame_locals={4: ("K", "word"),
                                8: ("W", "word")},
                  record_layouts={0x100: U.RecordLayout(
                      4, 2, ((0, "word", None),), 0)},
                  body_end=99))
    add("local_repeat_or",
        [ins(b"\x90", mnemonic="nop"),
         ins(b"\x83\x7e\xf0\x0a", mnemonic="cmp"),
         ins(b"\x74\x06", mnemonic="je", branch_target=13),
         ins(b"\x83\x7e\xee\x0a", mnemonic="cmp"),
         ins(b"\x75\xf2", mnemonic="jne", branch_target=0)],
        _hand_ctx(frame_locals={16: ("A", "word"),
                                18: ("B", "word")},
                  body_end=99),
        pos=1)
    add("bool_call_if",
        [ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x08\xc0", mnemonic="or"),
         ins(b"\x74\x02", mnemonic="je", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                  results={0x100: "Boolean"},
                  entries={7: {0x100: "FB"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,)))
    add("if_delete",
        [ins(b"\xc4\x7e\x06", mnemonic="les"),
         ins(b"\x26\x80\x7d\x02\x61", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=25),
         ins(b"\x06", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
         ins(b"\xb8\x02\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 4, True, "string"),),
                  helpers={0x200: HelperShape(
                      "str_delete", 0, False, "")}))
    add("call_result",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\xa3\x44\x02"), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x244: ("W", "word")},
                  params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                  results={0x100: "Word"},
                  entries={7: {0x100: "F"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,)))
    I2R, RMUL, RTR, RLIM = 0x210, 0x211, 0x212, 0x213

    def tconst():
        return [ins(b"\xb9\x81\x00"), ins(b"\xbe\x00\x00"),
                ins(b"\x31\xff", mnemonic="xor")]

    def twiden():
        return [ins(b"\xa1\x34\x01"),
                ins(b"\x99", mnemonic="cwd")]

    add("random_pushed_trunc",
        twiden() + [lcall3(I2R)] + tconst()
        + [lcall3(RMUL), lcall3(RTR)]
        + [ins(b"\x50", mnemonic="push"), lcall3(RLIM)]
        + [ins(b"\x31\xd2", mnemonic="xor"),
           ins(b"\x52", mnemonic="push"),
           ins(b"\x50", mnemonic="push")]
        + twiden() + [lcall3(I2R)] + tconst()
        + [lcall3(RMUL), lcall3(RTR)]
        + [ins(b"\x8b\xc8"), ins(b"\x8b\xda")] + twiden()
        + [ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc")]
        + [ins(b"\x59", mnemonic="pop"),
           ins(b"\x5b", mnemonic="pop"),
           ins(b"\x03\xc1", mnemonic="add"),
           ins(b"\x13\xd3", mnemonic="adc")]
        + [ins(b"\xa3\x44\x02"), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("M", "word"),
                             0x244: ("D", "word")},
                  helpers={I2R: HelperShape(
                               "int_to_real", 0, False, ""),
                           RMUL: HelperShape(
                               "real_mul", 0, False, ""),
                           RTR: HelperShape(
                               "real_trunc", 0, False, ""),
                           RLIM: HelperShape(
                               "random_limit", 0, False, "")}))

    def srung(lit, var, jraw, jmn, tgt):
        return [ins(bytes([0xbf]) + var.to_bytes(2, "little")),
                ins(b"\x1e", mnemonic="push"),
                ins(b"\x57", mnemonic="push"),
                ins(bytes([0xbf]) + lit.to_bytes(2, "little")),
                ins(b"\x0e", mnemonic="push"),
                ins(b"\x57", mnemonic="push"),
                lcall3(0x200),
                ins(jraw, mnemonic=jmn, branch_target=tgt)]

    add("str_repeat_or",
        [ins(b"\x90", mnemonic="nop")]
        + srung(0x555, 0x134, b"\x74\x02", "je", 35)
        + srung(0x556, 0x134, b"\x75\x02", "jne", 0)
        + [ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("S", "string")},
                  record_text={0x555: b"a", 0x556: b"b"},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99),
        pos=1)
    add("word_table_store",
        [ins(b"\x8b\x46\xf8"),
         ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x89\x85\x10\x00"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "word"),
                                8: ("V", "word")},
                  variables={0x10: ("T", "table")},
                  table_layouts={0x10: (8, 2, "word", None)},
                  body_end=99))
    add("byte_table_goto",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\x80\xbd\x10\x00\x00", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=12),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=14),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        btab)
    add("indexed_ptr_store",
        [ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\xc4\xbd\x10\x00", mnemonic="les"),
         ins(b"\x26\xc6\x45\x09\x00", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "word")},
                  variables={0x10: ("Tab", "table")},
                  table_layouts={0x10: (8, 2, "pointer", None)},
                  pointer_layouts={0x10: {0: ("byte", None),
                                           9: ("string", None)}},
                  body_end=99))
    add("indexed_assign",
        [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\x8a\x46\xfc"),
         ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\xba\x20\x00"),
         ins(b"\xf7\xe2", mnemonic="mul"), ins(b"\x8b\xf8"),
         ins(b"\x81\xc7\x10\x00", mnemonic="add"),
         ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\x20\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "byte")},
                  variables={0x10: ("T", "table")},
                  table_layouts={0x10: (8, 0x20, "string", 0x20)},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")},
                  body_end=99))
    add("blockrw",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\x6a\x04", mnemonic="push"),
         ins(b"\x31\xc0", mnemonic="xor"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("F", "file")},
                  arrays={0x244: ("Buf", 0)},
                  helpers={0x200: HelperShape(
                      "file_block_read", 0, False, "")}))
    add("ioresult_check",
        [lcall3(0x200), ins(b"\x09\xc0", mnemonic="or"),
         ins(b"\x74\x02", mnemonic="je", branch_target=99),
         ins(b"\x6a\x05", mnemonic="push"),
         ins(b"\x9a\x70\x00\x60\x00", mnemonic="lcall",
             far_call=(0x60, 0x70)),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(helpers={0x200: HelperShape(
                      "ioresult", 0, False, "")},
                  paragraph=7, body_end=99,
                  code_units={0x60: ("U", "u")},
                  entries={0x60: {0x70: "Name"}}))
    add("far_call_result",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\xc4\x7e\x06", mnemonic="les"),
         ins(b"\x26\x89\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 2, True, "Word"),),
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("random_frame",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x89\x46\xf8"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("L", "word")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("real_trunc",
        [ins(b"\x8b\x46\x06"),
         ins(b"\x99", mnemonic="cwd"), lcall3(0x210),
         ins(b"\xb9\x82\x00"),
         ins(b"\x31\xf6", mnemonic="xor"),
         ins(b"\x31\xff", mnemonic="xor"),
         lcall3(0x211), lcall3(0x212),
         ins(b"\xc4\x7e\x08", mnemonic="les"),
         ins(b"\x26\x89\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 2, False, "Integer"),
                         ParamSlot(8, 2, True, "Word")),
                  system_seg=0x3000,
                  helpers={0x210: HelperShape(
                               "int_to_real", 0, False, ""),
                           0x211: HelperShape(
                               "real_div", 0, False, ""),
                           0x212: HelperShape(
                               "real_trunc", 0, False, "")}))
    add("str_pair_repeat",
        [ins(b"\x90", mnemonic="nop"),
         ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x75\x02", mnemonic="jne", branch_target=0)],
        _hand_ctx(variables={0x134: ("A", "string"),
                             0x244: ("B", "string")},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99),
        pos=1)
    add("str_empty_or",
        [ins(b"\xb8\x06\x00"),
         ins(b"\xf7\xa6\xfc\xff", mnemonic="mul"),
         ins(b"\x8b\xf8"),
         ins(b"\x80\xbd\x10\x00\x00", mnemonic="cmp"),
         ins(b"\x74\x02", mnemonic="je", branch_target=46),
         ins(b"\xb8\x06\x00"),
         ins(b"\xf7\xa6\xfc\xff", mnemonic="mul"),
         ins(b"\x8b\xf8"),
         ins(b"\x81\xc7\x10\x00", mnemonic="add"),
         ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x74\x02", mnemonic="je", branch_target=46),
         ins(b"\xe9\x00\x10", mnemonic="jmp",
             branch_target=200),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={4: ("C", "word")},
                  variables={0x10: ("T", "table"),
                             0x555: ("S", "string")},
                  table_layouts={0x10: (8, 6, "string", None)},
                  body_end=200,
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")}))
    add("bool_call_or",
        [ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x08\xc0", mnemonic="or"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=22),
         ins(b"\xb8\x65\x00", op_str="ax, 101"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x08\xc0", mnemonic="or"),
         ins(b"\x74\x02", mnemonic="je", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                  results={0x100: "Boolean"},
                  entries={7: {0x100: "FB"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,)))
    add("real_trunc_store",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         lcall3(0x210), lcall3(0x212),
         ins(b"\x89\x46\xf8"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("W", "integer")},
                  frame_locals={8: ("D", "word")},
                  system_seg=0x3000,
                  helpers={0x210: HelperShape(
                               "int_to_real", 0, False, ""),
                           0x212: HelperShape(
                               "real_trunc", 0, False, "")}))
    add("ioresult_near",
        [lcall3(0x200), ins(b"\x09\xc0", mnemonic="or"),
         ins(b"\x74\x02", mnemonic="je", branch_target=99),
         ins(b"\x6a\x05", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(helpers={0x200: HelperShape(
                      "ioresult", 0, False, "")},
                  paragraph=7, body_end=99, spans=(0x100,),
                  params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                  entries={7: {0x100: "P"}}))
    add("word_table_sub",
        [ins(b"\x8a\x46\x06"),
         ins(b"\x30\xe4", mnemonic="xor"),
         ins(b"\x8b\xd0"),
         ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x8b\x85\x10\x00"),
         ins(b"\x2b\xc2", mnemonic="sub"),
         ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x89\x85\x10\x00"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 2, False, "Byte"),),
                  frame_locals={4: ("C", "word")},
                  variables={0x10: ("T", "table")},
                  table_layouts={0x10: (8, 2, "word", None)},
                  body_end=99))
    add("str_pair",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("A", "string"),
                             0x244: ("B", "string")},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99))
    add("val",
        [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x64\x06"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200), ins(b"\xa3\x44\x02"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x664: ("Cd", "word"),
                             0x244: ("V", "word")},
                  record_text={0x555: b"12"},
                  helpers={0x200: HelperShape(
                      "val_core", 0, False, "")}))
    add("for_global",
        [ins(b"\xc7\x06\x34\x01\x01\x00"),
         ins(b"\xeb\x04", mnemonic="jmp", branch_target=12),
         ins(b"\xff\x06\x34\x01", mnemonic="inc"),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x83\x3e\x34\x01\x0a", mnemonic="cmp"),
         ins(b"\x75\xf2", mnemonic="jne", branch_target=8),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("V", "word")}, body_end=99))
    add("random_call_arg",
        [ins(b"\xb8\x09\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                  entries={7: {0x100: "Delay"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,),
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("str_idx_cmp",
        [ins(b"\xa0\x44\x02"),
         ins(b"\x30\xe4", mnemonic="xor"), ins(b"\x8b\xf8"),
         ins(b"\x80\xbd\x34\x01\x61", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=16),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=18),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x244: ("I", "byte"),
                             0x134: ("S", "string")},
                  body_end=99))

    def prung(v1, v2, jraw, jmn, tgt):
        return [ins(bytes([0xbf]) + v1.to_bytes(2, "little")),
                ins(b"\x1e", mnemonic="push"),
                ins(b"\x57", mnemonic="push"),
                ins(bytes([0xbf]) + v2.to_bytes(2, "little")),
                ins(b"\x1e", mnemonic="push"),
                ins(b"\x57", mnemonic="push"),
                lcall3(0x200),
                ins(jraw, mnemonic=jmn, branch_target=tgt)]

    add("str_pair_repeat_or",
        [ins(b"\x90", mnemonic="nop")]
        + prung(0x134, 0x244, b"\x74\x02", "je", 35)
        + prung(0x134, 0x354, b"\x75\x02", "jne", 0)
        + [ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("A", "string"),
                             0x244: ("B", "string"),
                             0x354: ("C", "string")},
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")},
                  body_end=99),
        pos=1)
    add("real_trunc_selfop",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         lcall3(0x210), lcall3(0x212),
         ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
         ins(b"\x8b\x7e\xfc", mnemonic="mov",
             op_str="di, [bp - 4]"),
         ins(b"\xd1\xe7", mnemonic="shl", op_str="di, 1"),
         ins(b"\x8b\x85\x10\x00"),
         ins(b"\x99", mnemonic="cwd"),
         ins(b"\x03\xc1", mnemonic="add"),
         ins(b"\x13\xd3", mnemonic="adc"),
         ins(b"\x8b\xc8"),
         ins(b"\x8b\x7e\xfc", mnemonic="mov"),
         ins(b"\xd1\xe7", mnemonic="shl"),
         ins(b"\x89\x8d\x10\x00"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("W", "integer"),
                             0x10: ("T", "record")},
                  frame_locals={4: ("K", "word")},
                  record_layouts={0x10: U.RecordLayout(
                      8, 2, ((0, "word", None),), 0)},
                  system_seg=0x3000,
                  helpers={0x210: HelperShape(
                               "int_to_real", 0, False, ""),
                           0x212: HelperShape(
                               "real_trunc", 0, False, "")}))
    add("real_trunc_pushleaf",
        [ins(b"\x8b\x46\xf8"), ins(b"\x99", mnemonic="cwd"),
         ins(b"\x52", mnemonic="push"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         lcall3(0x210), lcall3(0x212),
         ins(b"\x59", mnemonic="pop"),
         ins(b"\x5b", mnemonic="pop"),
         ins(b"\x03\xc1", mnemonic="add"),
         ins(b"\x13\xd3", mnemonic="adc"),
         ins(b"\x89\x46\xf6"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("W", "integer")},
                  frame_locals={8: ("L", "word"),
                                10: ("D", "word")},
                  system_seg=0x3000,
                  helpers={0x210: HelperShape(
                               "int_to_real", 0, False, ""),
                           0x212: HelperShape(
                               "real_trunc", 0, False, "")}))
    add("lea_assign",
        [ins(b"\xbf\x55\x05"), ins(b"\x0e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\x8d\x7e\xf8", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(frame_locals={8: ("S", "string")},
                  record_text={0x555: b"hi"},
                  helpers={0x200: HelperShape(
                      "str_insert", 0, False, "")}))
    add("param_copy",
        [ins(b"\x8d\xbe\x00\xff", mnemonic="lea"),
         ins(b"\xc5\x76\x06", mnemonic="lds"),
         ins(b"\xac", mnemonic="lodsb"),
         ins(b"\xaa", mnemonic="stosb"),
         ins(b"\x91", mnemonic="xchg"),
         ins(b"\x30\xed", mnemonic="xor"),
         ins(b"\xf3\xa4", mnemonic="movsb"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(slots=(ParamSlot(6, 4, False, "string"),),
                  body_end=99))
    add("random_arith",
        [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x8b\xd0"),
         ins(b"\xb8\x64\x00"),
         ins(b"\x2b\xc2", mnemonic="sub"),
         ins(b"\x40", mnemonic="inc"),
         ins(b"\xa3\x44\x02"), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x244: ("G", "word")},
                  helpers={0x200: HelperShape(
                      "random_limit", 0, False, "")}))
    add("param_call",
        [ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                  entries={7: {0x100: "P"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,)))
    add("real_trunc_arith",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         lcall3(0x210), lcall3(0x212),
         ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
         ins(b"\xa1\x44\x02"), ins(b"\x99", mnemonic="cwd"),
         ins(b"\x03\xc1", mnemonic="add"),
         ins(b"\x13\xd3", mnemonic="adc"),
         ins(b"\xa3\x54\x03"), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("W", "integer"),
                             0x244: ("A", "integer"),
                             0x354: ("D", "word")},
                  system_seg=0x3000,
                  helpers={0x210: HelperShape(
                               "int_to_real", 0, False, ""),
                           0x212: HelperShape(
                               "real_trunc", 0, False, "")}))
    add("chain_arg_call",
        [ins(b"\x8d\x7e\x80", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200),
         ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("S", "string")},
                  params={0x100: (ParamSlot(6, 4, False, "string"),
                                   ParamSlot(10, 2, False, "Word"))},
                  entries={7: {0x100: "P"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,),
                  helpers={0x200: HelperShape(
                      "str_copy", 0, False, "")}))
    add("real_trunc_pushop",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         lcall3(0x210), lcall3(0x212),
         ins(b"\x8b\xc8"), ins(b"\x8b\xda"),
         ins(b"\xa1\x44\x02"), ins(b"\x99", mnemonic="cwd"),
         ins(b"\x2b\xc1", mnemonic="sub"),
         ins(b"\x1b\xd3", mnemonic="sbb"),
         ins(b"\xa3\x54\x03"), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("W", "integer"),
                             0x244: ("L", "integer"),
                             0x354: ("D", "word")},
                  system_seg=0x3000,
                  helpers={0x210: HelperShape(
                               "int_to_real", 0, False, ""),
                           0x212: HelperShape(
                               "real_trunc", 0, False, "")}))
    add("incdec",
        [ins(b"\xff\x06\x34\x01", mnemonic="inc"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("V", "word")}))
    add("str_num",
        [ins(b"\xa1\x34\x01"), ins(b"\x99", mnemonic="cwd"),
         ins(b"\x52", mnemonic="push"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\x31\xc0", mnemonic="xor"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xbf\x55\x05"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("W", "integer"),
                             0x555: ("S", "string")},
                  helpers={0x200: HelperShape(
                      "str_of_long", 0, False, "")}))
    add("for_local",
        [ins(b"\xa1\x34\x01"),
         ins(b"\x89\x46\xf0"),
         ins(b"\xb8\x01\x00"),
         ins(b"\x3b\x46\xf0", mnemonic="cmp"),
         ins(b"\x7f\x02", mnemonic="jg", branch_target=34),
         ins(b"\x89\x46\xee"),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=22),
         ins(b"\xff\x46\xee", mnemonic="inc"),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x8b\x46\xee"),
         ins(b"\x3b\x46\xf0", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=19),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("B", "word")},
                  frame_locals={16: ("L", "word"),
                                18: ("I", "word")},
                  allow_for=True, body_end=99))
    add("for_byte",
        [ins(b"\xa0\x44\x02"),
         ins(b"\x88\x46\xf0"), ins(b"\xb0\x01"),
         ins(b"\x3a\x46\xf0", mnemonic="cmp"),
         ins(b"\x77\x02", mnemonic="ja", branch_target=99),
         ins(b"\x88\x46\xee"),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=21),
         ins(b"\xfe\x46\xee", mnemonic="inc"),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x8a\x46\xee"),
         ins(b"\x3a\x46\xf0", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=18)],
        _hand_ctx(variables={0x244: ("B", "byte")},
                  frame_locals={16: ("L", "byte"),
                                18: ("I", "byte")},
                  allow_for=True, body_end=99))
    add("case",
        [ins(b"\xa1\x34\x01"),
         ins(b"\x83\xf8\x01", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=14),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\xeb\x02", mnemonic="jmp", branch_target=23),
         ins(b"\x83\xf8\x02", mnemonic="cmp"),
         ins(b"\x75\x02", mnemonic="jne", branch_target=23),
         ins(b"\x89\x16\x02\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("V", "word")}, body_end=99))
    add("char_arg_call",
        [ins(b"\x8d\x7e\x80", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xa0\x44\x02"), ins(b"\x50", mnemonic="push"),
         lcall3(0x200),
         ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x244: ("B", "byte")},
                  params={0x100: (ParamSlot(6, 4, False, "string"),
                                   ParamSlot(10, 2, False, "Word"))},
                  entries={7: {0x100: "P"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,),
                  helpers={0x200: HelperShape(
                      "str_of_char", 0, False, "")}))
    add("expr_call",
        [ins(b"\x8d\x7e\x80", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200),
         ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("S", "string")},
                  params={0x100: (ParamSlot(6, 4, False, "string"),
                                   ParamSlot(10, 2, False, "Word"))},
                  entries={7: {0x100: "P"}}, paragraph=7,
                  body_start=0, body_end=99, spans=(0x100,),
                  helpers={0x200: HelperShape(
                      "str_copy", 0, False, "")}))
    add("expr_chain",
        [ins(b"\x8d\x7e\x80", mnemonic="lea"),
         ins(b"\x16", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         lcall3(0x200),
         ins(b"\xbf\x44\x02"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
         lcall3(0x201), ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("S", "string"),
                             0x244: ("D", "string")},
                  helpers={0x200: HelperShape(
                               "str_copy", 0, False, ""),
                           0x201: HelperShape(
                               "str_insert", 0, False, "")}))
    # A Copy threaded through a bare append whose source is a
    # scaled frame string-array element and whose count is an
    # indexed-length arg (OTCHLAN span 178): the chain source
    # renderer must spell farray sources, not just table and
    # ptable ones.
    add("expr_chain",
        [ins(b"\x8d\xbe\x6a\xf7", mnemonic="lea",
             op_str="di, [bp - 0x896]"),
         ins(b"\x16", mnemonic="push", op_str="ss"),
         ins(b"\x57", mnemonic="push", op_str="di"),
         ins(b"\x8a\x46\xff", op_str="al, byte ptr [bp - 1]"),
         ins(b"\x30\xe4", mnemonic="xor", op_str="ah, ah"),
         ins(b"\xba\x47\x00", op_str="dx, 0x47"),
         ins(b"\xf7\xe2", mnemonic="mul", op_str="dx"),
         ins(b"\x8b\xf8", op_str="di, ax"),
         ins(b"\x81\xc7\x29\x12", mnemonic="add",
             op_str="di, 0x1229"),
         ins(b"\x1e", mnemonic="push", op_str="ds"),
         ins(b"\x57", mnemonic="push", op_str="di"),
         ins(b"\x9a\x6a\x0a\xae\x1b", mnemonic="lcall",
             op_str="0x1bae, 0xa6a", far_call=(7086, 2666),
             reloc=True),
         ins(b"\x8d\xbe\x6a\xf6", mnemonic="lea",
             op_str="di, [bp - 0x996]"),
         ins(b"\x16", mnemonic="push", op_str="ss"),
         ins(b"\x57", mnemonic="push", op_str="di"),
         ins(b"\x8a\x46\xfd", op_str="al, byte ptr [bp - 3]"),
         ins(b"\x30\xe4", mnemonic="xor", op_str="ah, ah"),
         ins(b"\xba\x09\x00", op_str="dx, 9"),
         ins(b"\xf7\xe2", mnemonic="mul", op_str="dx"),
         ins(b"\x8b\xf8", op_str="di, ax"),
         ins(b"\x8d\xbb\x65\xf9", mnemonic="lea",
             op_str="di, [bp + di - 0x69b]"),
         ins(b"\x16", mnemonic="push", op_str="ss"),
         ins(b"\x57", mnemonic="push", op_str="di"),
         ins(b"\xb8\x03\x00", op_str="ax, 3"),
         ins(b"\x50", mnemonic="push", op_str="ax"),
         ins(b"\x8a\x46\xfd", op_str="al, byte ptr [bp - 3]"),
         ins(b"\x30\xe4", mnemonic="xor", op_str="ah, ah"),
         ins(b"\xba\x09\x00", op_str="dx, 9"),
         ins(b"\xf7\xe2", mnemonic="mul", op_str="dx"),
         ins(b"\x8b\xf8", op_str="di, ax"),
         ins(b"\x8a\x83\x65\xf9",
             op_str="al, byte ptr [bp + di - 0x69b]"),
         ins(b"\x30\xe4", mnemonic="xor", op_str="ah, ah"),
         ins(b"\x50", mnemonic="push", op_str="ax"),
         ins(b"\x9a\xa8\x0a\xae\x1b", mnemonic="lcall",
             op_str="0x1bae, 0xaa8", far_call=(7086, 2728),
             reloc=True),
         ins(b"\x9a\xe9\x0a\xae\x1b", mnemonic="lcall",
             op_str="0x1bae, 0xae9", far_call=(7086, 2793),
             reloc=True),
         ins(b"\x8a\x46\xff", op_str="al, byte ptr [bp - 1]"),
         ins(b"\x30\xe4", mnemonic="xor", op_str="ah, ah"),
         ins(b"\xba\x47\x00", op_str="dx, 0x47"),
         ins(b"\xf7\xe2", mnemonic="mul", op_str="dx"),
         ins(b"\x8b\xf8", op_str="di, ax"),
         ins(b"\x81\xc7\x29\x12", mnemonic="add",
             op_str="di, 0x1229"),
         ins(b"\x1e", mnemonic="push", op_str="ds"),
         ins(b"\x57", mnemonic="push", op_str="di"),
         ins(b"\xb8\x46\x00", op_str="ax, 0x46"),
         ins(b"\x50", mnemonic="push", op_str="ax"),
         ins(b"\x9a\x84\x0a\xae\x1b", mnemonic="lcall",
             op_str="0x1bae, 0xa84", far_call=(7086, 2692),
             reloc=True)],
        _hand_ctx(
            frame_locals={1: ("L1", "byte"), 3: ("L3", "byte"),
                          1682: ("L692", "array:1691:9:1")},
            variables={4720: ("G1270[1].F0000", "string")},
            record_layouts={4720: RecordLayout(
                5, 71, ((0, "string", 70),), lo=1)},
            string_caps={4720: 70}, sub_sp=2454,
            helpers={2666: HelperShape("str_copy", 4, False, ""),
                     2692: HelperShape("str_insert", 10, False, ""),
                     2728: HelperShape("str_copy_fn", 8, False, ""),
                     2793: HelperShape("str_append", 4, False, "")}))
    sres = ParamSlot(0, 0, False, "string")
    sres.is_result = True
    add("str_callres",
        [ins(b"\xbf\x34\x01"), ins(b"\x1e", mnemonic="push"),
         ins(b"\x57", mnemonic="push"),
         ins(b"\x8d\x7e\x80", mnemonic="lea"),
         ins(b"\x16", mnemonic="push", op_str="ss"),
         ins(b"\x57", mnemonic="push", op_str="di"),
         ins(b"\xb8\x64\x00", op_str="ax, 100"),
         ins(b"\x50", mnemonic="push"),
         ins(b"\xe8\x00\x10", mnemonic="call",
             branch_target=0x100),
         lcall3(0x200),
         ins(b"\x75\x02", mnemonic="jne", branch_target=99),
         ins(b"\x89\x16\x00\x05", mnemonic="mov"),
         ins(b"\x90", mnemonic="nop")],
        _hand_ctx(variables={0x134: ("S", "string")},
                  params={0x100: (ParamSlot(6, 2, False, "Word"),
                                   sres)},
                  spans=(0x100,),
                  entries={7: {0x100: "F"}}, paragraph=7,
                  body_end=99,
                  helpers={0x200: HelperShape(
                      "str_eq", 8, False, "")}))
    return out


@NEEDS_S1B
def test_ptr_empty_dead_shape():
    # attempt_ptr_empty never commits: ptr_table_empty_cmp
    # reports an instruction count, but take() walks bytes,
    # so stop always lands mid-arm on a non-jcc. The twin
    # carries the same logic and agrees verdict-for-verdict.
    from test_accel_m1 import ins
    from test_s1b_helpers import _hand_ctx
    capture = _capture_fn()
    hit = [ins(b"\xa1\x34\x01"),
           ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\xc4\xbd\x10\x00", mnemonic="les"),
           ins(b"\x26\x80\x7d\x02\x00", mnemonic="cmp"),
           ins(b"\x75\x02", mnemonic="jne", branch_target=99),
           ins(b"\x89\x16\x00\x05", mnemonic="mov"),
           ins(b"\x90", mnemonic="nop")]
    addr = 0
    for i in hit:
        i.addr = addr
        addr += len(i.raw)
    ctx = _hand_ctx(variables={0x134: ("I", "word"),
                               0x10: ("Tab", "table")},
                    table_layouts={0x10: (8, 4, "pointer", None)},
                    pointer_layouts={0x10: {2: ("string", None)}},
                    body_end=99)
    live = copy.deepcopy(ctx)
    engine = _accel._rust.LockstepEngine(_rows_of(hit), live, False)
    cap = capture(hit, live, False)
    attempt = dict(cap["table"])["ptr_empty"]
    engine.sync(cap["found"], sorted(cap["consumed"]), live)
    assert attempt(0) == "next"
    assert engine.step("ptr_empty", 0) == "next"


@NEEDS_S1B
def test_bool_call_if_crossing_declines():
    # A crossing span declines cleanly on both sides: the
    # original returns "next" (the dead found.order[mark:]
    # rollback is gone) and the twin answers Next.
    from test_accel_m1 import ins
    from test_s1b_helpers import _hand_ctx
    capture = _capture_fn()
    hit = [ins(b"\xb8\x64\x00", op_str="ax, 100"),
           ins(b"\x50", mnemonic="push"),
           ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100),
           ins(b"\x08\xc0", mnemonic="or"),
           ins(b"\x74\x02", mnemonic="je", branch_target=99),
           ins(b"\x89\x16\x00\x05", mnemonic="mov"),
           ins(b"\x90", mnemonic="nop")]
    addr = 0
    for i in hit:
        i.addr = addr
        addr += len(i.raw)
    ctx = _hand_ctx(params={0x100: (ParamSlot(6, 2, False, "Word"),)},
                    results={0x100: "Boolean"},
                    entries={7: {0x100: "FB"}}, paragraph=7,
                    body_start=0, body_end=99, spans=(0x100,))
    live = copy.deepcopy(ctx)
    engine = _accel._rust.LockstepEngine(_rows_of(hit), live, False)
    cap = capture(hit, live, False)
    cap["found"].conds[50] = (200, "  if X then", 60)
    engine.sync(cap["found"], sorted(cap["consumed"]), live)
    assert dict(cap["table"])["bool_call_if"](0) == "next"
    assert engine.step("bool_call_if", 0) == "next"


@NEEDS_S1B
def test_random_index_commits():
    # attempt_random_index commits the RNDAR B05 shape on
    # both sides: the _random_head import resolves, so the
    # head parses and the twin runs the full port.
    from test_accel_m1 import ins
    from test_s1b_helpers import _hand_ctx
    from tpdecomp.helpers import HelperShape
    capture = _capture_fn()

    def lcall3(off):
        return ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                   far_call=(0x3000, off))

    hit = [ins(b"\xb8\x0a\x00"), ins(b"\x50", mnemonic="push"),
           lcall3(0x200),
           ins(b"\x8b\xf8"), ins(b"\xd1\xe7", mnemonic="shl"),
           ins(b"\x8b\x85\x10\x00"),
           ins(b"\xa3\x44\x02"), ins(b"\x90", mnemonic="nop")]
    addr = 0
    for i in hit:
        i.addr = addr
        addr += len(i.raw)
    ctx = _hand_ctx(variables={0x10: ("T", "table"),
                               0x244: ("G", "word")},
                    table_layouts={0x10: (8, 2, "word", None)},
                    helpers={0x200: HelperShape(
                        "random_limit", 0, False, "")})
    live = copy.deepcopy(ctx)
    engine = _accel._rust.LockstepEngine(_rows_of(hit), live, False)
    cap = capture(hit, live, False)
    table, found, consumed = \
        cap["table"], cap["found"], cap["consumed"]
    attempt = dict(table)["random_index"]
    engine.sync(found, sorted(consumed), live)
    verdict = attempt(0)
    assert isinstance(verdict, tuple) \
        and verdict[0] == "commit", verdict
    where = "hand random_index"
    assert engine.step("random_index", 0) == verdict, where
    assert_same_found(engine.found(), found, where)
    assert engine.consumed() == sorted(consumed), where
    assert_same_sinks(engine, live, where)


@NEEDS_S1B
def test_lockstep_commits_hand():
    capture = _capture_fn()
    for row, hit, ctx, pos in _commit_fixtures():
        live = copy.deepcopy(ctx)
        engine = _accel._rust.LockstepEngine(
            _rows_of(hit), live, False)
        cap = capture(hit, live, False)
        table, found, consumed = \
            cap["table"], cap["found"], cap["consumed"]
        attempt = dict(table)[row]
        engine.sync(found, sorted(consumed), live)
        verdict = attempt(pos)
        assert isinstance(verdict, tuple) \
            and verdict[0] == "commit", (row, verdict)
        where = "hand %s" % row
        assert engine.step(row, pos) == verdict, where
        assert_same_found(engine.found(), found, where)
        assert engine.consumed() == sorted(consumed), where
        assert_same_sinks(engine, live, where)
