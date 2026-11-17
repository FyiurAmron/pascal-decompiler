"""Microbenchmark: Rust probe vs Python body per M1 entry function.

Times each routed entry over sampled real positions (DIGIWARR
image windows) with realistic context maps. Route an entry only
when its probe beats Python (the M0 rule); ties stay Python.
Run from the repo root:

    .venv/bin/python bench/micro_m1.py
"""
import sys
import timeit

sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from helpers import game_data  # noqa: E402
from tpdecomp import _accel, disasm  # noqa: E402
from tpdecomp.disasm import disassemble  # noqa: E402
from tpdecomp.helpers import HelperShape  # noqa: E402
from tpdecomp.mz import parse_mz  # noqa: E402


def load():
    with open("corpus/DIGIWARR.EXE", "rb") as handle:
        data = handle.read()
    insns = disassemble(bytes(parse_mz(data).image), 0, set())
    starts = {i.branch_target for i in insns
              if i.branch_target is not None}
    starts |= {off for _, off in
               (i.far_call for i in insns if i.far_call is not None)}
    ret = {t: 4 for t in starts}
    cross = {(s << 16) | o: 4
             for s, o in (i.far_call for i in insns
                          if i.far_call is not None)}
    offs = {off for _, off in
            (i.far_call for i in insns if i.far_call is not None)}
    names = ["str_insert", "str_append", "str_copy", "str_copy_fn",
             "str_of_char", "str_eq", "str_of_long"]
    helpers = {o: HelperShape(names[o % len(names)], 0, False, "")
               for o in offs}
    return insns, starts, ret, cross, helpers


def bench(tag, pyfn, rsfn, batch):
    t_py = min(timeit.repeat(lambda: [pyfn(p) for p in batch],
                             number=3, repeat=5)) / 3 / len(batch)
    t_rs = min(timeit.repeat(lambda: [rsfn(p) for p in batch],
                             number=3, repeat=5)) / 3 / len(batch)
    verdict = "ROUTE" if t_rs < 0.95 * t_py else (
        "tie" if t_rs < 1.05 * t_py else "PYTHON")
    print("%-20s py=%7.2fus rs=%7.2fus x%5.2f %s" % (
        tag, t_py * 1e6, t_rs * 1e6, t_py / t_rs, verdict))


if __name__ == "__main__":
    insns, starts, ret, cross, helpers = load()
    total = len(insns)
    batch = list(range(0, total, 37))[:1200]
    rows = [(i.addr, i.raw, i.mnemonic, i.op_str, i.reloc,
             i.branch_target, i.far_call) for i in insns]
    view = _accel._rust.SpanView(rows, id(insns))
    ctx = _accel._rust.ProbeCtx(helpers, starts, ret, id(helpers),
                                id(starts), id(ret), cross, id(cross))
    exact = {p: sum(len(insns[k].raw)
                    for k in range(p, min(p + 3, total)))
             for p in batch}
    cases = [
        ("adv_chain",
         lambda p: disasm._adv_chain(insns, p, exact[p]),
         lambda p: _accel._rust.adv_chain(view, p, exact[p])),
        ("ifield_adjust",
         lambda p: disasm._ifield_adjust(insns, p, total),
         lambda p: _accel._rust.ifield_adjust(view, p, total)),
        ("ifield_consumer",
         lambda p: disasm._ifield_consumer(insns, p, total),
         lambda p: _accel._rust.ifield_consumer(view, p, total)),
        ("ifield_outer_mul",
         lambda p: disasm._ifield_outer_mul(insns, p, total),
         lambda p: _accel._rust.ifield_outer_mul(view, p, total)),
        ("ifield_shifts",
         lambda p: disasm._ifield_shifts(insns, p, total),
         lambda p: _accel._rust.ifield_shifts(view, p, total)),
        ("word_push_cell",
         lambda p: disasm._word_push_cell(insns, p),
         lambda p: _accel._rust.word_push_cell(view, p)),
        ("lea_str_arm",
         lambda p: disasm.lea_str_arm(insns, p),
         lambda p: _accel._rust.lea_str_arm(view, p)),
        ("text_file_arm",
         lambda p: disasm.text_file_arm(insns, p),
         lambda p: _accel._rust.text_file_arm(view, p)),
        ("word_push_adjust",
         lambda p: disasm._word_push_adjust(insns, p),
         lambda p: _accel._rust.word_push_adjust(view, p)),
        ("indexed_length_arg",
         lambda p: disasm._indexed_length_arg(insns, p),
         lambda p: _accel._rust.indexed_length_arg(view, p)),
        ("frame_array_arm",
         lambda p: disasm.frame_array_arm(insns, p),
         lambda p: _accel._rust.frame_array_arm(view, p)),
        ("str_char_operand",
         lambda p: disasm.str_char_operand(insns, p),
         lambda p: _accel._rust.str_char_operand(view, p)),
        ("ptr_table_arm",
         lambda p: disasm.ptr_table_arm(insns, p),
         lambda p: _accel._rust.ptr_table_arm(view, p)),
        ("str_table_arm",
         lambda p: disasm.str_table_arm(insns, p),
         lambda p: _accel._rust.str_table_arm(view, p)),
        ("ifield_chain",
         lambda p: disasm._ifield_chain(insns, p, total),
         lambda p: _accel._rust.ifield_chain(view, p, total)),
        ("word_push_diff",
         lambda p: disasm._word_push_diff(insns, p),
         lambda p: _accel._rust.word_push_diff(view, p)),
        ("ptr_table_field_arm",
         lambda p: disasm.ptr_table_field_arm(insns, p),
         lambda p: _accel._rust.ptr_table_field_arm(view, p)),
        ("str_chain_arm",
         lambda p: disasm.str_chain_arm(insns, p),
         lambda p: _accel._rust.str_chain_arm(view, p)),
        ("call_with_args",
         lambda p: disasm.call_with_args(insns, p, starts, ret),
         lambda p: _accel._rust.call_with_args(view, ctx, p)),
        ("ifield_scaled",
         lambda p: disasm._ifield_scaled(insns, p, total),
         lambda p: _accel._rust.ifield_scaled(view, p, total)),
        ("ptr_table_push_arm",
         lambda p: disasm.ptr_table_push_arm(insns, p),
         lambda p: _accel._rust.ptr_table_push_arm(view, p)),
        ("word_push_arg",
         lambda p: disasm.word_push_arg(insns, p),
         lambda p: _accel._rust.word_push_arg(view, p)),
        ("str_table_eq_cmp",
         lambda p: disasm.str_table_eq_cmp(insns, p, helpers),
         lambda p: _accel._rust.str_table_eq_cmp(view, ctx, p)),
        ("scaled_word_field",
         lambda p: disasm.scaled_word_field(insns, p),
         lambda p: _accel._rust.scaled_word_field(view, p)),
        ("str_operand_arm",
         lambda p: disasm.str_operand_arm(insns, p),
         lambda p: _accel._rust.str_operand_arm(view, p)),
        ("str_expr_append",
         lambda p: disasm.str_expr_append(insns, p, helpers),
         lambda p: _accel._rust.str_expr_append(view, ctx, p)),
        ("str_expr_tail",
         lambda p: disasm.str_expr_tail(insns, p, helpers),
         lambda p: _accel._rust.str_expr_tail(view, ctx, p)),
        ("lea_str_assign",
         lambda p: disasm.lea_str_assign(insns, p, helpers),
         lambda p: _accel._rust.lea_str_assign(view, ctx, p)),
        ("str_expr_def",
         lambda p: disasm.str_expr_def(insns, p, helpers),
         lambda p: _accel._rust.str_expr_def(view, ctx, p)),
        ("str_chain_arg_call",
         lambda p: disasm.str_chain_arg_call(insns, p, starts, ret,
                                             helpers, None, cross),
         lambda p: _accel._rust.str_chain_arg_call(view, ctx, p)),
        ("str_mixed_arg_call",
         lambda p: disasm.str_mixed_arg_call(insns, p, starts, ret,
                                             helpers, None, cross),
         lambda p: _accel._rust.str_mixed_arg_call(view, ctx, p)),
        ("str_num_call",
         lambda p: disasm.str_num_call(insns, p, helpers),
         lambda p: _accel._rust.str_num_call(view, ctx, p)),
    ]
    for tag, pyfn, rsfn in cases:
        bench(tag, pyfn, rsfn, batch)
