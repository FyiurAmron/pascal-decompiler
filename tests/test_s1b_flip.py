"""Ledger: the S1 bridge matches `_span_shapes` span for span.

Runs the Python driver and the Rust subsystem bridge over the
same captured corpus spans (both soft modes) and requires
identical verdicts (shapes or None), identical found maps in
identical key order, and identical ctx sink mutations.
"""
import copy

import pytest

from test_s1b_rows import captured_spans
from tpdecomp import _accel
from tpdecomp import unit_reconstruct as U

NEEDS_S1B_FLIP = pytest.mark.skipif(
    _accel._rust is None or not hasattr(_accel._rust, "span_shapes"),
    reason="S1 bridge not built")


def _same_shapes(rust_shapes, py_shapes, where):
    assert (rust_shapes is None) == (py_shapes is None), where
    if py_shapes is None:
        return
    assert rust_shapes == py_shapes, "shapes differ at %s" % where
    for sink in ("flats", "conds", "elses", "ors", "repeats",
                 "gotos", "fors", "cases"):
        assert list(getattr(rust_shapes, sink)) == \
            list(getattr(py_shapes, sink)), \
            "%s order differs at %s" % (sink, where)
    assert rust_shapes.order == py_shapes.order, \
        "order differs at %s" % where
    assert rust_shapes.pool == py_shapes.pool, \
        "pool differs at %s" % where


def _same_ctx(rust_ctx, py_ctx, where):
    assert rust_ctx.frame_ws == py_ctx.frame_ws, \
        "frame_ws at %s" % where
    assert rust_ctx.param_temps == py_ctx.param_temps, \
        "param_temps at %s" % where
    assert list(rust_ctx.param_temps.items()) == \
        list(py_ctx.param_temps.items()), \
        "param_temps order at %s" % where
    assert rust_ctx.chain_temps == py_ctx.chain_temps, \
        "chain_temps at %s" % where
    assert rust_ctx.vrelax == py_ctx.vrelax, "vrelax at %s" % where
    assert rust_ctx.vsink == py_ctx.vsink, "vsink at %s" % where
    assert rust_ctx.i_minus == py_ctx.i_minus, \
        "i_minus at %s" % where
    assert rust_ctx.allow_for == py_ctx.allow_for, \
        "allow_for at %s" % where


@NEEDS_S1B_FLIP
def test_span_shapes_ledger():
    checked = 0
    for pos, (insns, ctx, _soft) in enumerate(captured_spans()):
        for soft in (False, True):
            py_ctx = copy.deepcopy(ctx)
            rs_ctx = copy.deepcopy(ctx)
            py_shapes = U._span_shapes(list(insns), py_ctx, soft)
            try:
                rs_shapes = _accel._rust.span_shapes(
                    list(insns), rs_ctx, soft)
            except NameError:
                # A latent upstream NameError (bool_call_if
                # crossing, upcase byte cell) aborts the span
                # on both sides alike; the lockstep pins cover
                # the verdict, the ledger only the fallout.
                try:
                    U._span_shapes(list(insns), copy.deepcopy(ctx),
                                   soft)
                except NameError:
                    checked += 1
                    continue
                raise
            where = "span %d soft=%s" % (pos, soft)
            _same_shapes(rs_shapes, py_shapes, where)
            _same_ctx(rs_ctx, py_ctx, where)
            checked += 1
    assert checked > 100
