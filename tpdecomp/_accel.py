"""Native accelerator routing (see docs/rust-porting-todo.md).

Each function here twins one pure Python helper: when the Rust
extension imports and TPDECOMP_RUST is not "0", calls go to
Rust; otherwise they fall back to the Python originals. New
ports add one twin here plus its differential test. The Python
fallback imports stay lazy so this module never joins an
import cycle no matter who loads it first. Twins route into
the pipeline only after a microbench proves the body beats
FFI (sub-microsecond bodies stay Python - see word_const).

Span probes (M1 on) mirror `(insns, pos)` matchers: the caller
opens a `span_context` around a span's analysis (one SpanView
build per span, plus the context maps once), and each routed
call probes the view. Any mismatch (stale context, foreign
maps, conversion failure, Rust panic) falls back to Python,
so output stays byte-identical no matter what; differential
tests call the Rust probes directly to keep the twins honest.
"""
import contextlib
import contextvars
import os

try:
    from tpdecomp import tpdecomp_rs as _rust
except ImportError:
    _rust = None

# Span probes exist only in M1+ builds; a stale .so keeps every
# span-routed call on the Python path instead of crashing.
_HAVE_M1 = _rust is not None and hasattr(_rust, "adv_chain")

# Probe/fallback census, off unless TPDECOMP_ACCEL_STATS=1.
_STATS = os.environ.get("TPDECOMP_ACCEL_STATS") == "1"
_counts = {}


def _note(kind, name):
    if _STATS:
        key = (kind, name)
        _counts[key] = _counts.get(key, 0) + 1


_py_disasm = None


def _py():
    global _py_disasm
    if _py_disasm is None:
        from . import disasm as _py_disasm
    return _py_disasm


def _enabled():
    return _rust is not None and os.environ.get("TPDECOMP_RUST", "1") != "0"


_HAVE_S1 = _rust is not None and hasattr(_rust, "span_shapes")


def try_span_shapes(insns, ctx, soft_abort=False):
    """(routed, shapes) for one span body through the S1 slice.

    The whole span subsystem crosses FFI once: the Rust side
    runs the row table, the tail, and the retry, mutating the
    live ctx sinks in place. (False, None) when the extension
    is missing or Rust is disabled; otherwise the Rust
    verdict (shapes or None), with no Python fallback.
    """
    if not _HAVE_S1 or os.environ.get("TPDECOMP_RUST", "1") == "0":
        return False, None
    return True, _rust.span_shapes(insns, ctx, soft_abort)


_HAVE_S6 = _rust is not None and hasattr(_rust, "disassemble")


def try_disassemble(code, base, relocs):
    """(routed, insns|None) for one buffer through the S6 slice.

    The Rust side runs the Capstone sweep (iter API, detail
    off except the rare fallback) and returns live Insns.
    (False, None) when the extension is missing, stale, or
    Rust is disabled; otherwise the Rust list, with no
    Python fallback.
    """
    if not _HAVE_S6 or os.environ.get("TPDECOMP_RUST", "1") == "0":
        return False, None
    return True, _rust.disassemble(code, base, relocs)


_HAVE_S2 = _rust is not None and hasattr(_rust, "sweep_bundle")


def try_sweep_bundle(insns, helpers, starts, callee_rets, paragraph,
                     scope, cross_bytes=None):
    """(routed, 9-tuple) for one span's sweeps through the S2 slice.

    All 9 instruction sweeps cross FFI once, in SWEEPS order
    (val, chars, caps, files, untyped, bufs triple, arrays,
    callarg, string_op). (False, None) when the extension
    is missing or Rust is disabled; otherwise the Rust
    results, with no Python fallback.
    """
    if not _HAVE_S2 or os.environ.get("TPDECOMP_RUST", "1") == "0":
        return False, None
    return True, _rust.sweep_bundle(
        insns, helpers, starts, callee_rets, paragraph, scope,
        cross_bytes)


_HAVE_S3 = _rust is not None and hasattr(_rust, "unit_caller_shapes")


def try_unit_caller_shapes(paragraph, bodies, ret_of, far_of,
                           streams, unit_rets, pre_rets,
                           helper_pops, system_seg):
    """(routed, caller map) for one unit through the S3 slice.

    Caller push totals plus parsed push shapes cross FFI
    once per unit. (False, None) when the extension is
    missing or Rust is disabled; otherwise the Rust map,
    with no Python fallback.
    """
    if not _HAVE_S3 or os.environ.get("TPDECOMP_RUST", "1") == "0":
        return False, None
    return True, _rust.unit_caller_shapes(
        paragraph, bodies, ret_of, far_of, streams, unit_rets,
        pre_rets, helper_pops, system_seg)


_HAVE_S4 = _rust is not None and hasattr(_rust, "split_bundle")


def try_split_bundle(items, block_extra, stmt_cap, consts,
                     has_progress):
    """(routed, (ops, outcome, notes)) for one line list.

    The splitter fixpoint crosses FFI once; Python applies
    the op tape with the existing constructors. (False,
    None) when the extension is missing or Rust is
    disabled; otherwise the Rust tape, with no fallback.
    """
    if not _HAVE_S4 or os.environ.get("TPDECOMP_RUST", "1") == "0":
        return False, None
    return True, _rust.split_bundle(
        items, block_extra, stmt_cap, consts, has_progress)


_HAVE_S5 = _rust is not None and hasattr(_rust, "var_bundle")


def try_var_bundle(code, kind_code, data_size, helpers, conservative,
                   scalar_bytes, scalar_run_max):
    """(routed, items-or-None) for one var census through S5.

    The whole census crosses FFI once per entry. (False,
    None) when the extension is missing or Rust is
    disabled; otherwise the Rust items, with no fallback.
    """
    if not _HAVE_S5 or os.environ.get("TPDECOMP_RUST", "1") == "0":
        return False, None
    return True, _rust.var_bundle(
        code, kind_code, data_size, helpers, conservative,
        scalar_bytes, scalar_run_max)


_span_var = contextvars.ContextVar("tpdecomp_span", default=None)


class _SpanScope:
    """One span's Rust mirror plus the map identities it was built from."""

    __slots__ = ("insns_id", "count", "view", "ctx", "helpers_id",
                 "starts_id", "ret_id", "cross_id", "helpers_empty",
                 "starts_empty", "ret_empty", "cross_empty")

    def __init__(self, insns_id, count, view, ctx, helpers_id,
                 starts_id, ret_id, cross_id, helpers_empty,
                 starts_empty, ret_empty, cross_empty):
        self.insns_id = insns_id
        self.count = count
        self.view = view
        self.ctx = ctx
        self.helpers_id = helpers_id
        self.starts_id = starts_id
        self.ret_id = ret_id
        self.cross_id = cross_id
        self.helpers_empty = helpers_empty
        self.starts_empty = starts_empty
        self.ret_empty = ret_empty
        self.cross_empty = cross_empty


def _map_ok(passed, rid, rempty):
    """A probe map matches its scope: identical object, or both empty.

    Empty maps are behaviorally identical (matchers only .get/test
    membership, never iterate - audited), so `helpers or {}` style
    fresh empties still probe. Anything else falls back.
    """
    if passed is None:
        return rempty
    if not isinstance(passed, (dict, set, frozenset)):
        return False
    if len(passed) == 0:
        return rempty
    return id(passed) == rid


@contextlib.contextmanager
def span_context(insns, helpers=None, span_starts=None, ret_bytes=None,
                 cross_bytes=None):
    """Mirror one span (plus context maps) for routed probes.

    Nests safely (contextvar tokens); a failed build shadows any
    outer scope with None so probes fall back instead of probing
    a foreign view.
    """
    scope = None
    if _HAVE_M1 and _enabled():
        try:
            rows = [(i.addr, i.raw, i.mnemonic, i.op_str, i.reloc,
                     i.branch_target, i.far_call, i.id) for i in insns]
            view = _rust.SpanView(rows, id(insns))
            helpers = {} if helpers is None else helpers
            span_starts = set() if span_starts is None else span_starts
            ret_bytes = {} if ret_bytes is None else ret_bytes
            if cross_bytes is None:
                cross_id = None
            else:
                cross_id = id(cross_bytes)
            ctx = _rust.ProbeCtx(helpers, span_starts, ret_bytes,
                                 id(helpers), id(span_starts),
                                 id(ret_bytes), cross_bytes, cross_id)
            scope = _SpanScope(id(insns), len(insns), view, ctx,
                               id(helpers), id(span_starts),
                               id(ret_bytes), cross_id,
                               len(helpers) == 0,
                               len(span_starts) == 0,
                               len(ret_bytes) == 0,
                               cross_bytes is None
                               or len(cross_bytes) == 0)
        except Exception:
            scope = None
    token = _span_var.set(scope)
    try:
        yield scope
    finally:
        _span_var.reset(token)


def _route(name, insns, maps, rs_call, py_call):
    """Probe Rust when the scope matches, else run Python.

    `maps` holds (passed, recorded id, recorded empty) per context
    map the twin reads. A Rust-side failure (panic, conversion
    error, stale .so entry) falls back to Python: bytes stay
    right, the wall gate notices.
    """
    scope = _span_var.get()
    if _HAVE_M1 and scope is not None and scope.insns_id == id(insns) \
            and scope.count == len(insns) \
            and all(_map_ok(p, i, e) for p, i, e in maps):
        try:
            out = rs_call(scope.view, scope.ctx)
        except Exception:
            _note("fallback", name)
            return py_call()
        _note("probe", name)
        return out
    _note("fallback", name)
    return py_call()


def word_const_assign(ins):
    """Twinned `disasm.word_const_assign` (see its docstring).

    Unrouted on purpose: the microbench shows ~1.5us per
    Rust call vs ~0.23us pure Python, so routing would be
    a regression. Kept as the porting pattern, the
    toolchain canary, and the differential-test template;
    production routing starts with M1's batched matchers.
    """
    if _enabled():
        return _rust.word_const_at(ins.reloc, ins.id, ins.raw)
    return _py().word_const_assign(ins)


def _adv_chain(insns, pos, bytelen):
    """Twinned `disasm._adv_chain` (see its docstring)."""
    return _route("_adv_chain", insns, (),
                  lambda view, ctx: _rust.adv_chain(view, pos, bytelen),
                  lambda: _py()._adv_chain(insns, pos, bytelen))


def _ifield_adjust(insns, pos, total):
    """Twinned `disasm._ifield_adjust` (see its docstring)."""
    return _route("_ifield_adjust", insns, (),
                  lambda view, ctx: _rust.probe_ifield_adjust(view, pos, total),
                  lambda: _py()._ifield_adjust(insns, pos, total))


def _ifield_consumer(insns, pos, total):
    """Twinned `disasm._ifield_consumer` (see its docstring)."""
    return _route("_ifield_consumer", insns, (),
                  lambda view, ctx: _rust.probe_ifield_consumer(view, pos, total),
                  lambda: _py()._ifield_consumer(insns, pos, total))


def _ifield_outer_mul(insns, pos, total):
    """Twinned `disasm._ifield_outer_mul` (see its docstring)."""
    return _route("_ifield_outer_mul", insns, (),
                  lambda view, ctx: _rust.probe_ifield_outer_mul(view, pos, total),
                  lambda: _py()._ifield_outer_mul(insns, pos, total))


def _index_di_load(ins):
    """Twinned `disasm._index_di_load`; single-insn, never routed.

    The Rust twin serves nested calls only; external sites keep
    calling the Python original (a per-call mirror build would
    cost more than the body).
    """
    return _py()._index_di_load(ins)


def _ifield_shifts(insns, pos, total):
    """Twinned `disasm._ifield_shifts` (see its docstring)."""
    return _route("_ifield_shifts", insns, (),
                  lambda view, ctx: _rust.probe_ifield_shifts(view, pos, total),
                  lambda: _py()._ifield_shifts(insns, pos, total))


def _word_push_cell(insns, index):
    """Twinned `disasm._word_push_cell` (see its docstring)."""
    return _route("_word_push_cell", insns, (),
                  lambda view, ctx: _rust.word_push_cell(view, index),
                  lambda: _py()._word_push_cell(insns, index))


def lea_str_arm(insns, index):
    """Twinned `disasm.lea_str_arm` (see its docstring)."""
    return _route("lea_str_arm", insns, (),
                  lambda view, ctx: _rust.probe_lea_str_arm(view, index),
                  lambda: _py().lea_str_arm(insns, index))


def text_file_arm(insns, index):
    """Twinned `disasm.text_file_arm` (see its docstring)."""
    return _route("text_file_arm", insns, (),
                  lambda view, ctx: _rust.probe_text_file_arm(view, index),
                  lambda: _py().text_file_arm(insns, index))


def _word_push_adjust(insns, pos):
    """Twinned `disasm._word_push_adjust` (see its docstring)."""
    return _route("_word_push_adjust", insns, (),
                  lambda view, ctx: _rust.word_push_adjust(view, pos),
                  lambda: _py()._word_push_adjust(insns, pos))


def _index_counter_load(ins):
    """Twinned `disasm._index_counter_load`; single-insn, never routed.

    The Rust twin serves nested calls only; external sites keep
    calling the Python original (a per-call mirror build would
    cost more than the body).
    """
    return _py()._index_counter_load(ins)


def _indexed_length_arg(insns, index):
    """Twinned `disasm._indexed_length_arg` (see its docstring)."""
    return _route("_indexed_length_arg", insns, (),
                  lambda view, ctx: _rust.indexed_length_arg(view, index),
                  lambda: _py()._indexed_length_arg(insns, index))


def frame_array_arm(insns, index):
    """Twinned `disasm.frame_array_arm` (see its docstring)."""
    return _route("frame_array_arm", insns, (),
                  lambda view, ctx: _rust.frame_array_arm(view, index),
                  lambda: _py().frame_array_arm(insns, index))


def str_char_operand(insns, index):
    """Twinned `disasm.str_char_operand` (see its docstring)."""
    return _route("str_char_operand", insns, (),
                  lambda view, ctx: _rust.str_char_operand(view, index),
                  lambda: _py().str_char_operand(insns, index))


def ptr_table_arm(insns, index):
    """Twinned `disasm.ptr_table_arm` (see its docstring)."""
    return _route("ptr_table_arm", insns, (),
                  lambda view, ctx: _rust.ptr_table_arm(view, index),
                  lambda: _py().ptr_table_arm(insns, index))


def str_table_arm(insns, index):
    """Twinned `disasm.str_table_arm` (see its docstring)."""
    return _route("str_table_arm", insns, (),
                  lambda view, ctx: _rust.str_table_arm(view, index),
                  lambda: _py().str_table_arm(insns, index))


def _ifield_chain(insns, index, total):
    """Twinned `disasm._ifield_chain` (see its docstring)."""
    return _route("_ifield_chain", insns, (),
                  lambda view, ctx: _rust.ifield_chain(view, index, total),
                  lambda: _py()._ifield_chain(insns, index, total))


def _word_push_diff(insns, pos):
    """Twinned `disasm._word_push_diff` (see its docstring)."""
    return _route("_word_push_diff", insns, (),
                  lambda view, ctx: _rust.word_push_diff(view, pos),
                  lambda: _py()._word_push_diff(insns, pos))


def ptr_table_field_arm(insns, index):
    """Twinned `disasm.ptr_table_field_arm` (see its docstring)."""
    return _route("ptr_table_field_arm", insns, (),
                  lambda view, ctx: _rust.ptr_table_field_arm(view, index),
                  lambda: _py().ptr_table_field_arm(insns, index))


def str_chain_arm(insns, index):
    """Twinned `disasm.str_chain_arm` (see its docstring)."""
    return _route("str_chain_arm", insns, (),
                  lambda view, ctx: _rust.str_chain_arm(view, index),
                  lambda: _py().str_chain_arm(insns, index))


def _ifield_scaled(insns, index, total):
    """Twinned `disasm._ifield_scaled` (see its docstring)."""
    return _route("_ifield_scaled", insns, (),
                  lambda view, ctx: _rust.ifield_scaled(view, index, total),
                  lambda: _py()._ifield_scaled(insns, index, total))


def ptr_table_push_arm(insns, index):
    """Twinned `disasm.ptr_table_push_arm` (see its docstring)."""
    return _route("ptr_table_push_arm", insns, (),
                  lambda view, ctx: _rust.ptr_table_push_arm(view, index),
                  lambda: _py().ptr_table_push_arm(insns, index))


def word_push_arg(insns, index):
    """Twinned `disasm.word_push_arg` (see its docstring)."""
    return _route("word_push_arg", insns, (),
                  lambda view, ctx: _rust.word_push_arg(view, index),
                  lambda: _py().word_push_arg(insns, index))


def str_table_eq_cmp(insns, index, helpers):
    """Twinned `disasm.str_table_eq_cmp` (see its docstring)."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((helpers, scope.helpers_id, scope.helpers_empty),)
    return _route("str_table_eq_cmp", insns, maps,
                  lambda view, ctx: _rust.str_table_eq_cmp(view, ctx, index),
                  lambda: _py().str_table_eq_cmp(insns, index, helpers))


def scaled_word_field(insns, index):
    """Twinned `disasm.scaled_word_field` (see its docstring)."""
    return _route("scaled_word_field", insns, (),
                  lambda view, ctx: _rust.scaled_word_field(view, index),
                  lambda: _py().scaled_word_field(insns, index))


def str_operand_arm(insns, index):
    """Twinned `disasm.str_operand_arm` (see its docstring)."""
    return _route("str_operand_arm", insns, (),
                  lambda view, ctx: _rust.str_operand_arm(view, index),
                  lambda: _py().str_operand_arm(insns, index))


def str_expr_append(insns, index, helpers):
    """Twinned `disasm.str_expr_append` (see its docstring). Unrouted: the wall
    gate measured per-call routing net-negative; the twin stays
    tested for nested and future batch/vertical consumers."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((helpers, scope.helpers_id, scope.helpers_empty),)
    return _route("str_expr_append", insns, maps,
                  lambda view, ctx: _rust.str_expr_append(view, ctx, index),
                  lambda: _py().str_expr_append(insns, index, helpers))


def str_expr_tail(insns, index, helpers):
    """Twinned `disasm.str_expr_tail` (see its docstring). Unrouted: the wall
    gate measured per-call routing net-negative; the twin stays
    tested for nested and future batch/vertical consumers."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((helpers, scope.helpers_id, scope.helpers_empty),)
    return _route("str_expr_tail", insns, maps,
                  lambda view, ctx: _rust.str_expr_tail(view, ctx, index),
                  lambda: _py().str_expr_tail(insns, index, helpers))


def lea_str_assign(insns, index, helpers):
    """Twinned `disasm.lea_str_assign` (see its docstring). Unrouted: the wall
    gate measured per-call routing net-negative; the twin stays
    tested for nested and future batch/vertical consumers."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((helpers, scope.helpers_id, scope.helpers_empty),)
    return _route("lea_str_assign", insns, maps,
                  lambda view, ctx: _rust.lea_str_assign(view, ctx, index),
                  lambda: _py().lea_str_assign(insns, index, helpers))


def str_expr_def(insns, index, helpers):
    """Twinned `disasm.str_expr_def` (see its docstring)."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((helpers, scope.helpers_id, scope.helpers_empty),)
    return _route("str_expr_def", insns, maps,
                  lambda view, ctx: _rust.str_expr_def(view, ctx, index),
                  lambda: _py().str_expr_def(insns, index, helpers))


def _call_maps(scope, span_starts, ret_bytes, helpers, cross_bytes):
    """Map-identity triples for the call matchers' four maps."""
    return ((span_starts, scope.starts_id, scope.starts_empty),
            (ret_bytes, scope.ret_id, scope.ret_empty),
            (helpers, scope.helpers_id, scope.helpers_empty),
            (cross_bytes, scope.cross_id, scope.cross_empty))


def str_chain_arg_call(insns, index, span_starts, ret_bytes, helpers,
                       paragraph=None, cross_bytes=None):
    """Twinned `disasm.str_chain_arg_call` (see its docstring)."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = _call_maps(scope, span_starts, ret_bytes, helpers,
                          cross_bytes)
    return _route("str_chain_arg_call", insns, maps,
                  lambda view, ctx: _rust.str_chain_arg_call(
                      view, ctx, index, paragraph),
                  lambda: _py().str_chain_arg_call(
                      insns, index, span_starts, ret_bytes, helpers,
                      paragraph, cross_bytes))


def str_mixed_arg_call(insns, index, span_starts, ret_bytes, helpers,
                       paragraph=None, cross_bytes=None):
    """Twinned `disasm.str_mixed_arg_call` (see its docstring). Unrouted: the wall
    gate measured per-call routing net-negative; the twin stays
    tested for nested and future batch/vertical consumers."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = _call_maps(scope, span_starts, ret_bytes, helpers,
                          cross_bytes)
    return _route("str_mixed_arg_call", insns, maps,
                  lambda view, ctx: _rust.str_mixed_arg_call(
                      view, ctx, index, paragraph),
                  lambda: _py().str_mixed_arg_call(
                      insns, index, span_starts, ret_bytes, helpers,
                      paragraph, cross_bytes))


def str_num_call(insns, index, helpers):
    """Twinned `disasm.str_num_call` (see its docstring). Unrouted: the wall
    gate measured per-call routing net-negative; the twin stays
    tested for nested and future batch/vertical consumers."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((helpers, scope.helpers_id, scope.helpers_empty),)
    return _route("str_num_call", insns, maps,
                  lambda view, ctx: _rust.str_num_call(view, ctx, index),
                  lambda: _py().str_num_call(insns, index, helpers))


def call_with_args(insns, index, span_starts, ret_bytes, paragraph=None,
                   shapes_only=False, cross_bytes=None, pushed_bias=0):
    """Twinned `disasm.call_with_args` (see its docstring). Unrouted: the wall
    gate measured per-call routing net-negative; the twin stays
    tested for nested and future batch/vertical consumers."""
    scope = _span_var.get()
    if scope is None:
        maps = ()
    else:
        maps = ((span_starts, scope.starts_id, scope.starts_empty),
                (ret_bytes, scope.ret_id, scope.ret_empty),
                (cross_bytes, scope.cross_id, scope.cross_empty))
    return _route("call_with_args", insns, maps,
                  lambda view, ctx: _rust.call_with_args(
                      view, ctx, index, paragraph, shapes_only,
                      pushed_bias),
                  lambda: _py().call_with_args(
                      insns, index, span_starts, ret_bytes, paragraph,
                      shapes_only, cross_bytes, pushed_bias))
