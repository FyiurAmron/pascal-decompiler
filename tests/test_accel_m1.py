"""Differential tests for the M1 string/arm matcher twins.

Each twin must agree with its Python original on every input:
targeted hit/miss/edge batteries plus sweeps over real
instruction windows from all three game binaries. Tests call
the Rust probes directly (an `_accel` shim would mask twin
bugs behind its fallback); a few path tests pin the shim
routing itself. Any raise on either side fails: twins must be
total over swept inputs, exactly like the originals.
"""
import pytest

pytestmark = pytest.mark.xdist_group("m1")

from tpdecomp import _accel
from tpdecomp import disasm
from tpdecomp.disasm import Insn, disassemble
from tpdecomp.mz import parse_mz

NEEDS_RUST = pytest.mark.skipif(
    not _accel._HAVE_M1, reason="M1 span probes not built")

GAMES = ("corpus/BOMBKI/BOMBKI.EXE", "corpus/OTCHLAN.EXE",
         "corpus/DIGIWARR.EXE")

_images = {}


def image_of(path):
    """Decoded instructions of a game image, cached per session."""
    if path not in _images:
        with open(path, "rb") as handle:
            data = handle.read()
        _images[path] = disassemble(bytes(parse_mz(data).image), 0,
                                    set())
    return _images[path]


def view_of(insns):
    """A SpanView over `insns` (direct probe path)."""
    rows = [(i.addr, i.raw, i.mnemonic, i.op_str, i.reloc,
             i.branch_target, i.far_call, i.id) for i in insns]
    return _accel._rust.SpanView(rows, id(insns))


def ctx_of(helpers=None, span_starts=None, ret_bytes=None,
           cross_bytes=None):
    """A ProbeCtx from plain Python maps (direct probe path)."""
    helpers = {} if helpers is None else helpers
    span_starts = set() if span_starts is None else span_starts
    ret_bytes = {} if ret_bytes is None else ret_bytes
    cross_id = None if cross_bytes is None else id(cross_bytes)
    return _accel._rust.ProbeCtx(helpers, span_starts, ret_bytes,
                                 id(helpers), id(span_starts),
                                 id(ret_bytes), cross_bytes, cross_id)


def harvest(insns):
    """Realistic ctx keys: every branch target, far target, seg."""
    starts = set()
    cross = {}
    seg = None
    for i in insns:
        if i.branch_target is not None:
            starts.add(i.branch_target)
        if i.far_call is not None:
            s, off = i.far_call
            starts.add(off)
            cross[(s << 16) | off] = 2
            seg = s if seg is None else seg
    return starts, cross, seg


def positions(n):
    """Sampled sweep positions: dense head plus a stride."""
    head = list(range(min(n, 1000)))
    return head + list(range(1000, n, 13))


def same_shape(a, b):
    """Recursive type-plus-value equality (flags True-vs-1 etc)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, tuple):
        return len(a) == len(b) and all(
            same_shape(x, y) for x, y in zip(a, b))
    if isinstance(a, list):
        return len(a) == len(b) and all(
            same_shape(x, y) for x, y in zip(a, b))
    return a == b


def outcome(fn, *args):
    try:
        return ("ok", fn(*args))
    except Exception as err:  # noqa: BLE001 - differential pin
        return ("raise", type(err).__name__)


def check(pyfn, rsfn, calls, tag):
    """Every call agrees (values and raise-freeness)."""
    for args in calls:
        want_kind, want = outcome(pyfn, *args)
        got_kind, got = outcome(rsfn, *args)
        assert want_kind == "ok", "%s py raised %s at %r" % (
            tag, want, args[-1] if args else args)
        assert got_kind == "ok", "%s rs raised %s at %r" % (
            tag, got, args[-1] if args else args)
        assert same_shape(want, got), "%s differs at %r: %r != %r" % (
            tag, args[-1] if args else args, want, got)


def ins(raw, mnemonic="mov", reloc=False, op_str="", addr=0,
        branch_target=None, far_call=None):
    return Insn(addr=addr, raw=bytes(raw), mnemonic=mnemonic,
                op_str=op_str, reloc=reloc,
                branch_target=branch_target, far_call=far_call)


# ---- B1: L0 leaves ----

@NEEDS_RUST
def test_adv_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = []
        for pos in positions(len(insns)):
            exact = sum(len(insns[k].raw)
                        for k in range(pos, min(pos + 3, len(insns))))
            # Only fast-terminating variants here (a bytelen past
            # the window scans to the end of the image); the rest
            # ride the tiny edge lists below.
            for bytelen in (0, 1, exact):
                calls.append((pos, bytelen))
        check(lambda p, b: disasm._adv_chain(insns, p, b),
              lambda p, b: _accel._rust.adv_chain(view, p, b),
              calls, "adv_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_adv_chain_edges():
    tiny = [ins(b"\x90"), ins(b"\x90\x90"), ins(b"\x40")]
    view = view_of(tiny)
    calls = []
    for pos in (-2, -1, 0, 1, 2, 3, 4):
        for bytelen in (0, 1, 2, 3, 4, 5, 7, 10 ** 9):
            calls.append((pos, bytelen))
    check(lambda p, b: disasm._adv_chain(tiny, p, b),
          lambda p, b: _accel._rust.adv_chain(view, p, b),
          calls, "adv_chain edges")
    empty = []
    assert disasm._adv_chain(empty, 0, 0) == 0
    assert _accel._rust.adv_chain(view_of(empty), 0, 0) == 0


@NEEDS_RUST
def test_ifield_adjust_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_adjust(insns, p, t),
              lambda p, t: _accel._rust.probe_ifield_adjust(view, p, t),
              calls, "ifield_adjust")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ifield_adjust_edges():
    tiny = [ins(b"\x2d\x34\x12"), ins(b"\x05\x01\x00"),
            ins(b"\x2d\x34"), ins(b"\x90")]
    view = view_of(tiny)
    calls = []
    for pos in (-1, 0, 1, 2, 3, 4):
        for total in (0, 1, 2, 4):
            calls.append((pos, total))
    check(lambda p, t: disasm._ifield_adjust(tiny, p, t),
          lambda p, t: _accel._rust.probe_ifield_adjust(view, p, t),
          calls, "ifield_adjust edges")


@NEEDS_RUST
def test_ifield_consumer_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_consumer(insns, p, t),
              lambda p, t: _accel._rust.probe_ifield_consumer(view, p, t),
              calls, "ifield_consumer")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ifield_consumer_edges():
    tiny = [ins(b"\x8b\x85\x10\x00"), ins(b"\x8b\x45\xf0"),
            ins(b"\x8a\x85\x10\x00"), ins(b"\x8a\x45\xf0"),
            ins(b"\x8b\x85\x10"), ins(b"\x8b\x85", mnemonic="add"),
            ins(b"\x8b\x85\x10\x00", reloc=True)]
    view = view_of(tiny)
    calls = [(pos, len(tiny)) for pos in range(-1, len(tiny) + 1)]
    calls += [(0, 0), (2, 2)]
    check(lambda p, t: disasm._ifield_consumer(tiny, p, t),
          lambda p, t: _accel._rust.probe_ifield_consumer(view, p, t),
          calls, "ifield_consumer edges")


@NEEDS_RUST
def test_ifield_outer_mul_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_outer_mul(insns, p, t),
              lambda p, t: _accel._rust.probe_ifield_outer_mul(view, p, t),
              calls, "ifield_outer_mul")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ifield_outer_mul_edges():
    hit = [ins(b"\xb8\x06\x00"), ins(b"\xf7\xa5\x10\x00"),
           ins(b"\x8b\xf8")]
    zero = [ins(b"\xb8\x00\x00"), ins(b"\xf7\x65\x10"),
            ins(b"\x8b\xf8")]
    view = view_of(hit + zero)
    calls = [(0, 6), (3, 6), (0, 2), (4, 6)]
    check(lambda p, t: disasm._ifield_outer_mul(hit + zero, p, t),
          lambda p, t: _accel._rust.probe_ifield_outer_mul(view, p, t),
          calls, "ifield_outer_mul edges")
    # Crash-equivalence (unreachable: internal callers pass pos >= 0):
    # Python unpacks an empty slice, Rust panics on it - loud both.
    with pytest.raises(ValueError):
        disasm._ifield_outer_mul(hit + zero, -1, 6)
    with pytest.raises(BaseException):
        _accel._rust.probe_ifield_outer_mul(view, -1, 6)


@NEEDS_RUST
def test_index_di_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._index_di_load(insns[p]),
              lambda p: _accel._rust.index_di_load_at(view, p),
              calls, "index_di_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_index_di_load_edges():
    tiny = [ins(b"\x8b\x3e\x34\x12"), ins(b"\x8b\xbe\xf0\xff"),
            ins(b"\x8b\xbe\x10\x00"), ins(b"\x8b\xbe\x00\x00"),
            ins(b"\x8b\x7e\xf0"), ins(b"\x8b\x7e\x10"),
            ins(b"\x8b\x7e\x00"), ins(b"\x8b\x3e\x34"),
            ins(b"\x8b\x3e\x34\x12", mnemonic="add"),
            ins(b"\x8b\x3e\x34\x12", reloc=True)]
    view = view_of(tiny)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm._index_di_load(tiny[p]),
          lambda p: _accel._rust.index_di_load_at(view, p),
          calls, "index_di_load edges")


@NEEDS_RUST
def test_ifield_shifts_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_shifts(insns, p, t),
              lambda p, t: _accel._rust.probe_ifield_shifts(view, p, t),
              calls, "ifield_shifts")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ifield_shifts_edges():
    f3 = [ins(b"\x8b\xf7"), ins(b"\xd1\xe7"), ins(b"\x01\xf7")]
    f3b = [ins(b"\x8b\xf7"), ins(b"\xd1\xe7"), ins(b"\x03\xf7")]
    run = [ins(b"\xd1\xe7")] * 5 + [ins(b"\x90")]
    tiny = f3 + f3b + run
    view = view_of(tiny)
    calls = [(pos, len(tiny)) for pos in range(len(tiny))]
    calls += [(0, 2), (6, 7)]
    check(lambda p, t: disasm._ifield_shifts(tiny, p, t),
          lambda p, t: _accel._rust.probe_ifield_shifts(view, p, t),
          calls, "ifield_shifts edges")


@NEEDS_RUST
def test_word_push_cell_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._word_push_cell(insns, p),
              lambda p: _accel._rust.word_push_cell(view, p),
              calls, "word_push_cell")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_word_push_cell_edges():
    tiny = [ins(b"\x8a\x46\xf0"), ins(b"\x8a\x86\x00\xf0"),
            ins(b"\x8b\x46\xf0"), ins(b"\x8b\x86\x00\xf0"),
            ins(b"\x8a\x46\x10"), ins(b"\xa0\x34\x12"),
            ins(b"\xa1\x34\x12"), ins(b"\xa0\x34"),
            ins(b"\x8a\x46\xf0", mnemonic="add"),
            ins(b"\x8a\x46\xf0", reloc=True)]
    view = view_of(tiny)
    calls = [(pos,) for pos in list(range(-1, len(tiny) + 1))]
    check(lambda p: disasm._word_push_cell(tiny, p),
          lambda p: _accel._rust.word_push_cell(view, p),
          calls, "word_push_cell edges")


@NEEDS_RUST
def test_lea_str_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.lea_str_arm(insns, p),
              lambda p: _accel._rust.probe_lea_str_arm(view, p),
              calls, "lea_str_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_lea_str_arm_edges():
    hit = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    hit4 = [ins(b"\x8d\xbe\x00\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    nonneg = [ins(b"\x8d\x7e\x10", mnemonic="lea"),
              ins(b"\x16", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    sireg = [ins(b"\x8d\x76\xf0", mnemonic="lea"),
             ins(b"\x16", mnemonic="push"),
             ins(b"\x57", mnemonic="push")]
    tiny = hit + hit4 + nonneg + sireg + [ins(b"\x90")]
    view = view_of(tiny)
    assert disasm.lea_str_arm(tiny, 0) == (16, 5)
    assert disasm.lea_str_arm(tiny, 3) == (4096, 6)
    calls = [(pos,) for pos in range(0, len(tiny) + 1)]
    check(lambda p: disasm.lea_str_arm(tiny, p),
          lambda p: _accel._rust.probe_lea_str_arm(view, p),
          calls, "lea_str_arm edges")
    # Crash-equivalence (unreachable: callers pass pos >= 0).
    with pytest.raises(ValueError):
        disasm.lea_str_arm(tiny, -1)
    with pytest.raises(BaseException):
        _accel._rust.probe_lea_str_arm(view, -1)


@NEEDS_RUST
def test_text_file_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.text_file_arm(insns, p),
              lambda p: _accel._rust.probe_text_file_arm(view, p),
              calls, "text_file_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_text_file_arm_edges():
    mov = [ins(b"\xbf\x34\x12"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lea = [ins(b"\x8d\xbe\x00\xf0", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    nonneg = [ins(b"\x8d\x7e\x10", mnemonic="lea"),
              ins(b"\x16", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    tiny = mov + lea + nonneg + [ins(b"\x90")]
    view = view_of(tiny)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm.text_file_arm(tiny, p),
          lambda p: _accel._rust.probe_text_file_arm(view, p),
          calls, "text_file_arm edges")


@NEEDS_RUST
def test_word_push_adjust_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._word_push_adjust(insns, p),
              lambda p: _accel._rust.word_push_adjust(view, p),
              calls, "word_push_adjust")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_word_push_adjust_edges():
    tiny = [ins(b"\x05\x03\x00"), ins(b"\x40"), ins(b"\x40"),
            ins(b"\x48"), ins(b"\x90"),
            ins(b"\x2d\x02\x00"), ins(b"\x48"),
            ins(b"\x05\x03", ), ins(b"\x40", reloc=True)]
    view = view_of(tiny)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm._word_push_adjust(tiny, p),
          lambda p: _accel._rust.word_push_adjust(view, p),
          calls, "word_push_adjust edges")


@NEEDS_RUST
def test_index_counter_load_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._index_counter_load(insns[p]),
              lambda p: _accel._rust.index_counter_load_at(view, p),
              calls, "index_counter_load")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_index_counter_load_edges():
    tiny = [ins(b"\xa1\x34\x12"), ins(b"\xa0\x34\x12"),
            ins(b"\x8b\x86\x00\xf0"), ins(b"\x8b\x86\x10\x00"),
            ins(b"\x8b\x86\x00\x00"), ins(b"\x8b\x46\xf0"),
            ins(b"\x8b\x46\x10"), ins(b"\x8a\x86\x00\xf0"),
            ins(b"\x8a\x86\x10\x00"), ins(b"\x8a\x46\xf0"),
            ins(b"\x8a\x46\x10"), ins(b"\x8a\x46\x00"),
            ins(b"\xa1\x34\x12", mnemonic="add"),
            ins(b"\xa1\x34\x12", reloc=True)]
    view = view_of(tiny)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm._index_counter_load(tiny[p]),
          lambda p: _accel._rust.index_counter_load_at(view, p),
          calls, "index_counter_load edges")


@NEEDS_RUST
def test_indexed_length_arg_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._indexed_length_arg(insns, p),
              lambda p: _accel._rust.indexed_length_arg(view, p),
              calls, "indexed_length_arg")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_indexed_length_arg_edges():
    byte_hit = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\xba\x05\x00"), ins(b"\xf7\xe2"),
                ins(b"\x8b\xf8"), ins(b"\x8a\x83\x00\xf0"),
                ins(b"\x30\xe4"), ins(b"\x50", mnemonic="push")]
    word_hit = [ins(b"\x8b\x46\xfa"),
                ins(b"\xb9\x06\x00"), ins(b"\xf7\xe1"),
                ins(b"\x8b\xf8"), ins(b"\x8a\x83\x00\xf0"),
                ins(b"\x30\xe4"), ins(b"\x50", mnemonic="push")]
    tiny = byte_hit + word_hit
    view = view_of(tiny)
    assert disasm._indexed_length_arg(tiny, 0) == (
        "adj", ("farray", (4096, 5, ("local", 4)), 0, "byte"), 19, 8)
    assert disasm._indexed_length_arg(tiny, 8) == (
        "adj", ("farray", (4096, 6, ("local", 6)), 0, "byte"), 17, 7)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm._indexed_length_arg(tiny, p),
          lambda p: _accel._rust.indexed_length_arg(view, p),
          calls, "indexed_length_arg edges")
    # Miss shapers: stride < 3, folded <= 0, wrong mul, reloc.
    bad_stride = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x02\x00"),
                  ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                  ins(b"\x8a\x83\x00\xf0"), ins(b"\x30\xe4"),
                  ins(b"\x50", mnemonic="push")]
    bad_fold = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x05\x00"),
                ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                ins(b"\x8a\x83\x05\x00"), ins(b"\x30\xe4"),
                ins(b"\x50", mnemonic="push")]
    bad_mul = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x05\x00"),
               ins(b"\xf7\xe1"), ins(b"\x8b\xf8"),
               ins(b"\x8a\x83\x00\xf0"), ins(b"\x30\xe4"),
               ins(b"\x50", mnemonic="push")]
    bad_reloc = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x05\x00", reloc=True),
                 ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                 ins(b"\x8a\x83\x00\xf0"), ins(b"\x30\xe4"),
                 ins(b"\x50", mnemonic="push")]
    for bad in (bad_stride, bad_fold, bad_mul, bad_reloc):
        assert disasm._indexed_length_arg(bad, 0) is None
        assert _accel._rust.indexed_length_arg(view_of(bad), 0) is None


@NEEDS_RUST
def test_frame_array_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.frame_array_arm(insns, p),
              lambda p: _accel._rust.frame_array_arm(view, p),
              calls, "frame_array_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_frame_array_arm_edges():
    word_hit = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x06\x00"),
                ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                ins(b"\x8d\xbb\x00\xf0", mnemonic="lea")]
    byte_hit = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\xb9\x06\x00"), ins(b"\xf7\xe1"),
                ins(b"\x8b\xf8"),
                ins(b"\x8d\xbb\x00\xf0", mnemonic="lea")]
    tiny = word_hit + byte_hit
    view = view_of(tiny)
    assert disasm.frame_array_arm(tiny, 0) == (4096, 6, ("local", 6), 5)
    assert disasm.frame_array_arm(tiny, 5) == (4096, 6, ("local", 4), 6)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm.frame_array_arm(tiny, p),
          lambda p: _accel._rust.frame_array_arm(view, p),
          calls, "frame_array_arm edges")
    bad_stride = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x02\x00"),
                  ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                  ins(b"\x8d\xbb\x00\xf0", mnemonic="lea")]
    bad_fold = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x06\x00"),
                ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                ins(b"\x8d\xbb\x00\x00", mnemonic="lea")]
    bad_lea = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x06\x00"),
               ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
               ins(b"\x8d\xb8\x00\xf0", mnemonic="lea")]
    bad_widen = [ins(b"\x8a\x46\xfc"), ins(b"\x90"),
                 ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
                 ins(b"\x8b\xf8"),
                 ins(b"\x8d\xbb\x00\xf0", mnemonic="lea")]
    for bad in (bad_stride, bad_fold, bad_lea, bad_widen):
        assert disasm.frame_array_arm(bad, 0) is None
        assert _accel._rust.frame_array_arm(view_of(bad), 0) is None


@NEEDS_RUST
def test_str_char_operand_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_char_operand(insns, p),
              lambda p: _accel._rust.str_char_operand(view, p),
              calls, "str_char_operand")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_str_char_operand_edges():
    di_hit = [ins(b"\x8b\x7e\xfc"), ins(b"\x8a\x83\x00\xf0"),
              ins(b"\x50", mnemonic="push")]
    di_wide = [ins(b"\x8b\xbe\x00\xf0"), ins(b"\x8a\x83\x00\xf0"),
               ins(b"\x30\xe4"), ins(b"\x50", mnemonic="push")]
    cs8_hit = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
               ins(b"\x8b\xf8"), ins(b"\x8a\x83\x00\xf0"),
               ins(b"\x50", mnemonic="push")]
    local_hit = [ins(b"\x8a\x46\xfc"), ins(b"\x50", mnemonic="push")]
    local_wide = [ins(b"\x8a\x86\x00\xf0"), ins(b"\x30\xe4"),
                  ins(b"\x50", mnemonic="push")]
    global_hit = [ins(b"\xa0\x34\x12"), ins(b"\x50", mnemonic="push")]
    tiny = di_hit + di_wide + cs8_hit + local_hit + local_wide + global_hit
    view = view_of(tiny)
    assert disasm.str_char_operand(tiny, 0) == (("indexed", 4096, 4), 3)
    assert disasm.str_char_operand(tiny, 3) == (("indexed", 4096, 4096), 4)
    assert disasm.str_char_operand(tiny, 7) == (("indexed", 4096, 4), 5)
    assert disasm.str_char_operand(tiny, 12) == (("local", 4, 0), 2)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm.str_char_operand(tiny, p),
          lambda p: _accel._rust.str_char_operand(view, p),
          calls, "str_char_operand edges")
    nonneg = [ins(b"\x8a\x46\x10"), ins(b"\x50", mnemonic="push")]
    bad_modrm = [ins(b"\x8a\x06\x34\x12"), ins(b"\x50", mnemonic="push")]
    no_push = [ins(b"\xa0\x34\x12"), ins(b"\x90")]
    bad_second = [ins(b"\x8b\x7e\xfc"), ins(b"\x90"),
                  ins(b"\x50", mnemonic="push")]
    for bad in (nonneg, bad_modrm, no_push, bad_second):
        assert disasm.str_char_operand(bad, 0) is None
        assert _accel._rust.str_char_operand(view_of(bad), 0) is None


@NEEDS_RUST
def test_ptr_table_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_table_arm(insns, p),
              lambda p: _accel._rust.ptr_table_arm(view, p),
              calls, "ptr_table_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ptr_table_arm_edges():
    hit4 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"), ins(b"\xd1\xe7"),
            ins(b"\xc4\xbd\x34\x12", mnemonic="les")]
    hit8 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"), ins(b"\xd1\xe7"),
            ins(b"\xc4\x7d\x34", mnemonic="les")]
    byte_hit = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\x8b\xf8"), ins(b"\xd1\xe7"), ins(b"\xd1\xe7"),
                ins(b"\xc4\xbd\x34\x12", mnemonic="les")]
    tiny = hit4 + hit8 + byte_hit
    view = view_of(tiny)
    assert disasm.ptr_table_arm(tiny, 0) == (
        ("ptable", "local", 6, 0, 4, 0x1234), 4)
    assert disasm.ptr_table_arm(tiny, 4) == (
        ("ptable", "local", 6, 0, 4, 0x34), 4)
    assert disasm.ptr_table_arm(tiny, 8) == (
        ("ptable", "local", 4, 0, 4, 0x1234), 6)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm.ptr_table_arm(tiny, p),
          lambda p: _accel._rust.ptr_table_arm(view, p),
          calls, "ptr_table_arm edges")
    # The factor-3 form always declines (factor must be 4); so do
    # factors 2 and 8 and the shiftless shape.
    f3 = [ins(b"\x8b\x46\xfa"), ins(b"\x8b\xf7"), ins(b"\xd1\xe7"),
          ins(b"\x01\xf7"), ins(b"\xc4\xbd\x34\x12", mnemonic="les")]
    f2 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
          ins(b"\xc4\xbd\x34\x12", mnemonic="les")]
    f8 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"), ins(b"\xd1\xe7"),
          ins(b"\xd1\xe7"), ins(b"\xc4\xbd\x34\x12", mnemonic="les")]
    noshift = [ins(b"\x8b\x46\xfa"),
               ins(b"\xc4\xbd\x34\x12", mnemonic="les")]
    for bad in (f3, f2, f8, noshift):
        assert disasm.ptr_table_arm(bad, 0) is None
        assert _accel._rust.ptr_table_arm(view_of(bad), 0) is None


@NEEDS_RUST
def test_str_table_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_table_arm(insns, p),
              lambda p: _accel._rust.str_table_arm(view, p),
              calls, "str_table_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_str_table_arm_edges():
    w2 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
          ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
          ins(b"\x57", mnemonic="push")]
    w3 = [ins(b"\x8b\x46\xfa"), ins(b"\x8b\xf7"), ins(b"\xd1\xe7"),
          ins(b"\x01\xf7"), ins(b"\x81\xc7\x34\x12"),
          ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    bshift = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
              ins(b"\x8b\xf8"), ins(b"\xd1\xe7"), ins(b"\xd1\xe7"),
              ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    imm = [ins(b"\xb8\x06\x00"), ins(b"\xf7\xa6\x00\xf0"),
           ins(b"\x8b\xf8"), ins(b"\x81\xc7\x34\x12"),
           ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    immg = [ins(b"\xb8\x06\x00"), ins(b"\xf7\x26\x34\x12"),
            ins(b"\x8b\xf8"), ins(b"\x81\xc7\x34\x12"),
            ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    mulw = [ins(b"\x8b\x46\xfa"), ins(b"\x2d\x02\x00"),
            ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
            ins(b"\x8b\xf8"), ins(b"\x81\xc7\x34\x12"),
            ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    mulb = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
            ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
            ins(b"\x8b\xf8"), ins(b"\x81\xc7\x34\x12"),
            ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    tiny = w2 + w3 + bshift + imm + immg + mulw + mulb
    view = view_of(tiny)
    assert disasm.str_table_arm(tiny, 0) == (
        ("table", "local", 6, 0, 2, 0x1234), 5)
    assert disasm.str_table_arm(tiny, 5) == (
        ("table", "local", 6, 0, 3, 0x1234), 7)
    assert disasm.str_table_arm(tiny, 12) == (
        ("table", "local", 4, 0, 4, 0x1234), 8)
    assert disasm.str_table_arm(tiny, 20) == (
        ("table", "local", 4096, 0, 6, 0x1234), 6)
    assert disasm.str_table_arm(tiny, 26) == (
        ("table", "global", 0x1234, 0, 6, 0x1234), 6)
    assert disasm.str_table_arm(tiny, 32) == (
        ("table", "local", 6, -2, 6, 0x1234), 8)
    assert disasm.str_table_arm(tiny, 40) == (
        ("table", "local", 4, 0, 6, 0x1234), 8)
    calls = [(pos,) for pos in range(len(tiny))]
    check(lambda p: disasm.str_table_arm(tiny, p),
          lambda p: _accel._rust.str_table_arm(view, p),
          calls, "str_table_arm edges")
    imm0 = [ins(b"\xb8\x00\x00"), ins(b"\xf7\xa6\x00\xf0"),
            ins(b"\x8b\xf8"), ins(b"\x81\xc7\x34\x12"),
            ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    bad_push = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
                ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
                ins(b"\x90")]
    no_widen = [ins(b"\x8a\x46\xfc"), ins(b"\x90"),
                ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
                ins(b"\x8b\xf8"), ins(b"\x81\xc7\x34\x12"),
                ins(b"\x1e", mnemonic="push"), ins(b"\x57", mnemonic="push")]
    for bad in (imm0, bad_push, no_widen):
        assert disasm.str_table_arm(bad, 0) is None
        assert _accel._rust.str_table_arm(view_of(bad), 0) is None


@NEEDS_RUST
def test_ifield_chain_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_chain(insns, p, t),
              lambda p, t: _accel._rust.ifield_chain(view, p, t),
              calls, "ifield_chain")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ifield_chain_edges():
    di_shift = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
                ins(b"\xd1\xe7")]
    di_f3 = [ins(b"\x8b\x7e\xfc"), ins(b"\x8b\xf7"),
             ins(b"\xd1\xe7"), ins(b"\x01\xf7")]
    cnt_mul = [ins(b"\x8b\x46\xfa"), ins(b"\x2d\x02\x00"),
               ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
               ins(b"\x8b\xf8")]
    cnt_shift = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                 ins(b"\x8b\xf8"), ins(b"\xd1\xe7")]
    di_noshift = [ins(b"\x8b\x7e\xfc"), ins(b"\x90")]
    tiny = di_shift + di_f3 + cnt_mul + cnt_shift + di_noshift
    view = view_of(tiny)
    total = len(tiny)
    assert disasm._ifield_chain(tiny, 0, total) == (
        ("counter", "local", 4, 0), 4, 3)
    assert disasm._ifield_chain(tiny, 3, total) == (
        ("counter", "local", 4, 0), 3, 7)
    assert disasm._ifield_chain(tiny, 7, total) == (
        ("counter", "local", 6, -2), 6, 12)
    assert disasm._ifield_chain(tiny, 12, total) == (
        ("counter", "local", 4, 0), 2, 16)
    assert disasm._ifield_chain(tiny, 16, total) is None
    calls = [(pos, total) for pos in range(-1, len(tiny))]
    calls += [(0, 0), (0, 2), (7, 9)]
    check(lambda p, t: disasm._ifield_chain(tiny, p, t),
          lambda p, t: _accel._rust.ifield_chain(view, p, t),
          calls, "ifield_chain edges")
    # Crash-equivalence: the head index is unguarded by
    # caller contract (all callers pass index < len, else the
    # pipeline itself would crash); loud on both sides.
    with pytest.raises(IndexError):
        disasm._ifield_chain(tiny, len(tiny), total)
    with pytest.raises(BaseException):
        _accel._rust.ifield_chain(view, len(tiny), total)


@NEEDS_RUST
def test_word_push_diff_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm._word_push_diff(insns, p),
              lambda p: _accel._rust.word_push_diff(view, p),
              calls, "word_push_diff")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_word_push_diff_edges():
    word_hit = [ins(b"\x8b\x46\xfa"), ins(b"\x05\x03\x00"),
                ins(b"\x40"), ins(b"\x90")]
    byte_hit = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\x90")]
    tiny = word_hit + byte_hit
    view = view_of(tiny)
    assert disasm._word_push_diff(tiny, 0) == (
        ("local", 6, "word", 3, 1), 3)
    assert disasm._word_push_diff(tiny, 4) == (
        ("local", 4, "byte", 0, 0), 6)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm._word_push_diff(tiny, p),
          lambda p: _accel._rust.word_push_diff(view, p),
          calls, "word_push_diff edges")
    no_widen = [ins(b"\x8a\x46\xfc"), ins(b"\x90")]
    assert disasm._word_push_diff(no_widen, 0) is None
    assert _accel._rust.word_push_diff(view_of(no_widen), 0) is None


@NEEDS_RUST
def test_ptr_table_field_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_table_field_arm(insns, p),
              lambda p: _accel._rust.ptr_table_field_arm(view, p),
              calls, "ptr_table_field_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ptr_table_field_arm_edges():
    add4 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
            ins(b"\xd1\xe7"),
            ins(b"\xc4\xbd\x34\x12", mnemonic="les"),
            ins(b"\x81\xc7\x10\x00", mnemonic="add")]
    add3 = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
            ins(b"\xd1\xe7"),
            ins(b"\xc4\xbd\x34\x12", mnemonic="les"),
            ins(b"\x83\xc7\x10", mnemonic="add")]
    no_add = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
              ins(b"\xd1\xe7"),
              ins(b"\xc4\xbd\x34\x12", mnemonic="les"),
              ins(b"\x90")]
    tiny = add4 + add3 + no_add
    view = view_of(tiny)
    assert disasm.ptr_table_field_arm(tiny, 0) == (
        ("ptable", "local", 6, 0, 4, 0x1234), 16, 5)
    assert disasm.ptr_table_field_arm(tiny, 5) == (
        ("ptable", "local", 6, 0, 4, 0x1234), 16, 5)
    assert disasm.ptr_table_field_arm(tiny, 10) == (
        ("ptable", "local", 6, 0, 4, 0x1234), 0, 4)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm.ptr_table_field_arm(tiny, p),
          lambda p: _accel._rust.ptr_table_field_arm(view, p),
          calls, "ptr_table_field_arm edges")


@NEEDS_RUST
def test_str_chain_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_chain_arm(insns, p),
              lambda p: _accel._rust.str_chain_arm(view, p),
              calls, "str_chain_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_str_chain_arm_edges():
    lit = [ins(b"\xbf\x34\x12"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    mov = [ins(b"\xbf\x34\x12"), ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lea = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    ptr = [ins(b"\xc4\x7e\x04", mnemonic="les"),
           ins(b"\x06", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    tiny = lit + mov + lea + ptr
    view = view_of(tiny)
    assert disasm.str_chain_arm(tiny, 0) == ("lit", 0x1234, 5)
    assert disasm.str_chain_arm(tiny, 3) == ("mov", 0x1234, 5)
    assert disasm.str_chain_arm(tiny, 6) == ("lea", 16, 5)
    assert disasm.str_chain_arm(tiny, 9) == ("ptr", 4, 5)
    calls = [(pos,) for pos in range(0, len(tiny) + 1)]
    check(lambda p: disasm.str_chain_arm(tiny, p),
          lambda p: _accel._rust.str_chain_arm(view, p),
          calls, "str_chain_arm edges")
    # Crash-equivalence (unreachable: callers pass pos >= 0).
    with pytest.raises(ValueError):
        disasm.str_chain_arm(tiny, -1)
    with pytest.raises(BaseException):
        _accel._rust.str_chain_arm(view, -1)
    neg = [ins(b"\xc4\x7e\x00", mnemonic="les"),
           ins(b"\x06", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    assert disasm.str_chain_arm(neg, 0) is None
    assert _accel._rust.str_chain_arm(view_of(neg), 0) is None


@NEEDS_RUST
def test_call_with_args_sweep():
    variants = ("empty", "full", "lcall", "shapes", "bias")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts, cross, seg = harvest(insns)
        ret = {t: 2 for t in starts}
        ctxs = {
            "empty": (ctx_of(), set(), {}, None, None, False, 0),
            "full": (ctx_of(span_starts=starts, ret_bytes=ret),
                     starts, ret, None, None, False, 0),
            "lcall": (ctx_of(span_starts=starts, ret_bytes=ret,
                             cross_bytes=cross),
                      starts, ret, cross, seg, False, 0),
            "shapes": (ctx_of(span_starts=starts, ret_bytes=ret,
                              cross_bytes=cross),
                       starts, ret, cross, 0xDEAD, True, 0),
            "bias": (ctx_of(span_starts=starts, ret_bytes=ret),
                     starts, ret, None, None, False, 2),
        }
        for name in variants:
            ctx, starts, ret, cross, para, shapes, bias = ctxs[name]
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.call_with_args(
                      insns, p, starts, ret, para, shapes, cross, bias),
                  lambda p: _accel._rust.call_with_args(
                      view, ctx, p, para, shapes, bias),
                  calls, "call_with_args %s" % name)
            checked += len(calls)
    assert checked > 50000


@NEEDS_RUST
def test_call_with_args_edges():
    call = ins(b"\xe8\x00\x10", mnemonic="call", branch_target=0x100)
    starts = {0x100}
    run = []
    # word arg + near call
    run += [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"), call]
    # far arg + near call
    run += [ins(b"\xbf\x42\x01"),
            ins(b"\x1e", mnemonic="push", op_str="ds"),
            ins(b"\x57", mnemonic="push", op_str="di"), call]
    # table arg + near call
    run += [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
            ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"), call]
    # frame arg + near call
    run += [ins(b"\x8b\x46\xfa"), ins(b"\xba\x06\x00"),
            ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
            ins(b"\x8d\xbb\x00\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push"), call]
    # long arg + near call
    run += [ins(b"\xb8\x01\x00", op_str="ax, 0x1"),
            ins(b"\x99"), ins(b"\x52", mnemonic="push"),
            ins(b"\x50", mnemonic="push"), call]
    # push-mem word arg + near call
    run += [ins(b"\xff\x36\x34\x12", mnemonic="push"), call]
    # push cs synthesis + near call
    run += [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
            ins(b"\x0e", mnemonic="push"), call]
    view = view_of(run)
    assert disasm.call_with_args(run, 0, starts, {0x100: 2}) == (
        0x100, [("word", 1, 0)], 7)
    assert disasm.call_with_args(run, 3, starts, {0x100: 4}) == (
        0x100, [("far", 2, 3)], 8)
    assert disasm.call_with_args(run, 7, starts, {0x100: 4}) == (
        0x100, [("table", 2, 7)], 14)
    assert disasm.call_with_args(run, 13, starts, {0x100: 4}) == (
        0x100, [("frame", 2, 13)], 19)
    assert disasm.call_with_args(run, 21, starts, {0x100: 4}) == (
        0x100, [("long", 2, 21)], 9)
    assert disasm.call_with_args(run, 26, starts, {0x100: 2}) == (
        0x100, [("word", 1, 26)], 7)
    assert disasm.call_with_args(run, 28, starts, {0x100: 2}) == (
        0x100, [("word", 1, 28)], 8)
    for pos in (0, 3, 7, 13, 21, 26, 28):
        want = {0: 2, 3: 4, 7: 4, 13: 4, 21: 4, 26: 2, 28: 2}[pos]
        py = disasm.call_with_args(run, pos, starts, {0x100: want})
        rs = _accel._rust.call_with_args(
            view, ctx_of(span_starts=starts,
                         ret_bytes={0x100: want}), pos)
        assert same_shape(py, rs), (pos, py, rs)
    # Bias-only hit: a bare call with empty args rides the bias.
    bare = [call]
    assert disasm.call_with_args(bare, 0, starts, {0x100: 2},
                                 None, False, None, 2) == (0x100, [], 3)
    assert _accel._rust.call_with_args(
        view_of(bare), ctx_of(span_starts=starts,
                              ret_bytes={0x100: 2}), 0,
        None, False, 2) == (0x100, [], 3)
    # Misses: ret mismatch, unknown target, no args, gap.
    assert disasm.call_with_args(run, 0, starts, {0x100: 4}) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 4}), 0) is None
    assert disasm.call_with_args(run, 0, {0x999}, {0x100: 2}) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts={0x999}, ret_bytes={0x100: 2}),
        0) is None
    assert disasm.call_with_args(bare, 0, starts, {0x100: 2}) is None
    assert _accel._rust.call_with_args(
        view_of(bare),
        ctx_of(span_starts=starts, ret_bytes={0x100: 2}), 0) is None
    gap = [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push"),
           ins(b"\x90"), call]
    assert disasm.call_with_args(gap, 0, starts, {0x100: 2}) is None
    assert _accel._rust.call_with_args(
        view_of(gap),
        ctx_of(span_starts=starts, ret_bytes={0x100: 2}), 0) is None


@NEEDS_RUST
def test_call_with_args_lcall():
    lcall = ins(b"\x9a\x00\x10\x00\x20", mnemonic="lcall",
                far_call=(0x2000, 0x100), reloc=True)
    word = [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push")]
    tiny = word + [lcall]
    view = view_of(tiny)
    starts = {0x100}
    rets = {0x100: 2}
    # Same-paragraph hit through paragraph + ret_bytes.
    py = disasm.call_with_args(tiny, 0, starts, rets, 0x2000)
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes=rets), 0, 0x2000)
    assert py == (0x100, [("word", 1, 0)], 9)
    assert same_shape(py, rs)
    # Cross-paragraph hit through cross_bytes (paragraph wrong).
    key = (0x2000 << 16) | 0x100
    py = disasm.call_with_args(tiny, 0, starts, rets, 0x9999,
                               False, {key: 2})
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes=rets,
                     cross_bytes={key: 2}), 0, 0x9999)
    assert py == (key, [("word", 1, 0)], 9)
    assert same_shape(py, rs)
    # Relocated lcall without paragraph or cross stays bytes.
    assert disasm.call_with_args(tiny, 0, starts, rets) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes=rets), 0) is None
    # An empty cross map is falsy at the reloc gate, like None.
    assert disasm.call_with_args(tiny, 0, starts, rets, None,
                                 False, {}) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes=rets,
                     cross_bytes={}), 0) is None
    # Unknown offset misses even with paragraph.
    assert disasm.call_with_args(tiny, 0, {0x999}, rets, 0x2000,
                                 False, {}) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts={0x999}, ret_bytes=rets,
                     cross_bytes={}), 0, 0x2000) is None


@NEEDS_RUST
def test_call_with_args_shapes():
    call = ins(b"\xe8\x00\x10", mnemonic="call", branch_target=0x100)
    starts = {0x100}
    # push imm (6a/68), push bp: shapes-only words.
    for raw in (b"\x6a\x02", b"\x68\x34\x12", b"\x55"):
        tiny = [ins(raw, mnemonic="push"), call]
        view = view_of(tiny)
        py = disasm.call_with_args(tiny, 0, starts, {0x100: 2},
                                   None, True)
        rs = _accel._rust.call_with_args(
            view, ctx_of(span_starts=starts, ret_bytes={0x100: 2}),
            0, None, True)
        assert same_shape(py, rs) and py is not None, raw
        assert disasm.call_with_args(tiny, 0, starts, {0x100: 2}) is None
        assert _accel._rust.call_with_args(
            view, ctx_of(span_starts=starts, ret_bytes={0x100: 2}),
            0) is None
    # add setup + far pushes: shapes-only far.
    tiny = [ins(b"\x01\xd8", mnemonic="add"),
            ins(b"\x1e", mnemonic="push", op_str="ds"),
            ins(b"\x57", mnemonic="push", op_str="di"), call]
    view = view_of(tiny)
    py = disasm.call_with_args(tiny, 0, starts, {0x100: 4}, None, True)
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 4}),
        0, None, True)
    assert py == (0x100, [("far", 2, 0)], 7)
    assert same_shape(py, rs)
    assert disasm.call_with_args(tiny, 0, starts, {0x100: 4}) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 4}),
        0) is None
    # Relocated setups count only with shapes_only.
    tiny = [ins(b"\xb8\x01\x00", reloc=True),
            ins(b"\x50", mnemonic="push"), call]
    view = view_of(tiny)
    assert disasm.call_with_args(tiny, 0, starts, {0x100: 2}) is None
    assert _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 2}),
        0) is None
    py = disasm.call_with_args(tiny, 0, starts, {0x100: 2}, None, True)
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 2}),
        0, None, True)
    assert py == (0x100, [("word", 1, 0)], 7)
    assert same_shape(py, rs)
    # Computed-far setup (static link shape).
    tiny = [ins(b"\x8b\x5e\x04", mnemonic="mov", op_str="bx, ax"),
            ins(b"\x81\xc3\x10\x00", mnemonic="add",
                op_str="bx, 0x10"),
            ins(b"\x1e", mnemonic="push", op_str="ds"),
            ins(b"\x53", mnemonic="push", op_str="bx"), call]
    view = view_of(tiny)
    py = disasm.call_with_args(tiny, 0, starts, {0x100: 4}, None, True)
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 4}),
        0, None, True)
    assert py == (0x100, [("far", 2, 0)], 12)
    assert same_shape(py, rs)
    # Folded-word 6-seq and record-far 8-seq (shapes-only).
    tiny = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
            ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
            ins(b"\x8b\xf8"),
            ins(b"\xff\xb5\x00\xf0", mnemonic="push"), call]
    view = view_of(tiny)
    py = disasm.call_with_args(tiny, 0, starts, {0x100: 2}, None, True)
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 2}),
        0, None, True)
    assert py == (0x100, [("word", 1, 0)], 19)
    assert same_shape(py, rs)
    tiny = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
            ins(b"\xba\x06\x00"), ins(b"\xf7\xe2"),
            ins(b"\x8b\xf8"),
            ins(b"\x81\xc7\x34\x12", mnemonic="add"),
            ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push"), call]
    view = view_of(tiny)
    py = disasm.call_with_args(tiny, 0, starts, {0x100: 4}, None, True)
    rs = _accel._rust.call_with_args(
        view, ctx_of(span_starts=starts, ret_bytes={0x100: 4}),
        0, None, True)
    assert py == (0x100, [("far", 2, 0)], 21)
    assert same_shape(py, rs)


@NEEDS_RUST
def test_ifield_scaled_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        total = len(insns)
        calls = [(pos, total) for pos in positions(len(insns))]
        check(lambda p, t: disasm._ifield_scaled(insns, p, t),
              lambda p, t: _accel._rust.ifield_scaled(view, p, t),
              calls, "ifield_scaled")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ifield_scaled_edges():
    chain = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
             ins(b"\x90")]
    outer = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
             ins(b"\xb8\x06\x00"), ins(b"\xf7\xa5\x10\x00"),
             ins(b"\x8b\xf8")]
    imm_local = [ins(b"\xb8\x06\x00"), ins(b"\xf7\xa6\x00\xf0"),
                 ins(b"\x8b\xf8")]
    imm_global = [ins(b"\xb8\x06\x00"), ins(b"\xf7\x26\x34\x12"),
                  ins(b"\x8b\xf8")]
    imm_param = [ins(b"\xb8\x06\x00"), ins(b"\xf7\x66\x10"),
                 ins(b"\x8b\xf8")]
    tiny = chain + outer + imm_local + imm_global + imm_param
    view = view_of(tiny)
    total = len(tiny)
    assert disasm._ifield_scaled(tiny, 0, total) == (
        (("counter", "local", 4, 0), 2), 2)
    assert disasm._ifield_scaled(tiny, 3, total) == (
        (("ifield", ("counter", "local", 4, 0), 2, 16, 2), 6), 8)
    assert disasm._ifield_scaled(tiny, 8, total) == (
        (("counter", "local", 4096, 0), 6), 11)
    assert disasm._ifield_scaled(tiny, 11, total) == (
        (("counter", "global", 0x1234, 0), 6), 14)
    assert disasm._ifield_scaled(tiny, 14, total) == (
        (("counter", "param", 16, 0), 6), 17)
    calls = [(pos, total) for pos in range(0, len(tiny))]
    calls += [(0, 0), (3, 5)]
    check(lambda p, t: disasm._ifield_scaled(tiny, p, t),
          lambda p, t: _accel._rust.ifield_scaled(view, p, t),
          calls, "ifield_scaled edges")
    with pytest.raises(IndexError):
        disasm._ifield_scaled(tiny, len(tiny), total)
    with pytest.raises(BaseException):
        _accel._rust.ifield_scaled(view, len(tiny), total)
    disp0 = [ins(b"\xb8\x06\x00"), ins(b"\xf7\x66\x00"),
             ins(b"\x8b\xf8")]
    factor0 = [ins(b"\xb8\x00\x00"), ins(b"\xf7\xa6\x00\xf0"),
               ins(b"\x8b\xf8")]
    for bad in (disp0, factor0):
        assert disasm._ifield_scaled(bad, 0, 3) is None
        assert _accel._rust.ifield_scaled(view_of(bad), 0, 3) is None


@NEEDS_RUST
def test_ptr_table_push_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.ptr_table_push_arm(insns, p),
              lambda p: _accel._rust.ptr_table_push_arm(view, p),
              calls, "ptr_table_push_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_ptr_table_push_arm_edges():
    hit = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
           ins(b"\xd1\xe7"),
           ins(b"\xc4\xbd\x34\x12", mnemonic="les"),
           ins(b"\x81\xc7\x10\x00", mnemonic="add"),
           ins(b"\x06", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    view = view_of(hit)
    assert disasm.ptr_table_push_arm(hit, 0) == (
        ("ptable", "local", 6, 0, 4, 0x1234), 16, 7)
    calls = [(pos,) for pos in range(-1, len(hit) + 1)]
    check(lambda p: disasm.ptr_table_push_arm(hit, p),
          lambda p: _accel._rust.ptr_table_push_arm(view, p),
          calls, "ptr_table_push_arm edges")
    no_push = hit[:-1]
    assert disasm.ptr_table_push_arm(no_push, 0) is None
    assert _accel._rust.ptr_table_push_arm(view_of(no_push), 0) is None


@NEEDS_RUST
def test_word_push_arg_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.word_push_arg(insns, p),
              lambda p: _accel._rust.word_push_arg(view, p),
              calls, "word_push_arg")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_word_push_arg_edges():
    imm = [ins(b"\xb8\x05\x00"), ins(b"\x50", mnemonic="push")]
    local4 = [ins(b"\xff\xb6\x00\xf0", mnemonic="push")]
    local3 = [ins(b"\xff\x76\xf0", mnemonic="push")]
    movg = [ins(b"\xff\x36\x34\x12", mnemonic="push")]
    mova1 = [ins(b"\xa1\x34\x12"), ins(b"\x50", mnemonic="push")]
    tiny = imm + local4 + local3 + movg + mova1
    view = view_of(tiny)
    assert disasm.word_push_arg(tiny, 0) == ("imm", 5, 4, 2)
    assert disasm.word_push_arg(tiny, 2) == ("local", 4096, 4, 1)
    assert disasm.word_push_arg(tiny, 3) == ("local", 16, 3, 1)
    assert disasm.word_push_arg(tiny, 4) == ("mov", 0x1234, 4, 1)
    assert disasm.word_push_arg(tiny, 5) == ("mov", 0x1234, 6, 2)
    calls = [(pos,) for pos in range(-1, len(tiny) + 1)]
    check(lambda p: disasm.word_push_arg(tiny, p),
          lambda p: _accel._rust.word_push_arg(view, p),
          calls, "word_push_arg edges")
    # Push-mnemonic resolves here: no fallthrough to cell paths.
    noprefix = [ins(b"\x50", mnemonic="push"),
                ins(b"\x8b\x46\xfa"),
                ins(b"\x50", mnemonic="push")]
    assert disasm.word_push_arg(noprefix, 0) is None
    assert _accel._rust.word_push_arg(view_of(noprefix), 0) is None
    nonneg = [ins(b"\xff\xb6\x10\x00", mnemonic="push")]
    assert disasm.word_push_arg(nonneg, 0) is None
    assert _accel._rust.word_push_arg(view_of(nonneg), 0) is None
    # Cell + adjustment shapes.
    adj = [ins(b"\x8b\x46\xfa"), ins(b"\x05\x03\x00"),
           ins(b"\x50", mnemonic="push")]
    adj2 = [ins(b"\x8b\x46\xfa"), ins(b"\x2d\x02\x00"),
            ins(b"\x40"), ins(b"\x50", mnemonic="push")]
    plain = [ins(b"\x8b\x46\xfa"), ins(b"\x50", mnemonic="push")]
    assert disasm.word_push_arg(adj, 0) == (
        "adj", ("local", 6, 3, "word"), 7, 3)
    assert disasm.word_push_arg(adj2, 0) == (
        "adj2", ("local", 6, -2, 1, "word"), 8, 4)
    assert disasm.word_push_arg(plain, 0) == (
        "adj", ("local", 6, 0, "word"), 4, 2)
    for hit in (adj, adj2, plain):
        calls = [(pos,) for pos in range(len(hit))]
        check(lambda p, h=hit: disasm.word_push_arg(h, p),
              lambda p, v=view_of(hit): _accel._rust.word_push_arg(v, p),
              calls, "word_push_arg cell edges")
    # Two-cell differences.
    sub2 = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
            ins(b"\x8b\xd0"), ins(b"\x8b\x46\xf8"),
            ins(b"\x2b\xc2"), ins(b"\x50", mnemonic="push")]
    sub2a = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
             ins(b"\x8b\xd0"), ins(b"\x8b\x46\xf8"),
             ins(b"\x2b\xc2"), ins(b"\x40"),
             ins(b"\x50", mnemonic="push")]
    assert disasm.word_push_arg(sub2, 0) == (
        "sub2", (("adj", ("local", 8, 0, "word")), ("local", 4)),
        13, 6)
    assert disasm.word_push_arg(sub2a, 0) == (
        "sub2a", ((("adj", ("local", 8, 0, "word"))),
                  ("local", 4), 1), 14, 7)
    for hit in (sub2, sub2a):
        calls = [(pos,) for pos in range(len(hit))]
        check(lambda p, h=hit: disasm.word_push_arg(h, p),
              lambda p, v=view_of(hit): _accel._rust.word_push_arg(v, p),
              calls, "word_push_arg sub edges")
    # Indexed-length passthrough.
    lenarg = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x05\x00"),
              ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
              ins(b"\x8a\x83\x00\xf0"), ins(b"\x30\xe4"),
              ins(b"\x50", mnemonic="push")]
    assert disasm.word_push_arg(lenarg, 0) == (
        "adj", ("farray", (4096, 5, ("local", 6)), 0, "byte"), 17, 7)
    assert same_shape(
        disasm.word_push_arg(lenarg, 0),
        _accel._rust.word_push_arg(view_of(lenarg), 0))
    # Misses: byte cell without widening, post-sub imm/dec, reloc.
    no_widen = [ins(b"\x8a\x46\xfc"), ins(b"\x90"),
                ins(b"\x50", mnemonic="push")]
    post_imm = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\x8b\xd0"), ins(b"\x8b\x46\xf8"),
                ins(b"\x2b\xc2"), ins(b"\x05\x01\x00"),
                ins(b"\x50", mnemonic="push")]
    post_dec = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\x8b\xd0"), ins(b"\x8b\x46\xf8"),
                ins(b"\x2b\xc2"), ins(b"\x48"),
                ins(b"\x50", mnemonic="push")]
    reloc_first = [ins(b"\xb8\x05\x00", reloc=True),
                   ins(b"\x50", mnemonic="push")]
    for bad in (no_widen, post_imm, post_dec, reloc_first):
        assert disasm.word_push_arg(bad, 0) is None
        assert _accel._rust.word_push_arg(view_of(bad), 0) is None


@NEEDS_RUST
def test_str_table_eq_cmp_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "eq", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "eq": {o: HelperShape("str_eq", 8, False, "") for o in offs},
            "wrong": {o: HelperShape("str_insert", 10, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_table_eq_cmp(insns, p, maps),
                  lambda p: _accel._rust.str_table_eq_cmp(view, ctx, p),
                  calls, "str_table_eq_cmp %s" % name)
            checked += len(calls)
    assert checked > 30000


@NEEDS_RUST
def test_str_table_eq_cmp_edges():
    from tpdecomp.helpers import HelperShape
    table = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
             ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
             ins(b"\x57", mnemonic="push")]
    lit = [ins(b"\xbf\x44\x01"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200), reloc=True)
    jne = ins(b"\x75\x10", mnemonic="jne", branch_target=0x50)
    je = ins(b"\x74\x10", mnemonic="je", branch_target=0x50)
    helpers = {0x200: HelperShape("str_eq", 8, False, "")}
    hit = table + lit + [lcall, jne]
    hit_je = table + lit + [lcall, je]
    assert disasm.str_table_eq_cmp(hit, 0, helpers) == (
        ("table", "local", 6, 0, 2, 0x1234), 0x144, 0x50, 23, "=")
    assert disasm.str_table_eq_cmp(hit_je, 0, helpers) == (
        ("table", "local", 6, 0, 2, 0x1234), 0x144, 0x50, 23, "<>")
    for good in (hit, hit_je):
        calls = [(pos,) for pos in range(len(good))]
        check(lambda p, g=good: disasm.str_table_eq_cmp(g, p, helpers),
              lambda p, v=view_of(good): _accel._rust.str_table_eq_cmp(
                  v, ctx_of(helpers=helpers), p),
              calls, "str_table_eq_cmp edges")
    wrong = {0x200: HelperShape("str_insert", 10, False, "")}
    assert disasm.str_table_eq_cmp(hit, 0, wrong) is None
    assert _accel._rust.str_table_eq_cmp(
        view_of(hit), ctx_of(helpers=wrong), 0) is None
    assert disasm.str_table_eq_cmp(hit, 0, {}) is None
    assert _accel._rust.str_table_eq_cmp(
        view_of(hit), ctx_of(), 0) is None
    # Non-literal chain arm, relocated jump, len-3 jump, no target.
    mov_arm = table + [ins(b"\xbf\x44\x01"),
                       ins(b"\x1e", mnemonic="push"),
                       ins(b"\x57", mnemonic="push")] + [lcall, jne]
    rel_jump = table + lit + [lcall, ins(b"\x75\x10", mnemonic="jne",
                                         branch_target=0x50,
                                         reloc=True)]
    len3 = table + lit + [lcall, ins(b"\x0f\x85\x10", mnemonic="jne",
                                     branch_target=0x50)]
    no_target = table + lit + [lcall, ins(b"\x75\x10",
                                          mnemonic="jne")]
    not_lcall = table + lit + [ins(b"\xe8\x00\x10", mnemonic="call",
                                   branch_target=0x200), jne]
    for bad in (mov_arm, rel_jump, len3, no_target, not_lcall):
        assert disasm.str_table_eq_cmp(bad, 0, helpers) is None
        assert _accel._rust.str_table_eq_cmp(
            view_of(bad), ctx_of(helpers=helpers), 0) is None


@NEEDS_RUST
def test_scaled_word_field_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.scaled_word_field(insns, p),
              lambda p: _accel._rust.scaled_word_field(view, p),
              calls, "scaled_word_field")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_scaled_word_field_edges():
    hit = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
           ins(b"\x8b\x85\x10\x00")]
    byte = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
            ins(b"\x8a\x45\xf0")]
    assert disasm.scaled_word_field(hit, 0) == (
        ("ifield", ("counter", "local", 4, 0), 2, 16, 2), 3)
    assert disasm.scaled_word_field(byte, 0) == (
        ("ifield", ("counter", "local", 4, 0), 2, 240, 1), 3)
    for good in (hit, byte):
        calls = [(pos,) for pos in range(-1, len(good) + 1)]
        check(lambda p, g=good: disasm.scaled_word_field(g, p),
              lambda p, v=view_of(good): _accel._rust.scaled_word_field(
                  v, p),
              calls, "scaled_word_field edges")
    no_consumer = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
                   ins(b"\x90")]
    assert disasm.scaled_word_field(no_consumer, 0) is None
    assert _accel._rust.scaled_word_field(
        view_of(no_consumer), 0) is None


@NEEDS_RUST
def test_str_operand_arm_sweep():
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        calls = [(pos,) for pos in positions(len(insns))]
        check(lambda p: disasm.str_operand_arm(insns, p),
              lambda p: _accel._rust.str_operand_arm(view, p),
              calls, "str_operand_arm")
        checked += len(calls)
    assert checked > 10000


@NEEDS_RUST
def test_str_operand_arm_edges():
    lea = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lit = [ins(b"\xbf\x34\x12"), ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    table = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
             ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
             ins(b"\x57", mnemonic="push")]
    ptable = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
              ins(b"\xd1\xe7"),
              ins(b"\xc4\xbd\x34\x12", mnemonic="les"),
              ins(b"\x06", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    assert disasm.str_operand_arm(lea, 0) == ("lea", 16, 3)
    assert disasm.str_operand_arm(lit, 0) is None
    assert disasm.str_operand_arm(table, 0) == (
        "table", ("table", "local", 6, 0, 2, 0x1234), 5)
    assert disasm.str_operand_arm(ptable, 0) == (
        "ptable", ("ptable", "local", 6, 0, 4, 0x1234, 0), 6)
    for good in (lea, lit, table, ptable):
        calls = [(pos,) for pos in range(-1, len(good) + 1)]
        check(lambda p, g=good: disasm.str_operand_arm(g, p),
              lambda p, v=view_of(good): _accel._rust.str_operand_arm(
                  v, p),
              calls, "str_operand_arm edges")
    bad_head = [ins(b"\x90"), ins(b"\x90"), ins(b"\x90")]
    reloc_head = [ins(b"\x8d\x7e\xf0", mnemonic="lea", reloc=True),
                  ins(b"\x16", mnemonic="push"),
                  ins(b"\x57", mnemonic="push")]
    empty_raw = [ins(b""), ins(b"\x90"), ins(b"\x90")]
    for bad in (bad_head, reloc_head, empty_raw):
        assert disasm.str_operand_arm(bad, 0) is None
        assert _accel._rust.str_operand_arm(view_of(bad), 0) is None


@NEEDS_RUST
def test_str_expr_append_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "append", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "append": {o: HelperShape("str_append", 0, False, "")
                       for o in offs},
            "wrong": {o: HelperShape("str_insert", 10, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_expr_append(insns, p, maps),
                  lambda p: _accel._rust.str_expr_append(view, ctx, p),
                  calls, "str_expr_append %s" % name)
            checked += len(calls)
    assert checked > 30000


@NEEDS_RUST
def test_str_expr_append_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    helpers = {0x200: HelperShape("str_append", 0, False, "")}
    src_hit = [ins(b"\xbf\x34\x12"), ins(b"\x0e", mnemonic="push"),
               ins(b"\x57", mnemonic="push"), lcall]
    table_hit = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
                 ins(b"\x81\xc7\x34\x12"),
                 ins(b"\x1e", mnemonic="push"),
                 ins(b"\x57", mnemonic="push"), lcall]
    assert disasm.str_expr_append(src_hit, 0, helpers) == (
        ("src", "lit", 0x1234), 10)
    assert disasm.str_expr_append(table_hit, 0, helpers) == (
        ("table", "local", 6, 0, 2, 0x1234), 16)
    for good in (src_hit, table_hit):
        calls = [(pos,) for pos in range(len(good))]
        check(lambda p, g=good: disasm.str_expr_append(g, p, helpers),
              lambda p, v=view_of(good): _accel._rust.str_expr_append(
                  v, ctx_of(helpers=helpers), p),
              calls, "str_expr_append edges")
    wrong = {0x200: HelperShape("str_insert", 10, False, "")}
    assert disasm.str_expr_append(src_hit, 0, wrong) is None
    assert _accel._rust.str_expr_append(
        view_of(src_hit), ctx_of(helpers=wrong), 0) is None
    short = src_hit[:-1]
    assert disasm.str_expr_append(short, 0, helpers) is None
    assert _accel._rust.str_expr_append(
        view_of(short), ctx_of(helpers=helpers), 0) is None


@NEEDS_RUST
def test_str_expr_tail_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "insert", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "insert": {o: HelperShape("str_insert", 10, False, "")
                       for o in offs},
            "wrong": {o: HelperShape("str_append", 0, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_expr_tail(insns, p, maps),
                  lambda p: _accel._rust.str_expr_tail(view, ctx, p),
                  calls, "str_expr_tail %s" % name)
            checked += len(calls)
    assert checked > 30000


@NEEDS_RUST
def test_str_expr_tail_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    helpers = {0x200: HelperShape("str_insert", 10, False, "")}
    tail = [ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
            lcall]
    lea_hit = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
               ins(b"\x16", mnemonic="push"),
               ins(b"\x57", mnemonic="push")] + tail
    table_hit = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
                 ins(b"\x81\xc7\x34\x12"),
                 ins(b"\x1e", mnemonic="push"),
                 ins(b"\x57", mnemonic="push")] + tail
    farray_hit = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x06\x00"),
                  ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
                  ins(b"\x8d\xbb\x00\xf0", mnemonic="lea"),
                  ins(b"\x16", mnemonic="push"),
                  ins(b"\x57", mnemonic="push")] + tail
    assert disasm.str_expr_tail(lea_hit, 0, helpers) == (
        "lea", 16, 255, 14)
    assert disasm.str_expr_tail(table_hit, 0, helpers) == (
        "table", ("table", "local", 6, 0, 2, 0x1234), 255, 20)
    assert disasm.str_expr_tail(farray_hit, 0, helpers) == (
        "farray", (4096, 6, ("local", 6)), 255, 25)
    for good in (lea_hit, table_hit, farray_hit):
        calls = [(pos,) for pos in range(len(good))]
        check(lambda p, g=good: disasm.str_expr_tail(g, p, helpers),
              lambda p, v=view_of(good): _accel._rust.str_expr_tail(
                  v, ctx_of(helpers=helpers), p),
              calls, "str_expr_tail edges")
    wrong = {0x200: HelperShape("str_append", 0, False, "")}
    assert disasm.str_expr_tail(lea_hit, 0, wrong) is None
    assert _accel._rust.str_expr_tail(
        view_of(lea_hit), ctx_of(helpers=wrong), 0) is None
    bad_mov = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
               ins(b"\x16", mnemonic="push"),
               ins(b"\x57", mnemonic="push"),
               ins(b"\xba\xff\x00"), ins(b"\x50", mnemonic="push"),
               lcall]
    assert disasm.str_expr_tail(bad_mov, 0, helpers) is None
    assert _accel._rust.str_expr_tail(
        view_of(bad_mov), ctx_of(helpers=helpers), 0) is None


@NEEDS_RUST
def test_lea_str_assign_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "insert", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "insert": {o: HelperShape("str_insert", 10, False, "")
                       for o in offs},
            "wrong": {o: HelperShape("str_append", 0, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.lea_str_assign(insns, p, maps),
                  lambda p: _accel._rust.lea_str_assign(view, ctx, p),
                  calls, "lea_str_assign %s" % name)
            checked += len(calls)
    assert checked > 30000


@NEEDS_RUST
def test_lea_str_assign_edges():
    from tpdecomp.helpers import HelperShape
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    helpers = {0x200: HelperShape("str_insert", 10, False, "")}
    tail = [ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
            lcall]
    lea = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
           ins(b"\x16", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    mov = [ins(b"\xbf\x44\x01"),
           ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lit = [ins(b"\xbf\x44\x01"),
           ins(b"\x0e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    hit = lea + mov + tail
    assert disasm.lea_str_assign(hit, 0, helpers) == (
        "lea", 16, "mov", 0x144, 255, 19)
    calls = [(pos,) for pos in range(len(hit))]
    check(lambda p: disasm.lea_str_assign(hit, p, helpers),
          lambda p: _accel._rust.lea_str_assign(
              view_of(hit), ctx_of(helpers=helpers), p),
          calls, "lea_str_assign edges")
    # All-near arms decline (no frame-tier side).
    all_near = lit + mov + tail
    assert disasm.lea_str_assign(all_near, 0, helpers) is None
    assert _accel._rust.lea_str_assign(
        view_of(all_near), ctx_of(helpers=helpers), 0) is None
    # Far-arm variants as the destination.
    ptr = [ins(b"\xc4\x7e\x04", mnemonic="les"),
           ins(b"\x06", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    farray = [ins(b"\x8b\x46\xfa"), ins(b"\xba\x06\x00"),
              ins(b"\xf7\xe2"), ins(b"\x8b\xf8"),
              ins(b"\x8d\xbb\x00\xf0", mnemonic="lea"),
              ins(b"\x16", mnemonic="push"),
              ins(b"\x57", mnemonic="push")]
    table = [ins(b"\x8b\x46\xfa"), ins(b"\xd1\xe7"),
             ins(b"\x81\xc7\x34\x12"), ins(b"\x1e", mnemonic="push"),
             ins(b"\x57", mnemonic="push")]
    for dst, tag in ((ptr, "ptr"), (farray, "farray"),
                     (table, "table")):
        good = lea + dst + tail
        py = disasm.lea_str_assign(good, 0, helpers)
        assert py is not None and py[0] == "lea" \
            and py[2] == tag, (tag, py)
        rs = _accel._rust.lea_str_assign(
            view_of(good), ctx_of(helpers=helpers), 0)
        assert same_shape(py, rs), (tag, py, rs)
    wrong = {0x200: HelperShape("str_append", 0, False, "")}
    assert disasm.lea_str_assign(hit, 0, wrong) is None
    assert _accel._rust.lea_str_assign(
        view_of(hit), ctx_of(helpers=wrong), 0) is None


@NEEDS_RUST
def test_str_expr_def_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "copy", "copyfn", "char", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "copy": {o: HelperShape("str_copy", 0, False, "")
                     for o in offs},
            "copyfn": {o: HelperShape("str_copy_fn", 0, False, "")
                       for o in offs},
            "char": {o: HelperShape("str_of_char", 0, False, "")
                     for o in offs},
            "wrong": {o: HelperShape("str_insert", 10, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_expr_def(insns, p, maps),
                  lambda p: _accel._rust.str_expr_def(view, ctx, p),
                  calls, "str_expr_def %s" % name)
            checked += len(calls)
    assert checked > 50000


@NEEDS_RUST
def test_str_expr_def_edges():
    from tpdecomp.helpers import HelperShape
    temp = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    src = [ins(b"\xbf\x44\x01"),
           ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lcopy = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    lcopyfn = ins(b"\x9a\x00\x21\x00\x30", mnemonic="lcall",
                  far_call=(0x3000, 0x201))
    lchar = ins(b"\x9a\x00\x22\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x202))
    helpers = {0x200: HelperShape("str_copy", 0, False, ""),
               0x201: HelperShape("str_copy_fn", 0, False, ""),
               0x202: HelperShape("str_of_char", 0, False, "")}
    copy_hit = temp + src + [lcopy]
    assert disasm.str_expr_def(copy_hit, 0, helpers) == (
        "copy", 16, (("mov", 0x144, 5),), 15)
    idx = [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push")]
    cnt = [ins(b"\xb8\x02\x00"), ins(b"\x50", mnemonic="push")]
    copyfn_hit = temp + src + idx + cnt + [lcopyfn]
    assert disasm.str_expr_def(copyfn_hit, 0, helpers) == (
        "copyfn", 16,
        (("mov", 0x144, 5), ("imm", 1, 4, 2), ("imm", 2, 4, 2)),
        23)
    char_src = [ins(b"\x8a\x46\xfc"), ins(b"\x50", mnemonic="push")]
    char_hit = temp + char_src + [lchar]
    assert disasm.str_expr_def(char_hit, 0, helpers) == (
        "char", 16, ("local", 4, 0), 14)
    for good in (copy_hit, copyfn_hit, char_hit):
        calls = [(pos,) for pos in range(len(good))]
        check(lambda p, g=good: disasm.str_expr_def(g, p, helpers),
              lambda p, v=view_of(good): _accel._rust.str_expr_def(
                  v, ctx_of(helpers=helpers), p),
              calls, "str_expr_def edges")
    # Temp must be a lea arm; wrong cores decline.
    mov_temp = src + src + [lcopy]
    assert disasm.str_expr_def(mov_temp, 0, helpers) is None
    assert _accel._rust.str_expr_def(
        view_of(mov_temp), ctx_of(helpers=helpers), 0) is None
    wrong = {0x200: HelperShape("str_insert", 10, False, "")}
    assert disasm.str_expr_def(copy_hit, 0, wrong) is None
    assert _accel._rust.str_expr_def(
        view_of(copy_hit), ctx_of(helpers=wrong), 0) is None


@NEEDS_RUST
def test_str_chain_arg_call_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "copy", "copyfn", "char", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts, cross, _ = harvest(insns)
        ret = dict(cross)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "copy": {o: HelperShape("str_copy", 0, False, "")
                     for o in offs},
            "copyfn": {o: HelperShape("str_copy_fn", 0, False, "")
                       for o in offs},
            "char": {o: HelperShape("str_of_char", 0, False, "")
                     for o in offs},
            "wrong": {o: HelperShape("str_insert", 10, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps, span_starts=starts,
                         ret_bytes=ret, cross_bytes=cross)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_chain_arg_call(
                      insns, p, starts, ret, maps, None, cross),
                  lambda p: _accel._rust.str_chain_arg_call(
                      view, ctx, p),
                  calls, "str_chain_arg_call %s" % name)
            checked += len(calls)
    assert checked > 50000


@NEEDS_RUST
def test_str_chain_arg_call_edges():
    from tpdecomp.helpers import HelperShape
    temp = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    src = [ins(b"\xbf\x44\x01"),
           ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lcopy = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    call = ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100)
    helpers = {0x200: HelperShape("str_copy", 0, False, "")}
    starts = {0x100}
    one = temp + src + [lcopy, call]
    assert disasm.str_chain_arg_call(
        one, 0, starts, {0x100: 4}, helpers, None, {}) == (
        0x100, [(16, [("def", "copy", ((("mov", 0x144, 5)),))])],
        18)
    two = temp + src + [lcopy] + temp + src + [lcopy, call]
    assert disasm.str_chain_arg_call(
        two, 0, starts, {0x100: 8}, helpers, None, {})[0] == 0x100
    for good, rets in ((one, {0x100: 4}), (two, {0x100: 8})):
        calls = [(pos,) for pos in range(len(good))]
        check(lambda p, g=good: disasm.str_chain_arg_call(
                  g, p, starts, rets, helpers, None, {}),
              lambda p, v=view_of(good): _accel._rust.str_chain_arg_call(
                  v, ctx_of(helpers=helpers, span_starts=starts,
                            ret_bytes=rets, cross_bytes={}), p),
              calls, "str_chain_arg_call edges")
    # lcall target through cross_bytes.
    lcall = ins(b"\x9a\x00\x11\x00\x40", mnemonic="lcall",
                far_call=(0x4000, 0x110))
    key = (0x4000 << 16) | 0x110
    mixed = temp + src + [lcopy, lcall]
    py = disasm.str_chain_arg_call(mixed, 0, starts, {}, helpers,
                                   None, {key: 4})
    rs = _accel._rust.str_chain_arg_call(
        view_of(mixed),
        ctx_of(helpers=helpers, span_starts=starts, ret_bytes={},
               cross_bytes={key: 4}), 0)
    assert py is not None and py[0] == key
    assert same_shape(py, rs)
    # Misses: no definers, ret mismatch.
    assert disasm.str_chain_arg_call(
        [call], 0, starts, {0x100: 4}, helpers, None, {}) is None
    assert _accel._rust.str_chain_arg_call(
        view_of([call]),
        ctx_of(helpers=helpers, span_starts=starts,
               ret_bytes={0x100: 4}, cross_bytes={}), 0) is None
    assert disasm.str_chain_arg_call(
        one, 0, starts, {0x100: 8}, helpers, None, {}) is None
    assert _accel._rust.str_chain_arg_call(
        view_of(one),
        ctx_of(helpers=helpers, span_starts=starts,
               ret_bytes={0x100: 8}, cross_bytes={}), 0) is None


@NEEDS_RUST
def test_str_mixed_arg_call_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "copy", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        starts, cross, _ = harvest(insns)
        ret = dict(cross)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "copy": {o: HelperShape("str_copy", 0, False, "")
                     for o in offs},
            "wrong": {o: HelperShape("str_insert", 10, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps, span_starts=starts,
                         ret_bytes=ret, cross_bytes=cross)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_mixed_arg_call(
                      insns, p, starts, ret, maps, None, cross),
                  lambda p: _accel._rust.str_mixed_arg_call(
                      view, ctx, p),
                  calls, "str_mixed_arg_call %s" % name)
            checked += len(calls)
    assert checked > 30000


@NEEDS_RUST
def test_str_mixed_arg_call_edges():
    from tpdecomp.helpers import HelperShape
    temp = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    src = [ins(b"\xbf\x44\x01"),
           ins(b"\x1e", mnemonic="push"),
           ins(b"\x57", mnemonic="push")]
    lcopy = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    word = [ins(b"\xb8\x01\x00"), ins(b"\x50", mnemonic="push")]
    call = ins(b"\xe8\x00\x10", mnemonic="call",
               branch_target=0x100)
    helpers = {0x200: HelperShape("str_copy", 0, False, "")}
    starts = {0x100}
    rets = {0x100: 6}
    hit = temp + src + [lcopy] + word + [call]
    py = disasm.str_mixed_arg_call(hit, 0, starts, rets, helpers,
                                   None, {})
    assert py is not None and py[0] == 0x100
    assert [i[0] for i in py[1]] == ["chain", "plain"]
    rs = _accel._rust.str_mixed_arg_call(
        view_of(hit),
        ctx_of(helpers=helpers, span_starts=starts, ret_bytes=rets,
               cross_bytes={}), 0)
    assert same_shape(py, rs)
    calls = [(pos,) for pos in range(len(hit))]
    check(lambda p: disasm.str_mixed_arg_call(
              hit, p, starts, rets, helpers, None, {}),
          lambda p: _accel._rust.str_mixed_arg_call(
              view_of(hit),
              ctx_of(helpers=helpers, span_starts=starts,
                     ret_bytes=rets, cross_bytes={}), p),
          calls, "str_mixed_arg_call edges")
    # All-chain and all-plain decline (kinds gate).
    chain_only = temp + src + [lcopy, call]
    plain_only = word + [call]
    for bad in (chain_only, plain_only):
        assert disasm.str_mixed_arg_call(
            bad, 0, starts, rets, helpers, None, {}) is None
        assert _accel._rust.str_mixed_arg_call(
            view_of(bad),
            ctx_of(helpers=helpers, span_starts=starts,
                   ret_bytes=rets, cross_bytes={}), 0) is None


@NEEDS_RUST
def test_str_num_call_sweep():
    from tpdecomp.helpers import HelperShape
    variants = ("empty", "long", "wrong")
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        offs = {off for _, off in
                (i.far_call for i in insns if i.far_call is not None)}
        helpers = {
            "empty": {},
            "long": {o: HelperShape("str_of_long", 0, False, "")
                     for o in offs},
            "wrong": {o: HelperShape("str_insert", 10, False, "")
                      for o in offs},
        }
        for name in variants:
            maps = helpers[name]
            ctx = ctx_of(helpers=maps)
            calls = [(pos,) for pos in positions(len(insns))]
            check(lambda p: disasm.str_num_call(insns, p, maps),
                  lambda p: _accel._rust.str_num_call(view, ctx, p),
                  calls, "str_num_call %s" % name)
            checked += len(calls)
    assert checked > 30000


@NEEDS_RUST
def test_str_num_call_edges():
    from tpdecomp.helpers import HelperShape
    width = [ins(b"\x31\xc0"), ins(b"\x50", mnemonic="push")]
    dest = [ins(b"\xbf\x44\x01"),
            ins(b"\x1e", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    lcall = ins(b"\x9a\x00\x20\x00\x30", mnemonic="lcall",
                far_call=(0x3000, 0x200))
    helpers = {0x200: HelperShape("str_of_long", 0, False, "")}
    maxlen = [ins(b"\xb8\xff\x00"), ins(b"\x50", mnemonic="push"),
              lcall]
    long = [ins(b"\xff\x36\x00\x20", mnemonic="push"),
            ins(b"\xff\x36\x00\x10", mnemonic="push")]
    mem_bxor = [ins(b"\x8a\x46\xfc"), ins(b"\x30\xe4"),
                ins(b"\x31\xd2"), ins(b"\x52", mnemonic="push"),
                ins(b"\x50", mnemonic="push")]
    mem_bcbw = [ins(b"\xa0\x34\x12"), ins(b"\x98"),
                ins(b"\x99"), ins(b"\x52", mnemonic="push"),
                ins(b"\x50", mnemonic="push")]
    indexed = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
               ins(b"\x8b\x85\x10\x00"), ins(b"\x99"),
               ins(b"\x52", mnemonic="push"),
               ins(b"\x50", mnemonic="push")]
    recfield = [ins(b"\x8b\x7e\xfc"), ins(b"\x8b\xf7"),
                ins(b"\xd1\xe7"), ins(b"\x01\xf7"),
                ins(b"\x8b\x85\x10\x00"), ins(b"\x99"),
                ins(b"\x52", mnemonic="push"),
                ins(b"\x50", mnemonic="push")]
    recfield_b = [ins(b"\x8b\x7e\xfc"), ins(b"\xd1\xe7"),
                  ins(b"\x8a\x45\xf0"), ins(b"\x30\xe4"),
                  ins(b"\x31\xd2"), ins(b"\x52", mnemonic="push"),
                  ins(b"\x50", mnemonic="push")]
    mem_word = [ins(b"\xa1\x34\x12"), ins(b"\x99"),
                ins(b"\x52", mnemonic="push"),
                ins(b"\x50", mnemonic="push")]
    cases = [
        (long, ("long", 0x2000, 0x1000)),
        (mem_bxor, ("mem", False, "local", 4, 1)),
        (mem_bcbw, ("mem", True, "global", 0x1234, 1)),
        (indexed, ("indexed", True, 0x10, 4)),
        (recfield, ("recfield", True,
                    ("ifield", ("counter", "local", 4, 0), 3, 16, 2))),
        (recfield_b, ("recfield", False,
                      ("ifield", ("counter", "local", 4, 0), 2, 240,
                       1))),
        (mem_word, ("mem", True, "global", 0x1234, 2)),
    ]
    for value_ins, want_value in cases:
        good = value_ins + width + dest + maxlen
        py = disasm.str_num_call(good, 0, helpers)
        assert py is not None, want_value
        assert py[0] == want_value, (want_value, py[0])
        assert py[1] == ("mov", 0x144) and py[2] == 255, py[1:3]
        rs = _accel._rust.str_num_call(
            view_of(good), ctx_of(helpers=helpers), 0)
        assert same_shape(py, rs), (want_value, py, rs)
    # Literal dest declines; wrong core declines.
    lit_dest = [ins(b"\xbf\x44\x01"),
                ins(b"\x0e", mnemonic="push"),
                ins(b"\x57", mnemonic="push")]
    bad = long + width + lit_dest + maxlen
    assert disasm.str_num_call(bad, 0, helpers) is None
    assert _accel._rust.str_num_call(
        view_of(bad), ctx_of(helpers=helpers), 0) is None
    wrong = {0x200: HelperShape("str_insert", 10, False, "")}
    good = long + width + dest + maxlen
    assert disasm.str_num_call(good, 0, wrong) is None
    assert _accel._rust.str_num_call(
        view_of(good), ctx_of(helpers=wrong), 0) is None


def test_slice_index_equivalence():
    """Slicing a span equals reindexing it (slice-elimination pin).

    Pure index-relative matchers read `insns[pos + i]` with bounds
    against `len(insns)`, so `fn(insns[pos:], 0)` and `fn(insns,
    pos)` agree on every input - the rule the slice-elimination
    perf fix relies on. No Rust needed.
    """
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        for pos in positions(len(insns)):
            assert disasm.str_table_arm(insns[pos:], 0) == \
                disasm.str_table_arm(insns, pos)
            assert disasm.str_char_operand(insns[pos:], 0) == \
                disasm.str_char_operand(insns, pos)
            checked += 1
    assert checked > 10000


@NEEDS_RUST
def test_accel_path_pins_routing(monkeypatch):
    """The `_accel` shims probe Rust under a scope, Python outside."""
    if not _accel._enabled():
        pytest.skip("needs enabled Rust")
    monkeypatch.setattr(_accel, "_STATS", True)
    _accel._counts.clear()
    tiny = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    want = disasm.lea_str_arm(tiny, 0)
    assert want is not None
    with _accel.span_context(tiny):
        assert _accel.lea_str_arm(tiny, 0) == want
    assert _accel._counts.get(("probe", "lea_str_arm")) == 1
    assert _accel.lea_str_arm(tiny, 0) == want
    assert _accel._counts.get(("fallback", "lea_str_arm")) == 1
    other = [ins(b"\x90")]
    with _accel.span_context(other):
        assert _accel.lea_str_arm(tiny, 0) == want
    assert _accel._counts.get(("fallback", "lea_str_arm")) == 2


@NEEDS_RUST
def test_route_falls_back_when_list_grows(monkeypatch):
    """A list grown mid-scope falls back (length guard)."""
    monkeypatch.setattr(_accel, "_STATS", True)
    _accel._counts.clear()
    tiny = [ins(b"\x8d\x7e\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    with _accel.span_context(tiny):
        tiny.append(ins(b"\x90"))
        try:
            got = _accel.lea_str_arm(tiny, 0)
        finally:
            del tiny[3:]
    assert got == disasm.lea_str_arm(tiny, 0)
    assert _accel._counts.get(("fallback", "lea_str_arm")) == 1


def test_span_context_fallback_without_rust(monkeypatch):
    """With Rust disabled the scope stays empty and shims run Python."""
    monkeypatch.setenv("TPDECOMP_RUST", "0")
    tiny = [ins(b"\x8d\x76\xf0", mnemonic="lea"),
            ins(b"\x16", mnemonic="push"),
            ins(b"\x57", mnemonic="push")]
    with _accel.span_context(tiny) as scope:
        assert scope is None
        assert _accel.lea_str_arm(tiny, 0) == \
            disasm.lea_str_arm(tiny, 0)
