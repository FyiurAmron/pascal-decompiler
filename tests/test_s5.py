"""S5 var-census differentials: the bridge matches per entry.

Captures _var_items/_var_items_unit_anchored inputs (image,
split, relocs, kind code, flags) plus _var_layout's real
inputs across BOMBKI and OTCHLAN runs, then replays the
bridge and the combiner per epoch. Scanner twins sweep
corpus prefixes S1a-style.
"""
import sys

import pytest

pytestmark = pytest.mark.xdist_group("capture")

from tpdecomp import _accel
import tpdecomp.reconstruct  # noqa: F401  (attr is the fn)
R = sys.modules["tpdecomp.reconstruct"]

NEEDS_S5 = pytest.mark.skipif(
    _accel._rust is None
    or not hasattr(_accel._rust, "var_bundle"),
    reason="S5 var census not built")


def _needs(name):
    return pytest.mark.skipif(
        _accel._rust is None or not hasattr(_accel._rust, name),
        reason="S5 %s not built" % name)


def captured_epochs():
    """Per-call inputs, via the shared instrumented run."""
    from shared_capture import captured_all
    both = captured_all()
    return both["s5entries"], both["s5layouts"]

def test_capture_epochs():
    entries, layouts = captured_epochs()
    kinds = [e["entry"] for e in entries]
    print("entries %d (%s) layouts %d" % (
        len(entries), ",".join(kinds), len(layouts)))
    assert len(entries) >= 2
    assert len(layouts) >= 2


def _prefix_sweep(py_fn, rs_name):
    """Twin-vs-original over corpus prefixes plus edges."""
    from test_accel_m1 import GAMES, image_of
    from test_s1a_lib import view_of
    rs_fn = getattr(_accel._rust, rs_name)
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        step = max(1, len(insns) // 40)
        for end in list(range(0, len(insns) + 1, step)) + [len(insns)]:
            window = insns[:end]
            want = py_fn(window)
            got = rs_fn(view_of(window))
            assert got == want, "%s %s[:%d]" % (
                rs_name, path, end)
            checked += 1
    assert checked > 100


@_needs("s5_native_file_io")
def test_s5_native_file_io():
    _prefix_sweep(R._native_file_io, "s5_native_file_io")


@_needs("s5_collect_ds_refs")
def test_s5_collect_ds_refs():
    _prefix_sweep(R._collect_ds_refs, "s5_collect_ds_refs")


@_needs("s5_longint_pairs")
def test_s5_longint_pairs():
    _prefix_sweep(R._longint_pairs, "s5_longint_pairs")


@_needs("s5_integer_refs")
def test_s5_integer_refs():
    _prefix_sweep(R._integer_refs, "s5_integer_refs")


@_needs("s5_unsigned_word_refs")
def test_s5_unsigned_word_refs():
    _prefix_sweep(R._unsigned_word_refs, "s5_unsigned_word_refs")


@_needs("s5_byte_kind_weights")
def test_s5_byte_kind_weights():
    _prefix_sweep(R._byte_kind_weights, "s5_byte_kind_weights")


@_needs("s5_element_refs")
def test_s5_element_refs():
    from test_accel_m1 import GAMES, image_of
    from test_s1a_lib import view_of
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        step = max(1, len(insns) // 40)
        for end in list(range(0, len(insns) + 1, step)) + [len(insns)]:
            window = insns[:end]
            want = R._element_refs([window])
            got = _accel._rust.s5_element_refs(view_of(window))
            assert got == want, "%s[:%d]" % (path, end)
            checked += 1
    assert checked > 100


def _prefix_sweep_sites(py_fn, rs_name):
    """Site-taking twins over prefixes (sites from Python)."""
    from test_accel_m1 import GAMES, image_of
    from test_s1a_lib import view_of
    rs_fn = getattr(_accel._rust, rs_name)
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        step = max(1, len(insns) // 40)
        for end in list(range(0, len(insns) + 1, step)) + [len(insns)]:
            window = insns[:end]
            sites = R._collect_ds_refs(window)[2]
            want = py_fn(window, sites)
            got = rs_fn(view_of(window), sites)
            assert got == want, "%s %s[:%d]" % (
                rs_name, path, end)
            checked += 1
    assert checked > 100


@_needs("s5_classify_256")
def test_s5_classify_256():
    _prefix_sweep_sites(R._classify_256, "s5_classify_256")


@_needs("s5_shortstring_cmps")
def test_s5_shortstring_cmps():
    _prefix_sweep_sites(R._shortstring_cmps, "s5_shortstring_cmps")


@_needs("s5_string_caps_sweep")
def test_s5_string_caps_sweep():
    _prefix_sweep_helpers(
        R._string_caps, "s5_string_caps_sweep")


@_needs("s5_streq_sweep")
def test_s5_streq_sweep():
    from test_accel_m1 import GAMES, image_of
    from test_s1a_lib import view_of
    checked = 0
    for path in GAMES:
        data = open(path, "rb").read()
        helpers = _sweep_helpers(data)
        insns = image_of(path)
        step = max(1, len(insns) // 40)
        for end in list(range(0, len(insns) + 1, step)) + [len(insns)]:
            window = insns[:end]
            want = R._streq_var_operands(data, [window])
            got = _accel._rust.s5_streq_sweep(
                view_of(window), helpers)
            assert got == want, "%s[:%d]" % (path, end)
            checked += 1
    assert checked > 100


def _sweep_helpers(data):
    """The hoisted helpers preamble, game-image edition."""
    from tpdecomp.helpers import shape_offsets
    from tpdecomp.mz import parse_mz
    art, _, system_seg, _, _ = R.analyse(data)
    if system_seg is None:
        return {}
    mz = parse_mz(data)
    bounds = dict(mz.relocation_segment_ranges())
    if system_seg not in bounds:
        return {}
    return shape_offsets(
        mz.image[system_seg * 16:bounds[system_seg] * 16])


def _prefix_sweep_helpers(py_fn, rs_name):
    from test_accel_m1 import GAMES, image_of
    from test_s1a_lib import view_of
    rs_fn = getattr(_accel._rust, rs_name)
    checked = 0
    for path in GAMES:
        data = open(path, "rb").read()
        helpers = _sweep_helpers(data)
        insns = image_of(path)
        step = max(1, len(insns) // 40)
        for end in list(range(0, len(insns) + 1, step)) + [len(insns)]:
            window = insns[:end]
            want = py_fn(data, [window])
            got = rs_fn(view_of(window), helpers)
            assert got == want, "%s %s[:%d]" % (
                rs_name, path, end)
            checked += 1
    assert checked > 100


@NEEDS_S5
def test_var_bundle_ledger(native_alignment):
    """The bridge matches both entries per captured epoch."""
    from tpdecomp.mz import parse_mz
    from native_corpus.oracle_rows import instruction_row
    entries, _ = captured_epochs()
    checked = 0
    cases = []
    anchored_input = None
    for pos, epoch in enumerate(entries):
        flags = epoch["flags"]
        helpers = R._var_sweep_helpers(epoch["data"])
        if epoch["entry"] == "items":
            code = R._verified_code(
                epoch["split"], epoch["pre_relocs"])
            kind_code = epoch["kind_code"]
        else:
            code = epoch["unit_code"]
            kind_code = []
        assert code, "epoch %d" % pos
        data_size = R._data_segment_size(
            parse_mz(epoch["data"]))
        assert data_size > 0, "epoch %d" % pos
        got = _accel._rust.var_bundle(
            code, kind_code, data_size, helpers,
            flags["conservative"], flags["scalar"],
            flags["run_max"])
        want = epoch["out"]
        if want is None:
            assert got is None, "epoch %d" % pos
        else:
            assert [tuple(item) for item in got] == \
                [tuple(item) for item in want], \
                "epoch %d" % pos
        if native_alignment is not None:
            cases.append(dict(
                entry=epoch["entry"], code=list(map(instruction_row, code)),
                kind_code=list(map(instruction_row, kind_code)), data_size=data_size,
                helpers=helpers, expected=want, **flags,
            ))
            if kind_code:
                anchored_input = (epoch, kind_code, data_size, helpers)
        checked += 1
    assert checked >= 2
    if native_alignment is not None:
        if not any(case["entry"] == "anchored" for case in cases):
            # The current corpus can take the main entry for both games.
            # Exercise the anchored entry directly with harvested unit code.
            assert anchored_input is not None
            epoch, unit_code, data_size, helpers = anchored_input
            flags = epoch["flags"]
            with pytest.MonkeyPatch.context() as patch:
                patch.setenv("TPDECOMP_RUST", "0")
                patch.setattr(R, "_CONSERVATIVE_BYTES", flags["conservative"])
                patch.setattr(R, "_SCALAR_BYTES", flags["scalar"])
                patch.setattr(R, "_SCALAR_RUN_MAX", flags["run_max"])
                want = R._var_items_unit_anchored(epoch["data"], unit_code)
            cases.append(dict(
                entry="anchored", code=list(map(instruction_row, unit_code)),
                kind_code=[], data_size=data_size, helpers=helpers, expected=want, **flags,
            ))
        native_alignment("native_corpus", "var_bundle_ledger", cases)


def _layout_fixture_row(args, scalar, run_max, expected):
    from native_corpus.oracle_rows import fixture_value

    fields = list(args)
    longints = fields[5]
    fields[5] = {
        pair: ("push" in kinds) + 2 * ("load" in kinds)
        for pair, kinds in longints.items()
    }
    return fixture_value([*fields, scalar, run_max, expected])


@_needs("s5_var_layout")
def test_s5_var_layout_harvested(native_alignment):
    _, layouts = captured_epochs()
    checked = 0
    cases = []
    for pos, rec in enumerate(layouts):
        (base, data_size, word_refs, byte_refs, push_offs,
         longints, strings, word_cells, shortstrings,
         short_cells, extra_bytes, elements, caps,
         foreign_refs) = rec["args"]
        want = rec["out"]
        got = _accel._rust.s5_var_layout(
            base, data_size, word_refs, byte_refs, push_offs,
            longints, strings, word_cells, shortstrings,
            short_cells, extra_bytes, elements, caps,
            foreign_refs, False, rec["scalar"], rec["run_max"])
        assert got == want, "layout %d" % pos
        if native_alignment is not None:
            cases.append(_layout_fixture_row(rec["args"], rec["scalar"], rec["run_max"], want))
        checked += 1
    assert checked >= 2
    if native_alignment is not None:
        native_alignment("native_caller_layout", "s5_var_layout_harvested", "\n".join(cases))


@_needs("s5_var_layout")
def test_s5_var_layout_fuzz(native_alignment):
    import random
    rng = random.Random(20261120)
    kinds = ["push", "load"]
    cases = []
    for trial in range(300):
        base = rng.choice([0x50, 0x52])
        data_size = rng.choice([0, 1, 100, 1000, 65535])
        pool = [rng.randrange(0, 200) for _ in range(12)]
        sets = [{rng.choice(pool) for _ in range(rng.randrange(6))}
                for _ in range(9)]
        (word_refs, byte_refs, push_offs, strings, word_cells,
         shortstrings, short_cells, extra_bytes, elements) = sets
        longints = {
            (lo, lo + 2): {rng.choice(kinds)
                           for _ in range(rng.randrange(1, 3))}
            for lo in {rng.choice(pool) for _ in range(4)}}
        caps = ({rng.choice(pool): rng.choice([1, 70, 255])
                 for _ in range(3)}
                if trial % 3 else None)
        foreign_refs = {rng.choice(pool)
                        for _ in range(rng.randrange(4))}
        scalar = bool(trial % 3)
        run_max = rng.choice([0, 1, 32])
        old_scalar, old_max = R._SCALAR_BYTES, R._SCALAR_RUN_MAX
        R._SCALAR_BYTES, R._SCALAR_RUN_MAX = scalar, run_max
        try:
            want = R._var_layout(
                base, data_size, word_refs, byte_refs,
                push_offs,
                {k: frozenset(v) for k, v in longints.items()},
                strings, word_cells, shortstrings,
                short_cells, extra_bytes, elements, caps,
                foreign_refs)
        finally:
            R._SCALAR_BYTES, R._SCALAR_RUN_MAX = \
                old_scalar, old_max
        got = _accel._rust.s5_var_layout(
            base, data_size, word_refs, byte_refs, push_offs,
            longints, strings, word_cells, shortstrings,
            short_cells, extra_bytes, elements, caps,
            foreign_refs, False, scalar, run_max)
        assert got == want, "fuzz %d" % trial
        if native_alignment is not None:
            args = (base, data_size, word_refs, byte_refs, push_offs,
                    longints, strings, word_cells, shortstrings, short_cells,
                    extra_bytes, elements, caps, foreign_refs)
            cases.append(_layout_fixture_row(args, scalar, run_max, want))
    if native_alignment is not None:
        native_alignment("native_caller_layout", "s5_var_layout_fuzz", "\n".join(cases))


@_needs("s5_site_is_string")
def test_s5_site_is_string():
    from test_accel_m1 import GAMES, image_of
    from test_s1a_lib import view_of
    checked = 0
    for path in GAMES:
        insns = image_of(path)
        view = view_of(insns)
        step = max(1, len(insns) // 200)
        for pos in list(range(0, len(insns), step)) + [len(insns)]:
            want = R._site_is_string(insns, pos)
            got = _accel._rust.s5_site_is_string(view, pos)
            assert got == want, "%s @%d" % (path, pos)
            checked += 1
    assert checked > 100
