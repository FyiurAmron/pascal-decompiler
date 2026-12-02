"""S2 sweep differentials: Rust twins match the 9 span sweeps.

Captures convert_span sweep inputs (post-slice insns plus the
maps) across BOMBKI and OTCHLAN --only-main runs, then runs
each Python sweep against its Rust twin per epoch.
"""
import pytest

pytestmark = pytest.mark.xdist_group("capture")

from tpdecomp import _accel
import tpdecomp.unit_reconstruct as U

def _needs(name):
    return pytest.mark.skipif(
        _accel._rust is None or not hasattr(_accel._rust, name),
        reason="S2 %s not built" % name)


NEEDS_S2 = _needs("sweep_val_word_depths")

SWEEPS = ("sweep_val_word_depths", "sweep_frame_chars",
          "sweep_frame_caps", "sweep_frame_files",
          "sweep_frame_untyped", "sweep_frame_bufs",
          "sweep_frame_arrays", "sweep_callarg_strings",
          "sweep_string_op_depths")

# Native fixture fields follow the bundle bridge's tuple order.
BUNDLE_SWEEPS = (
    "sweep_val_word_depths", "sweep_frame_chars", "sweep_frame_caps",
    "sweep_frame_files", "sweep_frame_untyped", "sweep_frame_bufs",
    "sweep_frame_arrays", "sweep_callarg_strings", "sweep_string_op_depths",
)


def _native_epoch(epoch, helpers, starts, ret_of, paragraph, scope, cross, expected):
    from native_corpus.oracle_rows import instruction_row

    def values(items):
        return " ".join(map(str, sorted(items)))

    def pairs(mapping):
        return " ".join(f"{key}:{value}" for key, value in sorted(mapping.items()))

    def field(name, value):
        if name == "sweep_frame_caps":
            return pairs(value)
        if name == "sweep_frame_bufs":
            extents, pointers, results = value
            return "|".join((pairs(extents), values(pointers), values(results)))
        if name == "sweep_frame_arrays":
            return " ".join(f"{off}:{stride}:{bound}"
                            for (off, stride), bound in sorted(value.items()))
        return values(value)

    for name in set(BUNDLE_SWEEPS) - {"sweep_callarg_strings", "sweep_frame_arrays"}:
        args, kwargs = epoch["sweeps"][name]
        assert not kwargs and args == (helpers,), name
    insns = epoch["insns"]
    return "\n".join((
        f"@{len(insns)}",
        pairs({off: shape.name for off, shape in helpers.items()}),
        f"{str(scope == 'main').lower()}|{'-' if paragraph is None else paragraph}",
        values(starts),
        pairs(ret_of),
        "-" if cross is None else pairs(cross),
        *(instruction_row(ins) for ins in insns),
        *(f"{name}\t{field(name, value)}"
          for name, value in zip(BUNDLE_SWEEPS, expected)),
    ))

def captured_epochs():
    """Per-call inputs, via the shared instrumented run."""
    from shared_capture import captured_all
    return captured_all()["s2"]

@NEEDS_S2
def test_capture_epochs():
    epochs = captured_epochs()
    assert len(epochs) > 100
    for epoch in epochs:
        assert set(epoch["sweeps"]) == set(SWEEPS)


def _check_set_sweep(name):
    from test_s1a_lib import view_of
    py_sweep = getattr(U, name)
    rs_sweep = getattr(_accel._rust, name)
    checked = 0
    for pos, epoch in enumerate(captured_epochs()):
        (args, kwargs) = epoch["sweeps"][name]
        assert not kwargs, (name, pos)
        (helpers,) = args
        view = view_of(epoch["insns"])
        want = py_sweep(list(epoch["insns"]), helpers)
        got = rs_sweep(view, helpers)
        assert got == want, "%s epoch %d" % (name, pos)
        checked += 1
    assert checked > 100


@NEEDS_S2
def test_sweep_val_word_depths():
    _check_set_sweep("sweep_val_word_depths")


@NEEDS_S2
def test_sweep_frame_chars():
    _check_set_sweep("sweep_frame_chars")


@NEEDS_S2
def test_sweep_frame_files():
    _check_set_sweep("sweep_frame_files")


@NEEDS_S2
def test_sweep_frame_untyped():
    _check_set_sweep("sweep_frame_untyped")


@_needs("sweep_frame_caps")
def test_sweep_frame_caps():
    from test_s1a_lib import view_of
    checked = 0
    for pos, epoch in enumerate(captured_epochs()):
        (args, kwargs) = epoch["sweeps"]["sweep_frame_caps"]
        assert not kwargs, pos
        (helpers,) = args
        view = view_of(epoch["insns"])
        want = U.sweep_frame_caps(list(epoch["insns"]), helpers)
        got = _accel._rust.sweep_frame_caps(view, helpers)
        assert got == want, "caps epoch %d" % pos
        checked += 1
    assert checked > 100


@_needs("sweep_string_op_depths")
def test_sweep_string_op_depths():
    _check_set_sweep("sweep_string_op_depths")


@_needs("sweep_frame_bufs")
def test_sweep_frame_bufs():
    from test_s1a_lib import view_of
    checked = 0
    for pos, epoch in enumerate(captured_epochs()):
        (args, kwargs) = epoch["sweeps"]["sweep_frame_bufs"]
        assert not kwargs, pos
        (helpers,) = args
        view = view_of(epoch["insns"])
        want = U.sweep_frame_bufs(list(epoch["insns"]), helpers)
        got = _accel._rust.sweep_frame_bufs(view, helpers)
        assert got == want, "bufs epoch %d" % pos
        checked += 1
    assert checked > 100


@_needs("sweep_frame_arrays")
def test_sweep_frame_arrays():
    from test_s1a_lib import view_of
    checked = 0
    for pos, epoch in enumerate(captured_epochs()):
        (args, kwargs) = epoch["sweeps"]["sweep_frame_arrays"]
        assert not kwargs, pos
        (scope,) = args
        view = view_of(epoch["insns"])
        want = U.sweep_frame_arrays(list(epoch["insns"]), scope)
        got = _accel._rust.sweep_frame_arrays(view, scope)
        assert got == want, "arrays epoch %d" % pos
        checked += 1
    assert checked > 100


@_needs("sweep_bundle")
def test_sweep_bundle_ledger(native_alignment):
    """The bundle bridge matches the 9-sweep block epoch by epoch."""
    checked = 0
    native_epochs = []
    for pos, epoch in enumerate(captured_epochs()):
        rec = epoch["sweeps"]
        helpers = rec["sweep_frame_caps"][0][0]
        (starts, ret_of, paragraph) = \
            rec["sweep_callarg_strings"][0]
        cross = rec["sweep_callarg_strings"][1].get("cross_bytes")
        (scope,) = rec["sweep_frame_arrays"][0]
        insns = list(epoch["insns"])
        want = (
            U.sweep_val_word_depths(insns, helpers),
            U.sweep_frame_chars(insns, helpers),
            U.sweep_frame_caps(insns, helpers),
            U.sweep_frame_files(insns, helpers),
            U.sweep_frame_untyped(insns, helpers),
            U.sweep_frame_bufs(insns, helpers),
            U.sweep_frame_arrays(insns, scope),
            U.sweep_callarg_strings(
                insns, starts, ret_of, paragraph,
                cross_bytes=cross),
            U.sweep_string_op_depths(insns, helpers),
        )
        got = _accel._rust.sweep_bundle(
            insns, helpers, starts, ret_of, paragraph, scope,
            cross)
        assert got == want, "bundle epoch %d" % pos
        if native_alignment is not None:
            native_epochs.append(
                _native_epoch(epoch, helpers, starts, ret_of, paragraph, scope, cross, want)
            )
        checked += 1
    assert checked > 100
    if native_alignment is not None:
        native_alignment("native_s2_epochs", (*BUNDLE_SWEEPS, "sweep_bundle_ledger"),
                         "\n".join(("# Live Python sweep epochs", *native_epochs)) + "\n")


@_needs("sweep_callarg_strings")
def test_sweep_callarg_strings():
    from test_s1a_lib import view_of
    checked = 0
    for pos, epoch in enumerate(captured_epochs()):
        (args, kwargs) = epoch["sweeps"]["sweep_callarg_strings"]
        (starts, ret_of, paragraph) = args
        view = view_of(epoch["insns"])
        want = U.sweep_callarg_strings(
            list(epoch["insns"]), starts, ret_of, paragraph,
            **kwargs)
        got = _accel._rust.sweep_callarg_strings(
            view, starts, ret_of, paragraph,
            **kwargs)
        assert got == want, "callarg epoch %d" % pos
        if pos < 3:
            # Any iterable rides (pyo3 Vec takes sequences
            # only, so sets need iterating).
            got_set = _accel._rust.sweep_callarg_strings(
                view, set(starts), ret_of, paragraph,
                **kwargs)
            assert got_set == want, "callarg set %d" % pos
        checked += 1
    assert checked > 100
