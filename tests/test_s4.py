"""S4 splitter differentials: the op tape matches per line list.

Captures _split_statements inputs (line lists plus metric
inputs) across BOMBKI and OTCHLAN --only-main runs, with
the mutated lists, group ranges, and raised markers as the
oracle. Leaf twins verify per line; the fixpoint twin
replays per epoch through the shared tape applier.
"""
import copy
import sys

import pytest

pytestmark = pytest.mark.xdist_group("capture")

from tpdecomp import _accel
import tpdecomp.reconstruct  # noqa: F401  (attr is the fn)
R = sys.modules["tpdecomp.reconstruct"]

def _needs(name):
    return pytest.mark.skipif(
        _accel._rust is None or not hasattr(_accel._rust, name),
        reason="S4 %s not built" % name)


NEEDS_S4 = pytest.mark.skipif(
    _accel._rust is None
    or not hasattr(_accel._rust, "split_bundle"),
    reason="S4 splitter not built")

def captured_epochs():
    """Per-call inputs, via the shared instrumented run."""
    from shared_capture import captured_all
    return captured_all()["s4"]

def test_capture_epochs():
    epochs = captured_epochs()
    assert len(epochs) > 50
    kinds = [e["exc"][0] if e["exc"] else None for e in epochs]
    print("epochs %d far %d runtime %d notes %d" % (
        len(epochs), kinds.count("far"), kinds.count("runtime"),
        sum(len(e["notes"]) for e in epochs)))


@_needs("s4_data_byte")
def test_s4_data_byte_exhaustive():
    for byte in range(256):
        assert _accel._rust.s4_data_byte(byte) == \
            R._data_byte(byte), byte


@_needs("s4_db_split")
def test_s4_db_split_corpus():
    from tpdecomp.reconstruct import _db_lines
    checked = 0
    for epoch in captured_epochs():
        for line in epoch["items"]:
            if line.insn is None:
                continue
            want = [ln.nbytes for ln in
                    _db_lines([R._data_byte(b)
                               for b in line.insn.raw])]
            got = _accel._rust.s4_db_split(bytes(line.insn.raw))
            assert got == want, line.insn.raw.hex()
            checked += 1
    for raw in (b"", b"\x00", bytes(range(256)),
                bytes(400)):
        want = [ln.nbytes for ln in
                _db_lines([R._data_byte(b) for b in raw])]
        assert _accel._rust.s4_db_split(bytes(raw)) == want
        checked += 1
    assert checked > 100


@_needs("s4_cond_extra")
def test_s4_cond_extra_corpus():
    checked = 0
    for epoch in captured_epochs():
        for line in epoch["items"]:
            stripped = line.text.strip()
            if line.stmt and stripped.startswith("if "):
                want = R._cond_extra(stripped)
                got = _accel._rust.s4_cond_extra(
                    stripped, epoch["consts"])
                assert got == want, stripped
                checked += 1
    for stripped in ("if A = 'x' then", "if A <> 'x' then",
                     "if A > 3 then", "if B then"):
        consts = captured_epochs()[0]["consts"]
        assert _accel._rust.s4_cond_extra(stripped, consts) == \
            R._cond_extra(stripped), stripped
        checked += 1
    assert checked > 0


@_needs("s4_pascal_label_name")
def test_s4_pascal_label_name_targets():
    targets = {0, 1, 0xFFFF, 0x10000}
    for epoch in captured_epochs():
        for line in epoch["items"]:
            targets.update(line.defs)
            targets.update(line.refs)
    for target in sorted(targets):
        assert _accel._rust.s4_pascal_label_name(target) == \
            R._pascal_label_name(target), target


@NEEDS_S4
def test_split_bundle_ledger(native_alignment):
    """The op tape plus outcome match the oracle per epoch."""
    checked = 0
    noted = 0
    for pos, epoch in enumerate(captured_epochs()):
        items = copy.deepcopy(epoch["items"])
        stmt_cap = epoch["consts"]["stmt_target"] \
            if epoch["cap"] is None else epoch["cap"]
        ops, outcome, notes = _accel._rust.split_bundle(
            items, epoch["block_extra"], stmt_cap,
            epoch["consts"], True)
        R._apply_split_tape(items, ops)
        assert items == epoch["mutated"], \
            "mutated epoch %d" % pos
        kind, ranges, pins = outcome
        want_exc = epoch["exc"]
        if want_exc is None:
            assert kind == "groups", "epoch %d" % pos
            assert [tuple(r) for r in ranges] == \
                epoch["ranges"], "ranges epoch %d" % pos
        elif want_exc[0] == "far":
            assert kind == "far", "epoch %d" % pos
            assert pins == want_exc[1], "pins epoch %d" % pos
        else:
            assert kind == "raise", "epoch %d" % pos
        for note in notes:
            assert note.startswith("  groups: split "), note
            noted += 1
        checked += 1
    assert checked > 50
    print("ledger epochs %d notes %d" % (checked, noted))
    if native_alignment is not None:
        from native_corpus.live_split import split_reference

        tests = ("s4_data_byte_exhaustive", "s4_db_split_corpus", "s4_cond_extra_corpus",
                 "s4_pascal_label_name_targets", "split_bundle_ledger", "s4_line_cost_corpus")
        native_alignment(None, [f"s4::split_replay::{name}" for name in tests],
                         split_reference(captured_epochs(), R))


@_needs("s4_line_cost")
def test_s4_line_cost_corpus():
    checked = 0
    for pos, epoch in enumerate(captured_epochs()):
        items = epoch["items"]
        def_index = {}
        for idx, line in enumerate(items):
            for target in line.defs:
                def_index[target] = idx
        for idx, line in enumerate(items):
            want = R._line_cost(line, def_index, idx)
            got = _accel._rust.s4_line_cost(
                line, def_index, idx, epoch["consts"])
            assert got == want, \
                "epoch %d line %d (%r != %r)" % (
                    pos, idx, got, want)
            checked += 1
    assert checked > 1000
