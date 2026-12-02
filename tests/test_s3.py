"""S3 caller-shapes differential: the bridge matches per unit.

Captures _unit_caller_shapes inputs (bodies, maps, streams,
plus the pops closure's maps) across BOMBKI and OTCHLAN
--only-main runs, then replays each epoch through the Rust
bridge.
"""
import copy

import pytest

pytestmark = pytest.mark.xdist_group("capture")

from tpdecomp import _accel
import tpdecomp.unit_reconstruct as U

NEEDS_S3 = pytest.mark.skipif(
    _accel._rust is None
    or not hasattr(_accel._rust, "unit_caller_shapes"),
    reason="S3 caller shapes not built")

_captured = None


def captured_epochs():
    """Per-call inputs, via the shared instrumented run."""
    from shared_capture import captured_all
    return captured_all()["s3"]

def _pops_kwargs(epoch):
    maps = epoch["pops"]
    helpers = maps["helper_map"]
    return {
        "unit_rets": maps["unit_rets"],
        "pre_rets": maps["pre_rets"],
        "helper_pops": {off: shape.pops
                        for off, shape in helpers.items()},
        "system_seg": maps["system_seg"],
    }


def _native_pops_maps(epoch):
    maps = epoch["pops"]
    return {
        "pops_paragraph": maps["paragraph"],
        "system_seg": maps["system_seg"],
        "unit_rets": list(maps["unit_rets"].items()),
        "pre_rets": maps["pre_rets"],
        "helper_pops": {
            off: shape.pops for off, shape in maps["helper_map"].items()
        },
    }


def _native_pops_epoch(epoch):
    from native_corpus.oracle_rows import instruction_row

    calls = []
    assert len(epoch["streams"]) == len(epoch["pins"])
    for (kind, stream), pins in zip(epoch["streams"], epoch["pins"]):
        assert len(stream) == len(pins)
        for ins, expected in zip(stream, pins):
            if ins.mnemonic not in ("call", "lcall"):
                continue
            calls.append((kind, instruction_row(ins), expected))
    return {
        "maps": _native_pops_maps(epoch),
        "paragraph": epoch["paragraph"],
        "calls": calls,
    }


@NEEDS_S3
def test_capture_epochs():
    epochs = captured_epochs()
    assert len(epochs) > 5
    for epoch in epochs:
        assert set(epoch["pops"]) == {
            "unit_rets", "pre_rets", "helper_map", "paragraph",
            "system_seg"}, set(epoch["pops"])
        assert epoch["pops"]["paragraph"] == epoch["paragraph"]


@NEEDS_S3
def test_recorded_pops_matches_driver(native_alignment):
    """The rebuilt pops closure matches the recorded pins."""
    epochs = captured_epochs()
    checked = 0
    for epoch in epochs:
        pops = _recorded_pops(epoch)
        for (kind, stream), pins in zip(epoch["streams"],
                                       epoch["pins"]):
            for ins, want in zip(stream, pins):
                if ins.mnemonic in ("call", "lcall"):
                    assert pops(kind, ins) == want
                    checked += 1
    assert checked > 100
    if native_alignment is not None:
        native_alignment("native_caller_layout", "recorded_pops_matches_driver",
                         [_native_pops_epoch(epoch) for epoch in epochs])


@NEEDS_S3
def test_unit_caller_shapes_ledger(native_alignment):
    from native_corpus.oracle_rows import instruction_row

    checked = 0
    oracle = []
    for pos, epoch in enumerate(captured_epochs()):
        kwargs = _pops_kwargs(epoch)
        want = U._unit_caller_shapes(
            epoch["paragraph"], copy.deepcopy(epoch["bodies"]),
            epoch["ret_of"], epoch["far_of"],
            copy.deepcopy(epoch["streams"]),
            _recorded_pops(epoch))
        got = _accel._rust.unit_caller_shapes(
            epoch["paragraph"], epoch["bodies"], epoch["ret_of"],
            epoch["far_of"], epoch["streams"], **kwargs)
        assert got == want, "epoch %d" % pos
        if native_alignment is not None:
            oracle.append({
                "maps": _native_pops_maps(epoch),
                "paragraph": epoch["paragraph"],
                "bodies": {entry: list(map(instruction_row, insns))
                           for entry, insns in epoch["bodies"].items()},
                "ret_of": epoch["ret_of"],
                "far_of": epoch["far_of"],
                "streams": [(kind, list(map(instruction_row, stream)))
                            for kind, stream in epoch["streams"]],
                "expected": want,
            })
        checked += 1
    assert checked > 5
    if native_alignment is not None:
        native_alignment("native_caller_layout", "unit_caller_shapes_ledger", oracle)


def _recorded_pops(epoch):
    """The driver's pops closure rebuilt from captured maps."""
    maps = epoch["pops"]
    unit_rets, pre_rets = maps["unit_rets"], maps["pre_rets"]
    helper_map, paragraph = maps["helper_map"], maps["paragraph"]
    system_seg = maps["system_seg"]

    def pops(kind, ins):
        if ins.mnemonic == "call" \
                and ins.branch_target is not None:
            if kind == "unit":
                return unit_rets.get((paragraph,
                                      ins.branch_target))
            return pre_rets.get(ins.branch_target)
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            seg, off = ins.far_call
            if seg == system_seg:
                helper = helper_map.get(off)
                return helper.pops if helper is not None \
                    else None
            return unit_rets.get((seg, off))
        return None

    return pops
