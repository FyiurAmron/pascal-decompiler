"""Byte-perfect TPU source rebuilds (TODO 4), slowest gate last.

Each test decompiles a TURBO.TPL component through the shipped
path (reconstruct_unit plus unit_objects), rebuilds it with the
pinned toolchain, and diffs against the original. Bodies
partition by provenance (universal rule): external procs
(bit 0x08) link from synthesized $L objects, Pascal and
assembler bodies decompile to source. CRT pins the 2-byte
interface-checksum gap (param-name lengths are absent from
$D- records (probe tpucksum), so only those bytes may
differ); DOS pins the same 2-byte gap (all 11
interface types plus slot sigs recovered, $O+ flag kept);
OVERLAY pins it too (procedural type, named consts, two
OBJs, entry 8 lifted).
"""

import dosbox
import pytest

from tpdecomp.tpu import parse_tpu, reconstruct_unit, unit_objects
from helpers import corpus_bytes

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def _require_70():
    if dosbox.compiler_dir("7.0") is None or dosbox.dosbox_cmd() is None:
        pytest.skip("DOSBox-X and/or Turbo Pascal 7.0 compiler not available")


def _rebuild(name, data):
    text = reconstruct_unit(data, name + ".TPU")
    objs = unit_objects(data)
    t = parse_tpu(data)
    out = dosbox.compile_all(
        "7.0", {name: text}, objects=objs or None,
        mtimes={name: t.build_time} if t.build_time is not None else None,
        timeout=600)
    blob = out.get(name + ".TPU")
    assert blob is not None, out.get(name + ".LOG", b"")[-400:]
    return blob


def test_crt_rebuild_matches_except_checksum():
    """CRT rebuilds byte-perfect except the interface checksum."""
    _require_70()
    data = corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU")
    fresh = _rebuild("Crt", data)
    assert len(fresh) == len(data)
    diffs = [i for i, (x, y) in enumerate(zip(data, fresh)) if x != y]
    assert set(diffs) <= {0xEB, 0xEC}, diffs[:8]


def test_dos_rebuild_matches_except_checksum():
    """DOS rebuilds byte-perfect except the interface checksum."""
    _require_70()
    data = corpus_bytes("TP70", "TURBO.TPL", "DOS.TPU")
    fresh = _rebuild("Dos", data)
    assert len(fresh) == len(data)
    diffs = [i for i, (x, y) in enumerate(zip(data, fresh)) if x != y]
    assert set(diffs) <= {0xEB, 0xEC}, diffs[:8]


def test_overlay_rebuild_matches_except_checksum():
    """OVERLAY rebuilds byte-perfect except the interface checksum."""
    _require_70()
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    fresh = _rebuild("Overlay", data)
    assert len(fresh) == len(data)
    diffs = [i for i, (x, y) in enumerate(zip(data, fresh)) if x != y]
    assert set(diffs) <= {0xEF, 0xF0}, diffs[:8]
