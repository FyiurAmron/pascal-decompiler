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

import emu
import pytest

from tpdecomp.tpu import parse_tpu, reconstruct_unit, unit_objects
from helpers import corpus_bytes

pytestmark = [pytest.mark.dosbox, pytest.mark.slow]


def _require_70():
    if emu.compiler_dir("7.0") is None or emu.dosbox_cmd() is None:
        pytest.skip("DOSBox-X and/or Turbo Pascal 7.0 compiler not available")


def _rebuild(name, data, param_names=None):
    text = reconstruct_unit(data, name + ".TPU", param_names=param_names)
    objs = unit_objects(data)
    t = parse_tpu(data)
    out = emu.compile_all(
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


def test_overlay_solver_finds_byte_perfect():
    """Universal solver finds fresh OVERLAY lengths with zero diffs."""
    _require_70()
    from tpdecomp.tpu_solver import (read_checksum, solve_unit_lengths,
                                     spellings, tunable_vars)
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    found = solve_unit_lengths(data, "OVERLAY.TPU", "OVERLAY",
                               [0xEF, 0xF0], budget_s=300)
    assert read_checksum(data, "OVERLAY") != read_checksum(
        _rebuild("Overlay", data), "OVERLAY")
    fresh = _rebuild(
        "Overlay", data,
        param_names=spellings(tunable_vars(data), found))
    assert len(fresh) == len(data)
    assert [i for i, (x, y) in enumerate(zip(data, fresh)) if x != y] == []


def test_solved_reconstruct_is_byte_perfect():
    """Integrated path: reconstruct() with the flag closes OVERLAY."""
    _require_70()
    import sys
    import tpdecomp.reconstruct
    R = sys.modules["tpdecomp.reconstruct"]
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    R.set_solve_checksums(True)
    try:
        text = R.reconstruct(data, "OVERLAY.TPU")
    finally:
        R.set_solve_checksums(False)
    objs = unit_objects(data)
    t = parse_tpu(data)
    out = emu.compile_all(
        "7.0", {"Overlay": text}, objects=objs or None,
        mtimes={"Overlay": t.build_time}
        if t.build_time is not None else None, timeout=600)
    fresh = out.get("Overlay.TPU")
    assert fresh is not None, out.get("Overlay.LOG", b"")[-400:]
    assert len(fresh) == len(data)
    assert [i for i, (x, y) in enumerate(zip(data, fresh)) if x != y] == []


def test_batched_parallel_maps_full():
    """Multi-chunk parallel run maps every vector (350, OVERLAY)."""
    _require_70()
    import random
    from tpdecomp.tpu_solver import Batched, Oracle
    data = corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU")
    o = Oracle(data, "OVERLAY.TPU", "OVERLAY", [0xEF, 0xF0])
    bat = Batched(o)
    rng = random.Random(7)
    vecs = [[rng.randint(1, 12) for _ in o.vars] for _ in range(350)]
    cks = bat.run(vecs)
    assert len(cks) == 350 and all(c is not None for c in cks)
    assert bat.evals + bat.hits == 350


def test_batched_matches_oracle():
    """Batched checksums equal single-rebuild checksums (absolute)."""
    _require_70()
    import random
    from tpdecomp.tpu_solver import Batched, Oracle
    data = corpus_bytes("TP70", "TURBO.TPL", "CRT.TPU")
    o = Oracle(data, "CRT.TPU", "CRT", [0xEB, 0xEC])
    bat = Batched(o)
    rng = random.Random(11)
    vecs = [[rng.choice([d for d in range(1, 9) if d >= n])
             for _, n in o.vars] for _ in range(6)]
    assert bat.run(vecs) == [o.ask(v) for v in vecs]


def test_cli_tpu_defaults_to_byte_perfect(tmp_path):
    """CLI solves TPU checksums by default; --no-solve skips it."""
    _require_70()
    from tpdecomp.cli import main
    src = tmp_path / "OVERLAY.TPU"
    src.write_bytes(corpus_bytes("TP70", "TURBO.TPL", "OVERLAY.TPU"))
    out = tmp_path / "OVERLAY.PAS"
    assert main([str(src), "--only-main", "-o", str(out)]) == 0
    assert (tmp_path / "byte-perfect.txt").exists()
    (tmp_path / "byte-perfect.txt").unlink()
    assert main([str(src), "--only-main", "-o", str(out),
                 "--no-solve"]) == 0
    assert not (tmp_path / "byte-perfect.txt").exists()
