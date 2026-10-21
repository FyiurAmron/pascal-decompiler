"""New/Dispose lowering against the stock System allocator.

Hypothesis: `New(P)` and `Dispose(P)` compile to far calls to
the getmem/freemem cores at the start of System block 1, and
the size word is the pointee extent. Both a scalar pointer and
an element of a pointer table produce the same call shape.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/alloc_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.tpu import parse_tpu

SRC = """program ALLOC;
type
  PRec = ^TRec;
  TRec = record
    N: Word;
    S: string[10];
  end;
var
  P, Q: PRec;
  T: array[0..3] of PRec;
  I: Word;
begin
  New(P);
  New(Q);
  New(T[I]);
  Dispose(P);
  Dispose(Q);
  Dispose(T[I]);
end.
"""


def _masked(code, relocs):
    out = bytearray(code)
    for reloc in relocs:
        for pos in range(reloc.offset, min(reloc.offset + 4, len(out))):
            out[pos] = 0
    return bytes(out)


def _block_starts(segment, unit):
    """Match the linked System subset back to the stock block array."""
    starts, pos, used = {}, 0, set()
    while pos < len(segment):
        found = None
        for block in unit.blocks:
            if block.index in used or pos + block.size > len(segment):
                continue
            if _masked(segment[pos:pos + block.size], block.relocs) \
                    == _masked(block.code, block.relocs):
                found = block
                break
        if found is None:
            break
        starts[found.index] = pos
        used.add(found.index)
        pos += found.size
    return starts


def _run(version):
    out = dosbox.compile_all(version, {"ALLOC": SRC}, timeout=600)
    exe = out.get("ALLOC.EXE")
    if exe is None:
        log = out.get("ALLOC.LOG", b"").decode("latin1", "replace")
        print(version, "REJECTED", log[-400:])
        return False
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    calls = [i for i in insns if i.far_call is not None]
    if not calls:
        print(version, "no far calls")
        return False
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg: sum(1 for i in calls
                                         if i.far_call[0] == seg))
    bounds = dict(mz.relocation_segment_ranges())
    segment = bytes(mz.image[system_seg * 16:bounds[system_seg] * 16])
    shapes = shape_offsets(segment)
    unit = parse_tpu((ROOT / "tools" / "tp70" / "TURBO.TPL").read_bytes())
    starts = _block_starts(segment, unit)
    by_name = {}
    for off, shape in shapes.items():
        by_name.setdefault(shape.name, off)
    got = {"getmem": [], "freemem": []}
    for ins in calls:
        if ins.far_call[0] != system_seg:
            continue
        shape = shapes.get(ins.far_call[1])
        if shape is not None and shape.name in got:
            got[shape.name].append(ins.far_call[1])
    ok = len(got["getmem"]) == 3 and len(got["freemem"]) == 3 \
        and by_name.get("getmem") == got["getmem"][0] \
        and by_name.get("freemem") == got["freemem"][0]
    print(f"{version}: getmem {by_name.get('getmem', -1):04X}h "
          f"calls {len(got['getmem'])}, freemem "
          f"{by_name.get('freemem', -1):04X}h calls {len(got['freemem'])}")
    for off, block in sorted((off, block) for block, off
                             in starts.items()):
        for name in ("getmem", "freemem"):
            target = by_name.get(name)
            if target is not None and off <= target < off + unit.blocks[block].size:
                print(f"  {name} = b{block}+{target - off:04X}h")
    return ok


if __name__ == "__main__":
    good = True
    for name in ("7.0", "7.01"):
        good = _run(name) and good
    print("ALLOC-PROBE-OK" if good else "ALLOC-PROBE-FAILED")
    raise SystemExit(0 if good else 1)
