"""Real truncation lowering against the stock System block 34.

Hypothesis: `A := Trunc(Integer(B) / 2.0)` loads B with a
signed extension, calls the int-to-real wrapper at block 34 +
26h, loads 2.0 into cx:si:di, calls the divide wrapper at
block 34 + 18h, then the trunc wrapper at block 34 + 2Ah and
stores ax through the LES destination. Pulling block 34 also
pulls the block-33 core, so every Real wrapper is present.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/real_probe.py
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

SRC = """program RTR;
var G: Word;
procedure PWord(A6: Word; var A18: Word); far;
begin
  A18 := Trunc(Integer(A6) / 2.0);
end;
begin
  PWord(G, G);
end.
"""


def _masked(code, relocs):
    out = bytearray(code)
    for reloc in relocs:
        for pos in range(reloc.offset, min(reloc.offset + 4, len(out))):
            out[pos] = 0
    return bytes(out)


def _block_starts(segment, unit):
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


def _locate(starts, blocks, target):
    for index, off in starts.items():
        if off <= target < off + blocks[index].size:
            return index, target - off
    return None, None


def _run(version):
    out = dosbox.compile_all(version, {"RTR": SRC}, timeout=600)
    exe = out.get("RTR.EXE")
    if exe is None:
        log = out.get("RTR.LOG", b"").decode("latin1", "replace")
        print(version, "REJECTED", log[-400:])
        return False
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    calls = [i for i in insns if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg: sum(1 for i in calls
                                         if i.far_call[0] == seg))
    bounds = dict(mz.relocation_segment_ranges())
    segment = bytes(mz.image[system_seg * 16:bounds[system_seg] * 16])
    tpl = ROOT / ("tools/tp70/TURBO.TPL" if version == "7.0"
                  else "tools/tp701/TURBO.TPL")
    unit = parse_tpu(tpl.read_bytes())
    starts = _block_starts(segment, unit)
    shapes = shape_offsets(segment)
    found = {}
    for at, shape in shapes.items():
        if shape.name not in ("real_mul", "real_div", "int_to_real",
                              "real_trunc"):
            continue
        block, off = _locate(starts, unit.blocks, at)
        if block is not None:
            found[shape.name] = (block, off)
    want = {"real_mul": (34, 0x12), "real_div": (34, 0x18),
            "int_to_real": (34, 0x26), "real_trunc": (34, 0x2A)}
    print(f"{version}: wrappers {found}")
    if found != want:
        return False
    order = []
    for ins in insns:
        if ins.far_call is not None and ins.far_call[0] == system_seg:
            block, off = _locate(starts, unit.blocks, ins.far_call[1])
            if block == 34:
                order.append(off)
    print(f"{version}: block-34 calls {[hex(o) for o in order]}")
    return order == [0x26, 0x18, 0x2A]


if __name__ == "__main__":
    good = True
    for name in ("7.0", "7.01"):
        good = _run(name) and good
    print("REAL-PROBE-OK" if good else "REAL-PROBE-FAILED")
    raise SystemExit(0 if good else 1)
