"""Eof lowering against the stock System text scanner.

Hypothesis: `Eof(F)` compiles to the Eof arm at block 19 + 0Fh,
whose first bytes are `b9 01 00 55 8b ec c4 5e 06`; the arm's
callback and relative call move with the block's link offset,
so the catalogued fingerprint only matches the full stock
layout. `Eoln`, `SeekEoln` and `SeekEof` use separate entries.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/eof_probe.py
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

HEAD = b"\xb9\x01\x00\x55\x8b\xec\xc4\x5e\x06"
WANT = {"EOFE": (19, 0x0F), "EOFL": (19, 0x0A),
        "SEEKL": (19, 0x00), "SEEKE": (19, 0x05)}
CASES = {
    "EOFE": """program EOFE;
var T: Text; B: Boolean;
begin Assign(T, 'E'); Reset(T); B := Eof(T); Close(T); end.
""",
    "EOFL": """program EOFL;
var T: Text; B: Boolean;
begin Assign(T, 'E'); Reset(T); B := Eoln(T); Close(T); end.
""",
    "SEEKL": """program SEEKL;
var T: Text; B: Boolean;
begin Assign(T, 'E'); Reset(T); B := SeekEoln(T); Close(T); end.
""",
    "SEEKE": """program SEEKE;
var T: Text; B: Boolean;
begin Assign(T, 'E'); Reset(T); B := SeekEof(T); Close(T); end.
""",
}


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


def _target(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    calls = [i for i in insns if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg: sum(1 for i in calls
                                         if i.far_call[0] == seg))
    bounds = dict(mz.relocation_segment_ranges())
    segment = bytes(mz.image[system_seg * 16:bounds[system_seg] * 16])
    return segment, [i.far_call[1] for i in calls
                     if i.far_call[0] == system_seg]


def _run(version):
    out = dosbox.compile_all(version, CASES, timeout=600)
    tpl = ROOT / ("tools/tp70/TURBO.TPL" if version == "7.0"
                  else "tools/tp701/TURBO.TPL")
    unit = parse_tpu(tpl.read_bytes())
    full_starts, pos = {}, 0
    for block in unit.blocks:
        full_starts[block.index] = pos
        pos += block.size
    eof_at = full_starts[19] + 0x0F
    shape = shape_offsets(unit.code).get(eof_at)
    if shape is None or shape.name != "eof":
        print(f"{version}: full-layout eof fingerprint missing")
        return False
    ok = True
    for name in CASES:
        exe = out.get(name + ".EXE")
        if exe is None:
            print(f"{version}/{name}: REJECTED")
            ok = False
            continue
        segment, targets = _target(exe)
        starts = _block_starts(segment, unit)
        hits = [t for t in targets
                if _locate(starts, unit.blocks, t)[0] is not None]
        # The scanner call is the text entry with a file arm
        # right before it; pick the target whose block is 19.
        text = [t for t in hits
                if _locate(starts, unit.blocks, t)[0] == 19]
        if not text:
            print(f"{version}/{name}: no block-19 call in {targets}")
            ok = False
            continue
        block, off = _locate(starts, unit.blocks, text[0])
        want = WANT[name]
        print(f"{version}/{name}: lcall b{block}+{off:04X}h "
              f"want b{want[0]}+{want[1]:04X}h")
        if (block, off) != want:
            ok = False
            continue
        if name != "EOFE":
            continue
        arm = segment[text[0]:text[0] + 0x20]
        if not arm.startswith(HEAD):
            print(f"{version}/{name}: arm {arm[:9].hex()}")
            ok = False
        callback = int.from_bytes(arm[10:12], "little")
        inside = starts[19] <= callback <= starts[19] + 0x49
        print(f"{version}/{name}: callback {callback:04X}h inside={inside}")
        if not inside:
            ok = False
    print(f"{version}: full-layout eof at {eof_at:04X}h; "
          f"block 19 at {full_starts[19]:04X}h")
    return ok


if __name__ == "__main__":
    good = True
    for name in ("7.0", "7.01"):
        good = _run(name) and good
    print("EOF-PROBE-OK" if good else "EOF-PROBE-FAILED")
    raise SystemExit(0 if good else 1)
