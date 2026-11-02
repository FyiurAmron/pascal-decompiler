"""Probe plain `Pointer` layout equivalence (7.01 and 7.0).

Vision docs/visions/vision_plainpointer.md: an untyped
`Pointer` global occupies the same 4 even-aligned bytes as
a typed `^TRecord` global, so a layout-less far-pointer
cell can declare untyped without moving its neighbours.

  PPA  A: Word; P: Pointer; B: Word - offsets 50/52/56.
  PPB  same block with P: ^TR (record) - identical offsets.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/ptrplain_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "PPA": "program PPA;\nvar A: Word; P: Pointer; B: Word;\nbegin\n"
           "  A := 1; P := Ptr($A000, 0); B := A;\nend.\n",
    "PPB": "program PPB;\ntype TR = record X, Y: Word end;\n"
           "var A: Word; P: ^TR; B: Word;\nbegin\n"
           "  A := 1; P := Ptr($A000, 0); B := A;\nend.\n",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    seen = {}
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, out.get(name + ".LOG", b"")[-200:]
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        offs = sorted({int(i.op_str.split("[0x", 1)[1].split("]", 1)[0], 16)
                       for i in disassemble(seg[mz.ip:], mz.ip, relocs)
                       if "[0x" in i.op_str})
        seen[name] = offs
        print(version, name, [hex(o) for o in offs])
    assert seen["PPA"] == seen["PPB"] == [0x50, 0x52, 0x54, 0x56], seen
print("PTRPLAIN-PROBE-OK")
