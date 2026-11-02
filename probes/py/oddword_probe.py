"""Probe odd-offset word accesses: packed record fields (7.01 and 7.0).

Vision docs/visions/vision_oddword.md: TPC even-aligns
standalone Word/Integer globals, but record fields pack, so a
Word field behind an odd byte count compiles to plain word
loads/stores at an odd ds offset. Cases:

  OWA  globals B: Byte; W: Word - W must land even (one
       padding byte behind B).
  OWR  R: record B: Byte; W: Word end - R.W must land odd
       (R at an even base, W at base+1) with A1/C7 06 forms.
  OWD  Dos Registers variable passed to Intr - the same
       packed layout from the stock declaration.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/oddword_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "OWA": "program OWA;\nvar B: Byte; W: Word;\nbegin\n"
           "  B := 1; W := $1234; W := W + B;\nend.\n",
    "OWR": "program OWR;\ntype TR = record B: Byte; W: Word end;\n"
           "var R: TR; G: Word;\nbegin\n"
           "  R.B := 1; R.W := $1234; G := R.W;\nend.\n",
    "OWD": "program OWD;\nuses Dos;\nvar Regs: Registers; G: Word;\n"
           "begin\n  Regs.AH := $1A; Intr($10, Regs); G := Regs.BX;\nend.\n",
}


def offsets(version, name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    insns = disassemble(seg[mz.ip:], mz.ip, relocs)
    mem = {}
    for i in insns:
        if "[0x" in i.op_str:
            off = int(i.op_str.split("[0x", 1)[1].split("]", 1)[0], 16)
            kind = "byte" if "byte ptr" in i.text else "word"
            mem.setdefault(off, set()).add(kind)
    print(version, name, sorted((hex(o), sorted(k)) for o, k in mem.items()))
    return mem


for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in CASES:
        assert out.get(name + ".EXE") is not None, \
            out.get(name + ".LOG", b"")[-200:]
    # OWA: every word access even-aligned.
    mem = offsets(version, "OWA", out["OWA.EXE"])
    words = [o for o, k in mem.items() if "word" in k]
    assert words and all(o % 2 == 0 for o in words), (version, words)
    # OWR: the record Word field sits one byte behind the Byte.
    mem = offsets(version, "OWR", out["OWR.EXE"])
    odd = [o for o, k in mem.items() if "word" in k and o % 2]
    assert len(odd) == 1, (version, mem)
    assert "byte" in mem[odd[0] - 1], (version, mem)
    # OWD: Registers fields include an odd word access too.
    mem = offsets(version, "OWD", out["OWD.EXE"])
    assert any("word" in k for k in mem.values()), (version, mem)
print("ODDWORD-PROBE-OK")
