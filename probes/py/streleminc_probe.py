"""Probe Inc/Dec spellings on string elements (7.01 and 7.0).

DIGIWARR unit code does `inc/dec byte ptr [04D0h]` inside a
string-claimed extent at 04C4h; _element_refs does not count
inc/dec as element forms, so the claim shatters into scalar
bytes and main/host var models diverge. Cases:

  EI1  Inc(S[12]);            on a global string
  EI2  Dec(S[12]);
  EI3  Inc(B);                scalar Byte control
  EI4  if S[12] = #0 then ... char compare control

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/streleminc_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "EI1": "Inc(S[12]);",
    "EI2": "Dec(S[12]);",
    "EI3": "Inc(B);",
    "EI4": "if S[12] = #0 then B := 1;",
}
TPL = "program %s;\nvar S: string; B: Byte;\nbegin\n  %s\nend.\n"

for version in ("7.01", "7.0"):
    src = {n: TPL % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all(version, src, timeout=300)
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-200:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        insns = disassemble(seg[mz.ip:], mz.ip, relocs)
        forms = [i.text for i in insns if "[0x" in i.text]
        print(version, name, CASES[name], "->", forms)
    def has(name, text):
        exe = out[name + ".EXE"]
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        return any(i.text == text
                   for i in disassemble(seg[mz.ip:], mz.ip, relocs))
    # S at ds:0050h, S[12] at +12.
    assert has("EI1", "inc byte ptr [0x5c]"), version
    assert has("EI2", "dec byte ptr [0x5c]"), version
print("STRELEMINC-PROBE-OK")
