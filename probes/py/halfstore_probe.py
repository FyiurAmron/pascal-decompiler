"""Probe: what Pascal spelling regenerates `mov word ptr [L], N` on a LongInt?

30E2's abort: `mov word ptr [0x5884], 1` where G5884 is a
recorded longint (pair with 0x5886). Candidates: `Word(L) := N`,
`Lo(L) := N`... no - Lo() takes bytes. `Word()` cast store?
Falsifies (or verifies) a long-half-const row in one compile.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
SRC = """program HALFSTORE;
var L: LongInt;
begin
  L := $12345678;
  Word(L) := 1;
  L := $12345678;
  Word(L) := $BB8;
end.
"""
out = dosbox.compile_all("7.01", {"HALFSTORE": SRC}, timeout=600)
exe = out.get("HALFSTORE.EXE")
if exe is None:
    print("REJECTED", out.get("HALFSTORE.LOG", b"")[-400:])
else:
    mz = parse_mz(exe)
    base = mz.cs * 16
    img = mz.image[base:]
    relocs = {o for (s, o) in mz.relocs if s == mz.cs}
    insns = disassemble(img, 0, relocs)
    for n, i in enumerate(insns):
        if "0x54" in i.text or "0x52" in i.text:
            for k in range(max(0, n-2), min(len(insns), n+3)):
                mark = ">>>" if k == n else "   "
                print(f"    {mark} {insns[k].addr:04X}: {insns[k].raw.hex():<14} {insns[k].text}")
            print()
