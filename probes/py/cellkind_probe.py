"""Probe 7.01 kind-neutral byte-cell spellings (minimal-cast heuristic).

BITK compares bare ShortInt-cell spellings against the casted
Byte forms for every use a cell gets: unsigned compare, Random
argument, byte-vs-word compare, RMW store, and the byte-fed word
compare. Identical bytes mean the declaration kind is free per
cell, so the model can pick the kind that minimizes casts.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/cellkind_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = """program BITK;
var
  A, B: ShortInt;
  N, W: Word;
  I: Integer;
begin
  N := 1;
  A := 5;
  B := 6;
  if Byte(A) < 90 then N := N + 1;
  if ShortInt(B) < 90 then N := N + 2;
  N := Random(A) + 1;
  N := Random(ShortInt(B)) + 2;
  if A < I then N := N + 3;
  if ShortInt(B) < I then N := N + 4;
  A := A + 1;
  B := ShortInt(B) + 1;
  if Byte(A) = 7 then N := N + 5;
  if A = 8 then N := N + 6;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"BITK": SRC})
    if "BITK.EXE" not in out:
        print("FAILED", out.get("BITK.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["BITK.EXE"])
    lo, hi = main_segment(mz)
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
