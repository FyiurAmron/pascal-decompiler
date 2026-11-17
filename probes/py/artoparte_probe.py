"""Probe 7.01 frame-operand codegen (locals and params).

ARTOP pinned the global shapes; game sites use frame locals
and params, so confirm each spelling there before writing
recognizers: W:=W+/-1 vs Inc/Dec, W:=0, W:=C (incl. Integer
negatives), W:=B vs W:=S (xor vs cbw) vs W:=C/Bl (both
Error 26) vs W:=Ord(Bl) (cbw), and W:=Length(S) local and
global (xor shape with a string source), and the word-copy
matrix (global/local/param on each side: A1/A3 absolutes
plus 8B/89 frame moves).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/artoparte_probe.py
"""
import sys
sys.path.insert(0, "tests")
import emu
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

SRC = """program ARTOPL;
var G: Word;
    Gs: string[20];
procedure P(A: Word);
var W: Word;
    W2: Word;
    I: Integer;
    B: Byte;
    S: ShortInt;
    Bl: Boolean;
    St: string[20];
begin
  W := W + 1;
  W := W - 1;
  Inc(W);
  Dec(W);
  A := A + 1;
  G := G + 1;
  W := 0;
  A := 0;
  W := 5;
  W := 200;
  I := -3;
  W := B;
  G := B;
  W := S;
  W := Ord(Bl);
  W := Length(St);
  W := Length(Gs);
  G := W;
  W := G;
  W2 := W;
  A := W;
  W := A;
  G := A;
  A := G;
end;
begin
  P(1);
end.
"""

if __name__ == "__main__":
    out = emu.compile_all("7.01", {"ARTOPL": SRC})
    if "ARTOPL.EXE" not in out:
        print("FAILED", out.get("ARTOPL.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["ARTOPL.EXE"])
    lo, hi = main_segment(mz)
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
