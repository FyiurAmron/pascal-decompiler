"""All 1B-before-X shapes side by side, one compile."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program AL;
var
  W0: Word;
  A: Byte;
  B: Byte;
  C: array[0..0] of Byte;
  D: Integer;
  E: Byte;
  F: array[0..4] of Byte;
  G: Byte;
  H: Word;
  I: array[0..0] of Byte;
  J: Integer;
  K: Word;
begin
  A := 1;
  B := 2;
  C[0] := 3;
  D := 4;
  E := 5;
  F[0] := 6;
  F[4] := 7;
  G := 8;
  H := 9;
  I[0] := 10;
  J := 11;
  K := 12;
end.
"""
out = dosbox.compile_make("7.01", {"AL": SRC}, "AL", timeout=600)
if "AL.EXE" not in out:
    print("REJECTED", out.get("AL.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["AL.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)(.)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movb [{v:04X}] := {m.group(2)[0]}")
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movw [{v:04X}]")
