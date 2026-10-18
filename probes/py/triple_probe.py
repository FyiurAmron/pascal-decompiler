"""Isolate 2B-array + Byte + 5B-array footprint."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program TA;
var
  W: Word;
  A: array[0..1] of Byte;
  B: Byte;
  C: array[0..4] of Byte;
  W1: Word;
  G: Word;
begin
  A[0] := 1;
  A[1] := 2;
  B := 3;
  C[0] := 4;
  C[4] := 5;
  W1 := 6;
end.
"""
out = dosbox.compile_make("7.01", {"TA": SRC}, "TA", timeout=600)
if "TA.EXE" not in out:
    print("REJECTED", out.get("TA.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["TA.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movb cs+{m.start():04X}: [{v:04X}]")
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movw cs+{m.start():04X}: [{v:04X}]")
