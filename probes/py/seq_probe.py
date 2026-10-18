"""Reproduce the +2 in B0306/F0312/F0318/B0319 sequence."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program SQ;
var
  W: Word;
  A: array[0..11] of Byte;
  F6: array[0..5] of Byte;
  FB: Byte;
  B: array[0..0] of Byte;
  W1: Word;
  G: Word;
begin
  A[0] := 1;
  A[11] := 2;
  F6[0] := 3;
  F6[5] := 4;
  FB := 5;
  B[0] := 6;
  W1 := 7;
end.
"""
out = dosbox.compile_make("7.01", {"SQ": SRC}, "SQ", timeout=600)
if "SQ.EXE" not in out:
    print("REJECTED", out.get("SQ.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["SQ.EXE"])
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
