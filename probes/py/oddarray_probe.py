"""Decisive: does a multi-byte array align at an odd start?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program OA;
var
  W: Word;
  A3: array[0..2] of Byte;
  C5: array[0..4] of Byte;
  W1: Word;
begin
  A3[0] := 1;
  A3[2] := 2;
  C5[0] := 3;
  C5[4] := 4;
  W1 := 5;
end.
"""
for ver in ("7.01", "7.0"):
    out = dosbox.compile_make(ver, {"OA": SRC}, "OA", timeout=600)
    if "OA.EXE" not in out:
        print(ver, "REJECTED")
        continue
    mz = parse_mz(out["OA.EXE"])
    img = mz.image
    lo = mz.cs * 16
    code = img[lo:]
    print(ver, ":")
    for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)", code):
        v = int.from_bytes(m.group(1), "little")
        if v < 0x400:
            print(f"    movb cs+{m.start():04X}: [{v:04X}]")
    for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
        v = int.from_bytes(m.group(1), "little")
        if v < 0x400:
            print(f"    movw cs+{m.start():04X}: [{v:04X}]")
