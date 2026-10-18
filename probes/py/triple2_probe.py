"""1B-array + 2B-array + 5B-array footprint."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program T3;
var
  W: Word;
  A1: array[0..0] of Byte;
  F: array[0..1] of Byte;
  C5: array[0..4] of Byte;
  W1: Word;
begin
  A1[0] := 110;
  F[0] := 111;
  F[1] := 112;
  C5[0] := 113;
  C5[4] := 114;
  W1 := 115;
end.
"""
out = dosbox.compile_make("7.01", {"T3": SRC}, "T3", timeout=600)
if "T3.EXE" not in out:
    print("REJECTED", out.get("T3.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["T3.EXE"])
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
