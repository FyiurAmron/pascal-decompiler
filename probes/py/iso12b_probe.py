"""Reproduce B0C22/F/B0C24 +2 anomaly in isolation."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program IB;
var
  W: Word;
  A1: array[0..0] of Byte;
  FB: Byte;
  C5: array[0..4] of Byte;
  S: string[11];
  W1: Word;
begin
  A1[0] := 1;
  FB := 2;
  C5[0] := 3;
  C5[4] := 4;
  if S = 'q' then W1 := 5;
end.
"""
out = dosbox.compile_make("7.01", {"IB": SRC}, "IB", timeout=600)
if "IB.EXE" not in out:
    print("REJECTED", out.get("IB.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["IB.EXE"])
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
