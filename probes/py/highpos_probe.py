"""Big array at high offset: position effect?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program HP;
var
  W0: Word;
  F: array[0..715] of Byte;
  A: array[0..2281] of Byte;
  W1: Word;
begin
  F[0] := 1;
  F[715] := 2;
  A[0] := 3;
  A[2281] := 4;
  W1 := 5;
end.
"""
out = dosbox.compile_make("7.01", {"HP": SRC}, "HP", timeout=600)
if "HP.EXE" not in out:
    print("REJECTED", out.get("HP.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["HP.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)(.)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x4000:
        print(f"    movb [{v:04X}] := {m.group(2)[0]}")
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x4000:
        print(f"    movw [{v:04X}]")
