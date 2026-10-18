"""Does an array follower pad a byte array?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program FA;
var
  W0: Word;
  A: array[0..9] of Byte;
  B: array[0..2] of Byte;
  W1: Word;
begin
  A[0] := 1;
  A[9] := 2;
  B[0] := 3;
  B[2] := 4;
  W1 := 5;
end.
"""
out = dosbox.compile_make("7.01", {"FA": SRC}, "FA", timeout=600)
if "FA.EXE" not in out:
    print("REJECTED", out.get("FA.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["FA.EXE"])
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
