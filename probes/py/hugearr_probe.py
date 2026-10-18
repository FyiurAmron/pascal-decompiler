"""Does a 2282B array take extra?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program HA;
var
  W0: Word;
  A: array[0..2281] of Byte;
  W1: Word;
  G: Word;
begin
  A[0] := 1;
  A[2281] := 2;
  W1 := 3;
end.
"""
out = dosbox.compile_make("7.01", {"HA": SRC}, "HA", timeout=600)
if "HA.EXE" not in out:
    print("REJECTED", out.get("HA.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["HA.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)(.)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x2000:
        print(f"    movb [{v:04X}] := {m.group(2)[0]}")
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x2000:
        print(f"    movw [{v:04X}]")
