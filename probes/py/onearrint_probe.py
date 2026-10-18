"""1-elem array + Integer: pad chain?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program OI;
var
  W: Word;
  A1: array[0..0] of Byte;
  I: Integer;
  W1: Word;
begin
  A1[0] := 1;
  I := 2;
  W1 := 3;
end.
"""
out = dosbox.compile_make("7.01", {"OI": SRC}, "OI", timeout=600)
if "OI.EXE" not in out:
    print("REJECTED", out.get("OI.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["OI.EXE"])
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
