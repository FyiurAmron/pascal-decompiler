"""Even-size array at odd start: pad or exact?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program EO;
var
  W: Word;
  B1: Byte;
  A2: array[0..1] of Byte;
  W1: Word;
begin
  B1 := 1;
  A2[0] := 2;
  A2[1] := 3;
  W1 := 4;
end.
"""
out = dosbox.compile_make("7.01", {"EO": SRC}, "EO", timeout=600)
if "EO.EXE" not in out:
    print("REJECTED", out.get("EO.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["EO.EXE"])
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
