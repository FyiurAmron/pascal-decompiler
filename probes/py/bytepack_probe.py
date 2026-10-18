"""Do 1-byte globals pack?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program BB;
var
  W0: Word;
  B1: Byte;
  B2: Byte;
  W1: Word;
  G: Word;
begin
  B1 := 1;
  B2 := 2;
  W1 := 3;
  if B1 = B2 then G := 4;
end.
"""
out = dosbox.compile_make("7.01", {"BB": SRC}, "BB", timeout=600)
if "BB.EXE" not in out:
    print("REJECTED", out.get("BB.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["BB.EXE"])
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
