"""Probe TPC 7.01 odd-size global layout: string[101] after Word, 1-byte array."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program LO;
var
  W0: Word;
  S: string[101];
  W1: Word;
  B: array[0..0] of Byte;
  W2: Word;
  G: Word;
begin
  if S = 'xx' then G := 1;
  W1 := 2;
  W2 := 3;
end.
"""
out = dosbox.compile_make("7.01", {"LO": SRC}, "LO", timeout=600)
if "LO.EXE" not in out:
    print("REJECTED", out.get("LO.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["LO.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
print("mov-di-ds sites:")
for m in re.finditer(b"\xbf(..)\x1e\x57", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    cs+{m.start():04X}: di=0x{v:04X}")
print("mov-word-imm sites:")
for m in re.finditer(b"\xc7\x06(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    cs+{m.start():04X}: [{v:04X}]")
