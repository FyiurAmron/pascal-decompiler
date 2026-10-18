"""Map TPC 7.01 global layout allocator completely."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program MA;
var
  W0: Word;
  B1: Byte;
  W1: Word;
  A1: array[0..2] of Byte;
  B2: Byte;
  A2: array[0..0] of Byte;
  S1: string[12];
  W2: Word;
  B3: Byte;
  A3: array[0..3] of Byte;
  W3: Word;
  G: Word;
begin
  B1 := 1;
  W1 := 2;
  A1[0] := 3;
  A1[2] := 4;
  B2 := 5;
  A2[0] := 6;
  if S1 = 'xx' then G := 7;
  W2 := 8;
  B3 := 9;
  A3[0] := 10;
  A3[3] := 11;
  W3 := 12;
end.
"""
out = dosbox.compile_make("7.01", {"MA": SRC}, "MA", timeout=600)
if "MA.EXE" not in out:
    print("REJECTED", out.get("MA.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["MA.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xbf") + b"(..)" + re.escape(b"\x1e\x57"), code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movdi cs+{m.start():04X}: di=0x{v:04X}")
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movw cs+{m.start():04X}: [{v:04X}]")
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movb cs+{m.start():04X}: [{v:04X}]")
