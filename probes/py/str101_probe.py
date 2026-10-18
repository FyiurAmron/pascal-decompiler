"""Isolate short-string[101] global footprint."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program ST;
var
  W0: Word;
  S1: string[101];
  S2: string[101];
  S3: string[101];
  W1: Word;
  G: Word;
begin
  if S1 = 'xx' then G := 1;
  if S2 = 'yy' then G := 2;
  if S3 = 'zz' then G := 3;
  W1 := 4;
end.
"""
out = dosbox.compile_make("7.01", {"ST": SRC}, "ST", timeout=600)
if "ST.EXE" not in out:
    print("REJECTED", out.get("ST.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["ST.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
print("mov-di-ds sites:")
for m in re.finditer(re.escape(bytes([0xbf])) + b"(..)" + re.escape(bytes([0x1e, 0x57])), code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    cs+{m.start():04X}: di=0x{v:04X}")
print("mov-word-imm4:")
for m in re.finditer(b"\xc7\x06(..)\x04\x00", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    cs+{m.start():04X}: [{v:04X}]")
