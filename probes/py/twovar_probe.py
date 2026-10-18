"""Two global var blocks: layout effect?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program TB;
var
  W0: Word;
  A: array[0..9] of Byte;
var F: Text;
procedure P;
begin
  Rewrite(F);
  A[0] := 1;
  A[9] := 2;
  Close(F);
end;
begin
  P;
end.
"""
out = dosbox.compile_make("7.01", {"TB": SRC}, "TB", timeout=600)
if "TB.EXE" not in out:
    print("REJECTED", out.get("TB.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["TB.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xc6\x06") + b"(..)(.)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movb [{v:04X}] := {m.group(2)[0]}")
