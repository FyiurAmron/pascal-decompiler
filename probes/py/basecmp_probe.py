"""Does a StrEqual compare flip TPC data base to 0x52?"""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program SC;
var
  S: string[20];
  W0: Word;
  G: Word;
begin
  S := 'abc';
  if S = 'abd' then G := 1;
  W0 := 2;
end.
"""
out = dosbox.compile_make("7.01", {"SC": SRC}, "SC", timeout=600)
if "SC.EXE" not in out:
    print("REJECTED", out.get("SC.LOG", b"")[-400:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["SC.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:]
for m in re.finditer(re.escape(b"\xc7\x06") + b"(..)", code):
    v = int.from_bytes(m.group(1), "little")
    if v < 0x400:
        print(f"    movw cs+{m.start():04X}: [{v:04X}]")
