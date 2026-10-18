"""Check TPC 7.0 System helper offsets (StrEqual, StackCheck)."""
import sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

SRC = """program HH;
var S: string;
    G: Word;
begin
  S := 'abc';
  if S = 'abd' then G := 1;
end.
"""
for ver in ("7.0", "7.01"):
    out = dosbox.compile_make(ver, {"HH": SRC}, "HH", timeout=600)
    if "HH.EXE" not in out:
        print(ver, "REJECTED",
              out.get("HH.LOG", b"")[-200:].decode("latin1", "replace"))
        continue
    mz = parse_mz(out["HH.EXE"])
    img = mz.image
    lo = mz.cs * 16
    code = img[lo:]
    calls = [(m.start(), m.group(0).hex()) for m in re.finditer(b"\x9a....", code)]
    print(ver, "far calls:", [(f"{a:04X}", h) for a, h in calls])
