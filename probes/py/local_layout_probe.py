"""Probe TPC 7.01 near-procedure local layout and checked prologues.

Declares locals of every relevant kind (byte/word/string/array,
several orders) in separate near procedures of one program, then
dumps each procedure's prologue bytes and the [bp-N] offsets of
its accesses. Facts needed by the [bp-N] splice: exact frame
size, offset assignment order, byte packing/alignment, and the
{$S+} prologue shape for SIZE > 0.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.mz import parse_mz

from _local_layout_src import SRC

Path("build/tmp/lp_src.pas").write_text(SRC)
out = dosbox.compile_make("7.01", {"LP": SRC}, "LP", timeout=600)
if "LP.EXE" not in out:
    print("REJECTED", out.get("LP.LOG", b"")[-500:].decode("latin1", "replace"))
    raise SystemExit(1)
mz = parse_mz(out["LP.EXE"])
img = mz.image
lo = mz.cs * 16
code = img[lo:lo + 0x3000]
# find all 55 89 E5 prologues
import re
prologs = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
print(f"found {len(prologs)} prologues")
for p in prologs:
    print(f"--- prologue at cs+{p:04X}: {code[p:p+14].hex(' ')}")
