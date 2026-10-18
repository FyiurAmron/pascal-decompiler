"""Probe: dump C1/C2/C3/C4 fully to map System offsets vs usage set."""
import re
import sys
from pathlib import Path

sys.path.insert(0, "tests")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from dosbox import compile_all

COMMON_HEAD = """program %s;
var
  x, y: string;
  w, v: word;
  f: Text;
begin
  if x = 'LIT' then w := 1;
"""

VARIANTS = {
    "C1": COMMON_HEAD % "C1" + "end.\n",
    "C2": (COMMON_HEAD % "C2"
           + "  if x < 'AAA' then w := 2;\nend.\n"),
    "C3": (COMMON_HEAD % "C3"
           + "  writeln(f, 'BBB');\nend.\n"),
    "C4": (COMMON_HEAD % "C4"
           + "  Str(w, y);\n  Move(x, y, 4);\nend.\n"),
}

res = compile_all("7.0", VARIANTS)
for name in VARIANTS:
    key = name + ".EXE"
    if key not in res:
        print(name, "FAILED", res.get(name + ".LOG", b"")[:300])
        continue
    mz = parse_mz(res[key])
    lo, hi = main_segment(mz)
    insns = disassemble(mz.image[lo:hi], lo, mz.reloc_linear())
    print("=== %s main=%06X..%06X ss=%04X ===" % (name, lo, hi, mz.ss))
    for i in insns:
        print("  %06X: %-24s | %s" % (i.addr, i.raw.hex(), i.text))
