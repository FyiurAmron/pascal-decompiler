"""Probe: exact codegen for `x := 'literal'` assignments, incl. far-call target."""
import re
import sys
from pathlib import Path

sys.path.insert(0, "tests")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from dosbox import compile_all

PROBE = """program P1;
var
  a: string;
  b: string;
begin
  a := 'AAAAAAAAAAAAAAAA';
  b := 'BBBBBBBBBBBBBBBB';
end.
"""

res = compile_all("7.0", {"P1": PROBE})
if "P1.EXE" not in res:
    for k, v in res.items():
        print(k, v[:400])
    sys.exit(1)

data = res["P1.EXE"]
mz = parse_mz(data)
print("relocs:", ["%04X" % t for t in sorted(mz.reloc_targets())])
lo, hi = main_segment(mz)
print("main segment: %06X..%06X" % (lo, hi))
insns = disassemble(mz.image[lo:hi], lo, mz.reloc_linear())
for i in insns:
    print("  %06X: %-40s | %s" % (i.addr, i.raw.hex(), i.text))
