"""Probe: which Pascal constructs generate pattern A (lcall 9D7; jne) and
pattern B (lcall 701; 5DD; 291)? Compile candidates and dump call targets."""
import re
import sys
from pathlib import Path

sys.path.insert(0, "tests")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from dosbox import compile_all

PROBE = """program P3;
var
  x, y: string;
  w: word;

procedure P;
begin
  if x = 'literal1' then
    w := 1;
  if 'literal2' = x then
    w := 2;
  x := 'literal3';
  Insert('literal4', x, 0);
  Move(y, x, 1);
  Delete(x, 1, 1);
end;

begin
  P;
end.
"""

res = compile_all("7.0", {"P3": PROBE})
if "P3.EXE" not in res:
    for k, v in res.items():
        print(k, v[:600])
    sys.exit(1)

mz = parse_mz(res["P3.EXE"])
lo, hi = main_segment(mz)
insns = disassemble(mz.image[lo:hi], lo, mz.reloc_linear())
for i in insns:
    print("  %06X: %-24s | %s" % (i.addr, i.raw.hex(), i.text))
