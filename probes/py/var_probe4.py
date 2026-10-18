"""Probe: map Pascal constructs to call targets.
Goal: find which statement generates lcall 9D7 (pattern A) and the
701/5DD/291 triad (pattern B) seen in BOMBKI's P2."""
import sys
from pathlib import Path

sys.path.insert(0, "tests")
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from dosbox import compile_all

PROBE = """program P4;
var
  x, y: string;
  xs: string[40];
  w, v: word;
  f: Text;

procedure P;
begin
  if x <> 'LIT01' then w := 1;
  if x < 'LIT02' then w := 2;
  if x > 'LIT03' then w := 3;
  if (x = 'LIT04') and (w = v) then w := 4;
  if xs = 'LIT05' then w := 5;
  if x = 'GDY NAGLE!!!! NIEBIOSA SIE OTWIERAJA' then w := 6;
  write(f, 'LIT06');
  writeln(f, 'LIT07');
  write(f, 'LIT08', w);
  x := y + 'LIT09';
  Str(w, x);
  x := '';
end;

begin
  P;
end.
"""

res = compile_all("7.0", {"P4": PROBE})
if "P4.EXE" not in res:
    for k, v in res.items():
        print(k, v[:600])
    sys.exit(1)

mz = parse_mz(res["P4.EXE"])
lo, hi = main_segment(mz)
insns = disassemble(mz.image[lo:hi], lo, mz.reloc_linear())
for i in insns:
    print("  %06X: %-24s | %s" % (i.addr, i.raw.hex(), i.text))
