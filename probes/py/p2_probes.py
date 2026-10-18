"""TPC 7.0 codegen probes for the P2 statement patterns.

P2A: if s = 'lit' then if w1 = w2 then w1 := 0
P2B: writeln(t, 'lit')
Compare the generated instruction SHAPES with the BOMBKI P2 bytes
(mov di,ds-var / mov di,const / lcall 09D7 / jne, and the
writeln triad 701/5DD/291). Helper offsets will differ (different
System subset); only shapes must match.
"""
import sys

sys.path.insert(0, ".")
sys.path.insert(0, "tests")

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz

P2A = """program P2APRB;
var
  G0564: string;
  G0668: Word;
  G01D6: Word;
procedure P2A;
const
  C0 = 'ZABIJ OWCZAREK';
begin
  if G0564 = C0 then
    if G0668 = G01D6 then
      G0668 := 0;
end;
begin
  P2A;
end.
"""

P2B = """program P2BPRB;
var
  G07A2: Text;
procedure P2B;
const
  C1 = 'GDY NAGLE!!!! NIEBIOSA SIE OTWIERAJA';
begin
  writeln(G07A2, C1);
end;
begin
  P2B;
end.
"""

out = dosbox.compile_all("7.0", {"P2APRB": P2A, "P2BPRB": P2B})
for name in ("P2APRB", "P2BPRB"):
    exe = out.get(name + ".EXE")
    log = out.get(name + ".LOG", b"")
    if exe is None:
        print(f"{name}: COMPILE FAILED")
        print(log.decode("latin1")[:500])
        continue
    mz = parse_mz(exe)
    print(f"=== {name}: {len(exe)} bytes, ip={mz.ip:#x}")
    insns = disassemble(mz.image, 0, set())
    # print from entry to entry+160 bytes
    for ins in insns:
        if mz.ip <= ins.addr < mz.ip + 220:
            print(f"  {ins.addr:04x} {ins.text}")
