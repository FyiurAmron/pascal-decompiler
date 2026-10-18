"""Probe (TODO item 4): is the System helper offset program-dependent?

The same `if S = 'lit'` statement compiled to System+058A in a minimal
program but to System+09D7 in BOMBKI.  TPC appears to link only the
System blocks a program references, so the offsets shift with the set of
routines used.  This compiles the statement next to a much wider set of
System calls and checks where the equality helper lands.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

SRC = """program EQPC;
var G1: string;
    GW: Word;
    GV: LongInt;
    GS: string[20];
    GP: string[80];
procedure Use;
var E: Integer;
begin
  Writeln(GW);
  Val('123', GV, E);
  Str(GW, GS);
  GP := Copy(G1, 2, 3) + Concat(GS, 'x');
  GW := Pos(GS, G1) + Length(GP) + ParamCount;
end;
procedure P;
begin
  if G1 = 'HELLO' then GW := 1;
end;
begin
  Use;
  P;
end.
"""

out = dosbox.compile_all("7.0", {"EQPC": SRC}, timeout=600)
exe = out.get("EQPC.EXE")
if exe is None:
    log = out.get("EQPC.LOG", b"").decode("latin1", "replace")
    print(f"EQPC: REJECTED {log}")
    raise SystemExit(1)
Path("build/tmp/EQPC.EXE").write_bytes(exe)
mz = parse_mz(exe)
art, split, _, _, relocs = analyse(exe)
print(f"EQPC: file {len(exe)} image {len(mz.image):#x} ip {mz.ip:#x}")
spans = _procedure_spans(split.pre_entry)
for k, (s, e) in enumerate(spans):
    insns = disassemble(split.pre_entry[s:e], s, set(relocs))
    print(f"  span {k}: {s:#x}..{e:#x}")
    for i in insns:
        if i.far_call and i.far_call[1] != 0x2CD:
            print(f"      call {i.far_call[0]:#x}:{i.far_call[1]:#x}")
# where does the equality body sit now?
pat = bytes.fromhex("fc8bdc8cda36c577")
i = 0
while True:
    j = mz.image.find(pat, i)
    if j < 0:
        break
    print(f"equality-body at image {j:#x}")
    i = j + 1
