"""Probe: does a Pascal (vs assembler) word store move TPC's data base?"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import _procedure_spans, analyse

ASM = """program FBASE1;
var T: Text; GW: Word; S: string;
procedure P;
assembler;
asm
  mov word ptr [GW], 10
end;
begin
  P;
  Assign(T, 'X');
  Reset(T);
  Readln(T, S);
  Writeln(T, S);
end.
"""

PAS = """program FBASE2;
var T: Text; GW: Word; S: string;
procedure P;
begin
  GW := 10;
end;
begin
  P;
  Assign(T, 'X');
  Reset(T);
  Readln(T, S);
  Writeln(T, S);
end.
"""

out = dosbox.compile_all("7.01", {"FBASE1": ASM, "FBASE2": PAS}, timeout=600)
for n in ("FBASE1", "FBASE2"):
    exe = out.get(n + ".EXE")
    if exe is None:
        log = out.get(n + ".LOG", b"").decode("latin1", "replace")
        print(n, "REJECTED", log[:200])
        continue
    _, split, _, _, _ = analyse(exe)
    found = []
    for s, e in _procedure_spans(split.pre_entry):
        for i in disassemble(split.pre_entry[s:e], s, set()):
            if i.raw[:2] == b"\xC7\x06":
                found.append(int.from_bytes(i.raw[2:4], "little"))
    print(n, "span stores ->", ["%#06x" % a for a in found])
    raw = split.pre_entry
    idx = raw.find(b"\xC7\x06")
    print(n, "raw first C706 at", hex(idx) if idx >= 0 else None,
          raw[idx:idx + 6].hex() if idx >= 0 else "")
