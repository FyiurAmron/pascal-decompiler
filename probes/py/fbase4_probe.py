"""Probe: one main-block Pascal assignment among asm - does the base move?"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse

PURE_ASM = """program FBASE5;
var T: Text; GW, GW2: Word; S: string;
begin
  Assign(T, 'X');
  Reset(T);
  asm
    mov word ptr [GW], 10
    mov word ptr [GW2], 20
  end;
  Readln(T, S);
  Writeln(T, S, GW);
end.
"""

ONE_STMT = """program FBASE6;
var T: Text; GW, GW2: Word; S: string;
begin
  Assign(T, 'X');
  Reset(T);
  asm
    mov word ptr [GW], 10
  end;
  GW2 := 20;
  asm
  end;
  Readln(T, S);
  Writeln(T, S, GW);
end.
"""

out = dosbox.compile_all("7.01", {"FBASE5": PURE_ASM, "FBASE6": ONE_STMT},
                         timeout=600)
for n in ("FBASE5", "FBASE6"):
    exe = out.get(n + ".EXE")
    if exe is None:
        log = out.get(n + ".LOG", b"").decode("latin1", "replace")
        print(n, "REJECTED", log[:200])
        continue
    _, split, _, _, _ = analyse(exe)
    raw = b"".join(i.raw for i in split.body)
    found = []
    for i in disassemble(raw, 0, set()):
        if i.raw[:2] == b"\xC7\x06":
            found.append(int.from_bytes(i.raw[2:4], "little"))
    print(n, "body stores ->", ["%#06x" % a for a in found])
