"""Probe: what makes TPC start program data at 52h vs 50h?"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import _procedure_spans, analyse

TMPL = """program %s;
var T: Text; GW: Word; S: string;
%s
begin
  Assign(T, 'X');
%s
end.
"""

ASM_MAIN = """  asm
    mov word ptr [GW], 10
  end;"""
STMT_MAIN = """  GW := 10;"""
FILE_OPS = """  Reset(T);
  Readln(T, S);
  Writeln(T, S);"""
NO_OPS = """"""

CASES = {
    "DB_ASM": TMPL % ("DB_ASM", "", ASM_MAIN + "\n" + FILE_OPS),
    "DB_STMT": TMPL % ("DB_STMT", "", STMT_MAIN + "\n" + FILE_OPS),
    "DB_ASM_NOFILE": TMPL % ("DB_ASM_NOFILE", "", ASM_MAIN),
    "DB_STMT_NOFILE": TMPL % ("DB_STMT_NOFILE", "", STMT_MAIN),
}


def stores(exe):
    _, split, _, _, _ = analyse(exe)
    raw = b"".join(i.raw for i in split.body)
    out = []
    for i in disassemble(raw, 0, set()):
        if i.raw[:2] == b"\xC7\x06":
            out.append(int.from_bytes(i.raw[2:4], "little"))
    return out


out = dosbox.compile_all("7.01", CASES, timeout=600)
for name in CASES:
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print(name, "REJECTED", log[:150])
        continue
    print(name, "stores ->", ["%#06x" % a for a in stores(exe)])
