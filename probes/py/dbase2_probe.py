"""Probe: data base via analyse() split bodies (no linear-sweep phantoms)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import analyse

TMPL = """program %s;
var T: Text; GW, GW2: Word; S: string;
%s
begin
  Assign(T, 'X');
%s
end.
"""

ASM_MAIN = """  asm
    mov word ptr [GW], 10
    mov word ptr [GW2], 20
  end;"""
STMT_MAIN = """  GW := 10;
  GW2 := 20;"""
FILE_OPS = """  Reset(T);
  Readln(T, S);
  Writeln(T, S);"""

CASES = {
    "DC_ASM": TMPL % ("DC_ASM", "", ASM_MAIN + "\n" + FILE_OPS),
    "DC_STMT": TMPL % ("DC_STMT", "", STMT_MAIN + "\n" + FILE_OPS),
}


def stores(exe):
    _, split, _, _, _ = analyse(exe)
    out = []
    for i in split.body:
        if i.mnemonic == "mov" and i.raw[:2] == b"\xC7\x06":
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
