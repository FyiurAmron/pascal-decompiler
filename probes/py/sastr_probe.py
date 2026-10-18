"""Probe: stock TPC 7.01 string assign/concat lowering (cores + pops)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
SRC = """program SASTR;
var S, T, U: string;
begin
  S := T;
  S := 'lit';
  S := T + U;
end.
"""
out = dosbox.compile_all("7.01", {"SASTR": SRC}, timeout=600)
exe = out.get("SASTR.EXE")
if exe is None:
    print("REJECTED", out.get("SASTR.LOG", b"")[-300:])
else:
    mz = parse_mz(exe)
    base = mz.cs * 16
    img = mz.image[base:]
    relocs = {o for (s, o) in mz.relocs if s == mz.cs}
    insns = disassemble(img, 0, relocs)
    for n, i in enumerate(insns):
        if i.mnemonic == "lcall" and i.far_call is not None:
            print(f"--- lcall @{i.addr:04X} -> seg={i.far_call[0]:04X} off={i.far_call[1]:04X}")
            for k in range(max(0, n-8), n):
                j = insns[k]
                print(f"    {j.addr:04X}: {j.raw.hex():<14} {j.text}")
