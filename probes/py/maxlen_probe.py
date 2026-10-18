"""Probe: maxlen push for `S20 := 'lit'` vs `Insert('lit', S, N)` (TPC 7.01)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
SRC = """program MAXLEN;
type S20 = string[20];
var S: string; V20: S20;
begin
  S := 'abcdefgh';
  V20 := 'abcdefgh';
  Insert('abcdefgh', S, 70);
  Insert('abcdefgh', V20, 5);
end.
"""
out = dosbox.compile_all("7.01", {"MAXLEN": SRC}, timeout=600)
exe = out.get("MAXLEN.EXE")
if exe is None:
    print("REJECTED", out.get("MAXLEN.LOG", b"")[-300:])
else:
    mz = parse_mz(exe)
    img = mz.image[mz.cs * 16:]
    relocs = {o for (s, o) in mz.relocs if s == mz.cs}
    insns = disassemble(img, 0, relocs)
    for n, i in enumerate(insns):
        if i.mnemonic == "lcall" and i.far_call is not None:
            print(f"--- lcall @{i.addr:04X}")
            for k in range(max(0, n-9), n + 1):
                mark = ">>>" if k == n else "   "
                print(f"    {mark} {insns[k].addr:04X}: {insns[k].raw.hex():<14} {insns[k].text}")
