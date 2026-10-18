"""Probe: does a bare absolute `call imm16` in BASM assemble as
E8 rel16 computed against the current offset (the encoding a
near call to another procedure's span start needs when the
pseudo-unit bridge leaves it raw)?
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse
from tpdecomp.disasm import disassemble

F = """program CALLABS;
{$S-}
procedure Q; assembler;
asm
  nop
  nop
  mov ax, 1234h
end;
procedure P; assembler;
asm
  mov bx, 1
  call 0000h
  mov bx, 2
end;
begin
  P;
  Q;
end.
"""

out = dosbox.compile_all("7.0", {"CALLABS": F}, timeout=600)
exe = out.get("CALLABS.EXE")
if exe is None:
    log = out.get("CALLABS.LOG", b"").decode("latin1", "replace")
    print("REJECTED:", [ln.strip() for ln in log.splitlines() if "Error" in ln]
          or log.strip()[:300])
    sys.exit(0)
Path("build/tmp/CALLABS.EXE").write_bytes(exe)
_, split, _, _, relocs = analyse(exe)
print(f"pre-entry {len(split.pre_entry)} bytes")
for i in disassemble(split.pre_entry, 0, set(relocs)):
    extra = f" -> {i.branch_target:#x}" if i.branch_target is not None else ""
    print(f"  {i.addr:#07x} {i.raw.hex():12} {i.text}{extra}")
