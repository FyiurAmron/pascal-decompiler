"""Probe (TODO item 5): a call to `Proc + offset` in BASM.

A block's procedure enters at its const run, while the original code
calls the span start after that run, so a converted near call needs an
offset into the procedure. This measures whether TPC's assembler folds
`Proc + K` into the rel16 and what it encodes to.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse
from tpdecomp.disasm import disassemble

F = """program CALLF;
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
  call Q + 2
  mov bx, 2
end;
begin
  P;
  Q;
end.
"""

G = """program CALLG;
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
  call Q+2
  mov bx, 2
end;
begin
  P;
  Q;
end.
"""

out = dosbox.compile_all("7.0", {"CALLF": F, "CALLG": G}, timeout=600)
for name in ("CALLF", "CALLG"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        lines = [ln.strip() for ln in log.splitlines() if "Error" in ln]
        print(f"{name}: REJECTED {lines or log.strip()[:200]}")
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    _, split, _, _, relocs = analyse(exe)
    print(f"{name}: pre-entry {len(split.pre_entry)} bytes")
    for i in disassemble(split.pre_entry, 0, set(relocs)):
        extra = f" -> {i.branch_target:#x}" if i.branch_target is not None else ""
        print(f"       {i.addr:#07x} {i.raw.hex():12} {i.text}{extra}")
