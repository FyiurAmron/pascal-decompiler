"""Probe (TODO item 5): `call Proc` inside an assembler procedure.

Cross-piece near calls are `db` data today because an `assembler;`
procedure cannot hold a Pascal statement (Error 162: ASM expected).
This measures whether the assembler accepts a call to a procedure
declared earlier and whether it encodes as the original's 3-byte
`E8 rel16`.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

D = """program CALLD;
{$S-}
procedure Q; assembler;
asm
  mov ax, 1234h
end;
procedure P; assembler;
asm
  mov bx, 1
  call Q
  mov bx, 2
end;
begin
  P;
  Q;
end.
"""

E = """program CALLE;
{$S-}
procedure Q; assembler;
asm
  mov ax, 1234h
end;
procedure P; assembler;
asm
  mov bx, 1
  call far Q
  mov bx, 2
end;
begin
  P;
  Q;
end.
"""

out = dosbox.compile_all("7.0", {"CALLD": D, "CALLE": E}, timeout=600)
for name in ("CALLD", "CALLE"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        lines = [ln.strip() for ln in log.splitlines() if "Error" in ln]
        print(f"{name}: REJECTED {lines or log.strip()[:200]}")
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    _, split, _, _, relocs = analyse(exe)
    mz = parse_mz(exe)
    print(f"{name}: file {len(exe)} image {len(mz.image):#x} ip {mz.ip:#x}")
    for s, e in _procedure_spans(split.pre_entry):
        chunk = split.pre_entry[s:e]
        print(f"   span {s:#06x}..{e:#06x} ({e - s} bytes): {chunk.hex()}")
        for i in disassemble(chunk, s, set(relocs)):
            extra = f" -> {i.branch_target:#x}" if i.branch_target is not None else ""
            print(f"       {i.addr:#07x} {i.raw.hex():12} {i.text}{extra}")
