"""Probe (TODO item 5): a real Pascal call inside an assembler procedure.

Cross-piece near calls are emitted as `db` data today.  This measures
the shape a converted call needs: whether an `assembler;` procedure may
carry a `begin ... end;` body with an asm statement, a Pascal call and
another asm statement, whether it stays frameless with one appended
RET, and whether a call to a piece declared later needs `forward`.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

A = """program CALLA;
{$S-}
procedure Q; assembler;
forward;
procedure P; assembler;
begin
  asm
    mov bx, 1
  end;
  Q;
  asm
    mov bx, 2
  end;
end;
procedure Q; assembler;
asm
  mov ax, 1234h
end;
begin
  P;
  Q;
end.
"""

B = """program CALLB;
{$S-}
procedure Q; assembler;
asm
  mov ax, 1234h
end;
procedure P; assembler;
begin
  asm
    mov bx, 1
  end;
  Q;
  asm
    mov bx, 2
  end;
end;
begin
  P;
  Q;
end.
"""

C = """program CALLC;
{$S-}
procedure Q; assembler;
asm
  mov ax, 1234h
end;
procedure P; assembler;
asm
  mov bx, 1
end;
begin
  P;
  Q;
end.
"""


def show(tag, exe):
    mz_data = exe
    art, split, system_seg, labels, relocs = analyse(mz_data)
    from tpdecomp.mz import parse_mz
    mz = parse_mz(mz_data)
    print(f"{tag}: file {len(exe)} image {len(mz.image):#x} ip {mz.ip:#x} "
          f"spans {len(split.pre_entry)} bytes pre-entry")
    for s, e in _procedure_spans(split.pre_entry):
        chunk = split.pre_entry[s:e]
        insns = disassemble(chunk, s, set(relocs))
        print(f"   span {s:#06x}..{e:#06x} ({e - s} bytes): {chunk.hex()}")
        for i in insns:
            extra = f" -> {i.branch_target:#x}" if i.branch_target is not None else ""
            print(f"       {i.addr:#07x} {i.raw.hex():12} {i.text}{extra}")


out = dosbox.compile_all("7.0", {"CALLA": A, "CALLB": B, "CALLC": C}, timeout=600)
for name in ("CALLA", "CALLB", "CALLC"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        lines = [ln.strip() for ln in log.splitlines() if "Error" in ln]
        print(f"{name}: REJECTED {lines or log.strip()[:200]}")
        continue
    Path(f"build/tmp/{name}.EXE").write_bytes(exe)
    show(name, exe)
