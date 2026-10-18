"""Probe (TODO item 4): Pascal statements inside an assembler procedure.

The pre-entry is emitted as `assembler` procedures (no frame glue, a
RET appended). Converting a site to `Gxxxx := N;` needs those
statements to live in the same procedure, so the question is whether
TP 7.0 lets an assembler procedure mix asm blocks and Pascal
statements, and what bytes that costs (no frame? RET kept?).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

ASSTMT = """program ASSTMT;
var GW: Word;
    GL: LongInt;
procedure P;
assembler;
asm
  nop
end;
  GW := 10;
asm
  nop
end;
  GL := 1000;
asm
  ret
end;
begin
  P;
  Writeln(GW, ' ', GL);
end.
"""

ASMONLY = """program ASMONLY;
var GW: Word;
procedure P;
assembler;
asm
  nop
  mov word ptr [GW], 10
end;
begin
  P;
end.
"""


def dump(name, exe):
    _, split, _, _, relocs = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    print(f"{name}: {len(spans)} spans")
    out = []
    for s, e in spans:
        raw = split.pre_entry[s:e]
        print(f"  @{s:#06x}..{e:#06x} {raw.hex()}")
        print(f"    {' ; '.join(i.text for i in disassemble(raw, s, set(relocs)))}")
        out.append(raw)
    return out


out = dosbox.compile_all("7.0", {"ASSTMT": ASSTMT, "ASMONLY": ASMONLY},
                         timeout=600)
for name in ("ASSTMT", "ASMONLY"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = next((l.strip() for l in log.splitlines() if "Error" in l),
                   "(no Error line)")
        print(f"{name}: REJECTED  {err}")
        continue
    dump(name, exe)
