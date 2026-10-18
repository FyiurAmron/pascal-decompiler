"""Probe (TODO item 4): does TPC append a RET to a data-only
`assembler;` procedure?

The pre-entry pieces are `[string records][procedure]`; converting a
procedure to a plain one (so it can host `Gxxxx := N;`) needs its
records to sit in the *previous* assembler procedure, since TPC puts
a plain procedure's frame first. The very first piece has no
previous procedure, so its records need a data-only procedure - and
one that emits no appended RET byte, or every later relocation site
shifts.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

DATAONLY = """program DATAONLY;
var G: Word;
procedure D;
assembler;
asm
  db 41h, 42h, 43h
end;
procedure P;
{$S-}
begin
  asm
    nop
  end;
  G := 7;
end;
begin
  D;
  P;
end.
"""

ASMTHENJMP = """program ASMTHENJMP;
var G: Word;
procedure D;
assembler;
asm
  db 41h
  jmp P
end;
procedure P;
{$S-}
begin
  asm
    nop
  end;
  G := 7;
end;
begin
  D;
end.
"""


def dump(name, exe):
    _, split, _, _, relocs = analyse(exe)
    for s, e in _procedure_spans(split.pre_entry):
        raw = split.pre_entry[s:e]
        print(f"  @{s:#06x}..{e:#06x} {raw.hex()}")
        print(f"    {' ; '.join(i.text for i in disassemble(raw, s, set(relocs)))}")


out = dosbox.compile_all("7.0", {"DATAONLY": DATAONLY, "ASMTHENJMP": ASMTHENJMP},
                         timeout=600)
for name, src in (("DATAONLY", DATAONLY), ("ASMTHENJMP", ASMTHENJMP)):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"{name}: REJECTED {err[:1] or [log[-160:]]}")
        continue
    print(f"{name}: OK")
    dump(name, exe)
