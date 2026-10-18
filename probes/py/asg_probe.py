"""Probe (TODO item 4): does `GS := 'literal'` in native Pascal reproduce
BOMBKI's helper-call shape, and where does TPC put the literal?

BOMBKI's original form is:
  mov di, <global>; push ds; push di
  mov di, <lit>;    push cs; push di
  lcall 1C71:09D7
with the literal pool sitting immediately before the procedure's frame.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

# Two procedures, each assigning its own literal to its own global.
SRC = """program ASG1;
var G1, G2: string;
procedure B;
begin
  G1 := 'HELLO';
end;
procedure C;
begin
  G2 := 'WORLD!!';
end;
begin
  B;
  C;
end.
"""

# The same assignment inline in the main block (no procedure).
SRC_MAIN = """program ASG2;
var G1: string;
begin
  G1 := 'HELLO';
end.
"""

# The literal used as a call argument instead of an assignment target.
SRC_ARG = """program ASG3;
var G1: string;
procedure Use(const s: string; var r: Word);
begin
  r := Length(s);
end;
procedure B;
begin
  Use('HELLO', G1);
end;
begin
  B;
end.
"""


def dump(name, exe):
    from tpdecomp.mz import parse_mz
    mz = parse_mz(exe)
    art, split, _, _, relocs = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    pe = split.pre_entry
    print(f"{name}: ip={mz.ip:#x}, pre_entry {len(pe)} B, "
          f"{len(spans)} spans")
    for lit in (b"HELLO", b"WORLD!!"):
        at = pe.find(lit)
        if at >= 0:
            print(f"  literal {lit!r} at {at:#06x}, "
                  f"len byte {pe[at - 1]:#04x} at {at - 1:#06x}")
    for i, (s, e) in enumerate(spans):
        insns = disassemble(pe[s:e], s, set(relocs))
        print(f"  span {i} @{s:#06x}..{e:#06x} ({e - s} B)")
        for x in insns:
            print(f"    {x.addr:#06x} {x.raw.hex():16} {x.text}"
                  f"{' [reloc]' if x.reloc else ''}")


out = dosbox.compile_all("7.0", {"ASG1": SRC, "ASG2": SRC_MAIN,
                                 "ASG3": SRC_ARG}, timeout=600)
for name in ("ASG1", "ASG2", "ASG3"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = next((l.strip() for l in log.splitlines() if "Error" in l),
                   "(no Error line)")
        print(f"{name}: REJECTED  {err}")
        continue
    dump(name, exe)
