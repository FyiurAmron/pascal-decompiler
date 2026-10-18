"""Probe (TODO item 4), series 5: where does TPC 7.0 put a hoisted
string literal, and what does the reference cost?

Series 4 showed a procedure-level *typed constant* lands in the DATA
segment (data offset 2), while a string literal argument is hoisted
into the CODE segment (CONSTP's 'TAIL' at code offset 0x18A, past its
procedure). The pre-entry records are code-segment strings referenced
as `mov di, off; push cs; push di`, so the question is whether a
hoisted literal's position can be made to match the original's
interleaved layout - i.e. literals emitted before the procedure that
uses them, one run per procedure.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

# Two procedures, each writing its own literal: does the layout come
# out as [P1 literal][P1][P2 literal][P2]?
TWO = """program TWO;
var G: string[40];
procedure P1;
begin
  Writeln('AAAA');
  Writeln(G, 'BBBB');
end;
procedure P2;
begin
  Writeln('CCCC');
  Writeln(G, 'DDDD');
end;
begin
  P1;
  P2;
  Writeln(G);
end.
"""

# One procedure, two literals in one statement: order and padding.
ONE = """program ONE;
var G: string[40];
procedure P1;
begin
  Writeln(G, 'AAAA');
  Writeln(G, 'BBBB');
end;
begin
  P1;
  Writeln(G);
end.
"""

# Writeln of a literal only (no variable): the cheapest shape.
LITONLY = """program LITONLY;
procedure P1;
begin
  Writeln('EEEE');
end;
begin
  P1;
end.
"""


def dump(name, exe, limit=0x240):
    _, split, _, _, relocs = analyse(exe)
    pre = split.pre_entry
    print(f"  pre-entry {len(pre)} bytes; spans "
          f"{[(hex(s), hex(e)) for s, e in _procedure_spans(pre)]}")
    for s, e in _procedure_spans(pre):
        raw = pre[s:e]
        print(f"  @{s:#06x}..{e:#06x} {raw.hex()}")
        print(f"    {' ; '.join(i.text for i in disassemble(raw, s, set(relocs)))}")
    print(f"  head {pre[:min(limit, len(pre))].hex()}")
    print(f"  tail {pre[max(0, len(pre) - limit):].hex()}")


out = dosbox.compile_all("7.0", {"TWO": TWO, "ONE": ONE, "LITONLY": LITONLY},
                         timeout=600)
for name in ("TWO", "ONE", "LITONLY"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"{name}: REJECTED {err[:1] or [log[-200:].replace(chr(10), ' | ')]}")
        continue
    print(f"{name}: OK")
    dump(name, exe)
