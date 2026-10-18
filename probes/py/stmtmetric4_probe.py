"""Probe (TODO item 4), series 4: two questions.

1. Metric additivity: is the wrapper/block charge a fixed per-block
   cost? Series 3 measured one `asm nop end;` block at 8.557 units
   (1 byte + 1.5 line + 6.06 block). Two nops per block should then
   cross at 32760 / (8.557 + 2.5) = 2966.4, i.e. fail at block 2967.

2. Procedure-level constants - the load-bearing question for pre-entry
   conversion. TPC emits a procedure's string constants immediately
   before that procedure's code, with no glue of their own, which is
   the only glue-free way to put the record run in front of a plain
   procedure's regenerated frame. Checks: the byte order
   [const][frame][code][epilogue], the cost of the reference
   (`Insert(s, G, 1)` against BOMBKI's `mov di, off; push ds; push di`
   plus its length), and whether an assembler procedure's
   `mov di, OFFSET s` keeps the const alive.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

HEAD = "program {key};\n{{$S-}}\nvar G: Word;\nprocedure P;\nbegin\n"


def blocks(key, count, nops):
    body = "\n".join("  asm\n" + "".join(f"    nop\n" for _ in range(nops))
                     + "  end;" for _ in range(count))
    return HEAD.format(key=key) + body + "\nend;\nbegin\n  P;\nend.\n"


# Procedure-level string constant, used by Insert and by Writeln.
CONSTP = """program CONSTP;
var G: string[40];
procedure P;
const s: string[12] = 'AHA (NA SCIA';
begin
  Insert(s, G, 1);
  Writeln(G, 'TAIL');
end;
begin
  P;
  Writeln(G);
end.
"""

# Same, but the reference is an assembler line naming OFFSET s.
CONSTO = """program CONSTO;
var G: string[40];
procedure P;
const s: string[12] = 'AHA (NA SCIA';
assembler;
asm
  mov di, OFFSET s
  push ds
  push di
end;
begin
  P;
end.
"""

# Two constants, to see whether they keep declaration order.
CONST2 = """program CONST2;
var G: string[40];
procedure P;
const a: string[3] = 'AAA';
      b: string[3] = 'BBB';
begin
  Insert(a, G, 1);
  Insert(b, G, 1);
end;
begin
  P;
  Writeln(G);
end.
"""

SRCS = {
    "B2966": blocks("B2966", 2966, 2),
    "B2967": blocks("B2967", 2967, 2),
    "CONSTP": CONSTP,
    "CONSTO": CONSTO,
    "CONST2": CONST2,
}

out = dosbox.compile_all("7.0", SRCS, timeout=1200)
for key in SRCS:
    exe = out.get(f"{key}.EXE")
    if exe is None:
        log = out.get(f"{key}.LOG", b"").decode("latin1", "replace")
        err = [l.strip() for l in log.splitlines() if "Error" in l]
        print(f"FAIL {key:7s} {err[:1] or [log[-160:].replace(chr(10), ' | ')]}")
        continue
    print(f"OK   {key:7s}")
    if key.startswith("B"):
        continue
    _, split, _, _, relocs = analyse(exe)
    for s, e in _procedure_spans(split.pre_entry):
        raw = split.pre_entry[s:e]
        print(f"    @{s:#06x}..{e:#06x} {raw.hex()}")
        print(f"      {' ; '.join(i.text for i in disassemble(raw, s, set(relocs)))}")
