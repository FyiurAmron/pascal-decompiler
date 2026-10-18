"""Probe (TODO item 4): does a frameless Pascal procedure carry a prologue?

Compares a plain Pascal procedure against the equivalent `assembler;`
procedure for the first statement family: a word constant assignment
to a global. Reports each procedure span's raw bytes so the two forms
can be byte-compared, and shows whether TPC adds push bp / StackCheck.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

PASCAL = """program STMT1;
var GW: Word;
procedure P;
begin
  GW := 10;
end;
begin
  P;
end.
"""

ASM = """program STMT2;
var GW: Word;
procedure P;
assembler;
asm
  mov word ptr [GW], 10
end;
begin
  P;
end.
"""

ASM2 = """program STMT3;
var GW: Word;
procedure P;
assembler;
asm
  mov [GW], 10
end;
begin
  P;
end.
"""

# Stack checking off: does TPC then omit push bp / StackCheck too?
SMINUS = """program STMT4;
{$S-}
var GW: Word;
procedure P;
begin
  GW := 10;
end;
begin
  P;
end.
"""

# With a local, bp is still needed - the frame must survive.
SMINUS_LOCAL = """program STMT5;
{$S-}
var GW: Word;
procedure P;
var T: Word;
begin
  T := 3;
  GW := T;
end;
begin
  P;
end.
"""


def dump(name, exe):
    from tpdecomp.mz import parse_mz
    mz = parse_mz(exe)
    art, split, _, _, relocs = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    print(f"{name}: ip={mz.ip:#x}, {len(spans)} spans, "
          f"pre_entry {len(split.pre_entry)} bytes")
    print(f"  full pre_entry: {split.pre_entry.hex()}")
    for i, (s, e) in enumerate(spans):
        insns = disassemble(split.pre_entry[s:e], s, set(relocs))
        text = " ; ".join(x.text for x in insns[:8])
        print(f"  span {i} @{s:#06x}..{e:#06x} ({e - s} B): "
              f"{split.pre_entry[s:e].hex()}")
        print(f"    {text}")
    print("  body: " + " ; ".join(x.text for x in split.body[:8]))
    return [split.pre_entry[s:e] for s, e in spans]


out = dosbox.compile_all("7.0", {"STMT1": PASCAL, "STMT2": ASM,
                                 "STMT3": ASM2, "STMT4": SMINUS,
                                 "STMT5": SMINUS_LOCAL}, timeout=600)
res = {}
for name in ("STMT1", "STMT2", "STMT3", "STMT4", "STMT5"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = next((l.strip() for l in log.splitlines() if "Error" in l),
                   "(no Error line)")
        print(f"{name}: REJECTED  {err}")
        continue
    res[name] = dump(name, exe)


def _all(spans):
    return b"".join(spans)


for other in ("STMT2", "STMT3"):
    if "STMT1" in res and other in res:
        a, b = _all(res["STMT1"]), _all(res[other])
        print(f"\n{other} asm vs plain Pascal: "
              f"{'BYTE-IDENTICAL' if a == b else 'DIFFER'}")
        print(f"  pascal {a.hex()}")
        print(f"  asm    {b.hex()}")
if "STMT4" in res and "STMT2" in res:
    a, b = _all(res["STMT4"]), _all(res["STMT2"])
    print(f"\nSMINUS Pascal vs asm: "
          f"{'BYTE-IDENTICAL' if a == b else 'DIFFER'}")
    print(f"  sminus {a.hex()}")
    print(f"  asm    {b.hex()}")
