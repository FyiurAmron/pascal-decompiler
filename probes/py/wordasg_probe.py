"""Probe (TODO item 4): word-constant-assignment codegen shape.

BOMBKI's pre-entry carries 98 `mov word ptr [imm16], imm16` (C7 06)
sites with values 1..500. This checks a plain Pascal `GW := N`
emits the same C7 06 form (statement bytes after the frame), so the
shape can be catalogued as `Gxxxx := N;`.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.reconstruct import analyse, _procedure_spans
from tpdecomp.disasm import disassemble

WASG1 = """program WASG1;
var GW: Word;
procedure P;
begin
  GW := 10;
end;
begin
  P;
end.
"""

WASG2 = """program WASG2;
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

WASG3 = """program WASG3;
var GW: Word;
procedure P;
begin
  GW := 1;
  GW := 500;
end;
begin
  P;
end.
"""


def dump(name, exe):
    from tpdecomp.mz import parse_mz
    mz = parse_mz(exe)
    _, split, _, _, relocs = analyse(exe)
    spans = _procedure_spans(split.pre_entry)
    print(f"{name}: ip={mz.ip:#x}, {len(spans)} spans")
    for s, e in spans:
        raw = split.pre_entry[s:e]
        insns = disassemble(raw, s, set(relocs))
        text = " ; ".join(x.text for x in insns)
        print(f"  @{s:#06x}..{e:#06x} {raw.hex()}")
        print(f"    {text}")
    return [split.pre_entry[s:e] for s, e in spans]


out = dosbox.compile_all("7.0", {"WASG1": WASG1, "WASG2": WASG2,
                                 "WASG3": WASG3}, timeout=600)
res = {}
for name in ("WASG1", "WASG2", "WASG3"):
    exe = out.get(f"{name}.EXE")
    if exe is None:
        log = out.get(f"{name}.LOG", b"").decode("latin1", "replace")
        err = next((l.strip() for l in log.splitlines() if "Error" in l),
                   "(no Error line)")
        print(f"{name}: REJECTED  {err}")
        continue
    res[name] = dump(name, exe)

if "WASG1" in res and "WASG2" in res:
    a = b"".join(res["WASG1"])
    b = b"".join(res["WASG2"])
    print(f"\nplain-Pascal GW:=10 vs assembler mov: "
          f"{'BYTE-IDENTICAL' if a == b else 'DIFFER'}")
