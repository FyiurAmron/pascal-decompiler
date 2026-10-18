"""Probe (TODO item 4): WriteLn(Text var, literal) codegen shape.

BOMBKI pre-entry piece 0Bh repeats one 28-byte sequence around the
single record at 5186h:

    mov di, 7A2h ; push ds ; push di        <- the Text variable
    mov di, 5186h ; push cs ; push di       <- the hoisted literal
    xor ax, ax ; push ax                    <- I/O result slot
    lcall <System:0701h>                    <- WriteLn
    lcall <System:05DDh>
    lcall <System:0291h>                    <- InOutRes

Two questions: does `WriteLn(F, 'literal')` generate exactly that
(instead of the [ds][ds] pair the earlier CONSTP probe showed for
`Writeln(G, 'TAIL')`), and is the literal hoisted once with the
references repeated?
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse, _procedure_spans

RECORD = b'###################!!!CHECKPOINT!!!#########################'

SRC = """program WL1;
var F: Text;
procedure P;
begin
  WriteLn(F, '{text}');
  if 1 = 1 then WriteLn(F, '{text}');
end;
begin
  Assign(F, 'x.txt');
  Rewrite(F);
  P;
  Close(F);
end.
"""


def dump(name, exe):
    _, split, _, _, relocs = analyse(exe)
    pre = split.pre_entry
    print(f"  pre-entry {len(pre)} bytes")
    for s, e in _procedure_spans(pre):
        raw = pre[s:e]
        print(f"  @{s:#06x}..{e:#06x} {raw.hex()}")
        print(f"    {' ; '.join(i.text for i in disassemble(raw, s, set(relocs)))}")


out = dosbox.compile_all("7.0", {"WL1": SRC.format(text=RECORD.decode())},
                         timeout=600)
exe = out.get("WL1.EXE")
if exe is None:
    log = out.get("WL1.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [l.strip() for l in log.splitlines() if "Error" in l][:2]
          or log[-200:])
else:
    dump("WL1", exe)
