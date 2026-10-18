"""Probes for general Write codegen grammar (TODO item 4).

WT: closer/terminator matrix with a Text file. Which combinations
emit the Write closer (05FEh) vs the WriteLn terminator (05DDh)?
  Write(T,'a') / Write(T,'a','b') / Write(T,L,'x') /
  WriteLn(T,'a','b') / WriteLn(T,L,'x')
Hypothesis from game code: closer iff the statement is Write
(never for WriteLn), terminator iff WriteLn, any arity.

SP: `{$S+}` frame shape. Game unit spans carry one StackCheck
call (02CDh) each; the 1BC4h pilot used `{$S-}`. Does a plain
`{$S+}` far procedure reproduce `55 89 E5` + StackCheck call with
the same epilogue?

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/write_grammar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.tpu import parse_tpu

WT = """unit WT;
interface
procedure P; far;
implementation
var T: Text; L: Integer;
procedure P;
begin
  Write(T, 'a');
  Write(T, 'a', 'b');
  Write(T, L, 'x');
  WriteLn(T, 'a', 'b');
  WriteLn(T, L, 'x');
end;
end.
"""

SP = """unit SP;
interface
procedure Q; far;
implementation
var T: Text;
{$S+}
procedure Q;
begin
  WriteLn(T, 'splus');
end;
{$S+}
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"WT": WT, "SP": SP})
    for name in ("WT", "SP"):
        if name + ".TPU" not in out:
            print(name, "FAILED", out.get(name + ".LOG", b"").decode("latin1"))
            continue
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print(name, "block", len(block.code), block.code.hex(" "))
