"""Boolean call conditions with a scaled string-table argument.

17C6:273F tests `P3645('a', G457B[L514 - 200])` and branches on
the Boolean result. The call argument row now accepts the same
scaled table arm a string expression source uses, and the
condition row consumes `or al, al ; je/jne`. Compile the matching
unit source and check the call, table setup, and result test.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/boolcall_probe.py
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

SRC = """unit BCT;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var T: Text;
    I: Word;
    A: array[0..10] of string[30];
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
begin
  if F('a', A[I - 200]) then WriteLn(T, 'x');
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"BCT": SRC})
    if "BCT.TPU" not in out:
        print("FAILED", out.get("BCT.LOG", b"").decode("latin1"))
        raise SystemExit
    for block in parse_tpu(out["BCT.TPU"]).blocks:
        print("block", len(block.code))
        for ins in disassemble(block.code, 0, set()):
            print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "),
                                       ins.text))
