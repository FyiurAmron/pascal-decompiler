"""Boolean call conditions with a scaled string-table argument.

17C6:273F tests `P3645('a', G457B[L514 - 200])` and branches on
the Boolean result. The call argument row now accepts the same
scaled table arm a string expression source uses, and the
condition row consumes `or al, al ; je/jne`. BCT2 pins the
short-circuit `if F('a', S) or F('Z', S) then` chain whose
first call branches to the body and whose second branches to
the join (17C6:1AD0 at 215Eh).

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

SRC2 = """unit BCT2;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var T: Text;
    S: string;
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
begin
  if F('a', S) or F('Z', S) then WriteLn(T, 'x');
end;
end.
"""

if __name__ == "__main__":
    sources = {"BCT": SRC, "BCT2": SRC2}
    out = dosbox.compile_all("7.01", sources)
    for name in sources:
        if name + ".TPU" not in out:
            print("FAILED", name, out.get(name + ".LOG", b"").decode("latin1"))
            continue
        print("=" * 20, name)
        for block in parse_tpu(out[name + ".TPU"]).blocks:
            print("block", len(block.code))
            for ins in disassemble(block.code, 0, set()):
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "),
                                           ins.text))
