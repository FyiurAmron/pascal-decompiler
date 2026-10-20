"""Word function result as a Write argument (0D57:0C13).

The game writes `WriteLn(T, '[', F(L, 1), ... )`, where F
returns a Word in AX. TPC zero-extends AX (`xor dx, dx`),
pushes dx:ax, then calls the long Write core. Compile the
same source as a unit and check that sequence.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.tpu import parse_tpu

SRC = """unit WCall;
interface
function F(X: Word): Word;
procedure P;
implementation
var T: Text; L: Word;
function F(X: Word): Word;
begin
  F := X + 1;
end;
procedure P;
begin
  WriteLn(T, F(L));
end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"WCall": SRC})
    if "WCall.TPU" not in out:
        print("FAILED", out.get("WCall.LOG", b"").decode("latin1"))
        raise SystemExit
    for block in parse_tpu(out["WCall.TPU"]).blocks:
        print("block", len(block.code))
        for ins in disassemble(block.code, 0, set()):
            print("  %04X %-14s %s" % (ins.addr,
                                       ins.raw.hex(" "), ins.text))
