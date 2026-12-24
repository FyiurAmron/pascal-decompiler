"""Code that TPC writes for object methods and their callers.

OS: a unit with TO1 = object (X: Integer; Y: Byte) with a constructor that
has two parameters and a local, a virtual method with a parameter and a
destructor with a body; TO2 = object(TO1) adds a Word field after the
method table field and overrides the method, calling the inherited one.
MAIN: the program calls the constructor on a variable, the method with an
argument, New with the constructor, the method through the pointer,
Dispose with the destructor and the destructor on the variable.
PROG: N25's object declared in the program itself, with one more virtual
method; where does TPC put its method table among a typed constant?
Print every instruction of the code before System for 7.0, the head of
the data segment and its relocated words.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz

OS = """unit OS; interface type
TO1=object X:Integer; Y:Byte;
  constructor Init(A:Integer; B:Byte); procedure Show(N:Integer); virtual; destructor Done; virtual; end;
TO2=object(TO1) Z:Word; procedure Show(N:Integer); virtual; end;
implementation
constructor TO1.Init; var L:Integer; begin L:=A; X:=L; Y:=B end;
procedure TO1.Show; begin WriteLn(X+N) end;
destructor TO1.Done; begin X:=0 end;
procedure TO2.Show; begin inherited Show(N); Z:=X; WriteLn(Y) end;
end.
"""

MAIN = """program MAIN; uses OS; var O:TO2; P:^TO1;
begin O.Init(4,1); O.Show(2); New(P,Init(2,3)); P^.Show(5); Dispose(P,Done); O.Done end.
"""

PROG = """program PROG; type O=object X:Integer; constructor I; procedure S; virtual; procedure T; virtual; end;
const K: Word = 7;
constructor O.I; begin X:=1 end; procedure O.S; begin WriteLn(X) end; procedure O.T; begin X:=K end;
var Y:O; begin Y.I; Y.S; Y.T end.
"""


def dump(name, mz):
    word = lambda at: int.from_bytes(mz.image[at:at + 2], "little")
    data = 16 * max(word(16 * segment + offset) for segment, offset in mz.relocs)
    sites = sorted(16 * segment + offset - data for segment, offset in mz.relocs if 16 * segment + offset >= data)
    print(name, "data", bytes(mz.image[data:data + 0x40]).hex(" "), "relocated", [hex(site) for site in sites])
    # System is the segment of the first far call of the main block.
    start = 16 * mz.cs + mz.ip
    system = 16 * word(start + 3)
    for insn in disassemble(bytes(mz.image[:system]), 0, set()):
        print(f"  {insn.addr:04X} {insn.raw.hex():14s} {insn.mnemonic} {insn.op_str}")


def main():
    cases = {"OS": OS, "MAIN": MAIN, "PROG": PROG}
    outputs = emu.compile_all("7.0", cases, timeout=100)
    for name in ("MAIN", "PROG"):
        if name + ".EXE" not in outputs:
            for key in cases:
                print(name, key, outputs.get(key + ".LOG", b"").decode("latin1")[-300:].strip())
            continue
        dump(name, parse_mz(outputs[name + ".EXE"]))


if __name__ == "__main__":
    main()
