"""Which actual variables TPC 7.0 accepts for a var or value-record formal.

Hypothesis: a var formal needs an actual of the identical type, so a
decompiled program that types a cell differently than the callee must
pass a variable typecast or an `absolute` alias. Neither changes the code
of the call, which pushes the address only.

VW: an Integer variable passed to `var A: Word` (expected: Error 26).
VC: `P(Word(I))`, a variable typecast of the same size.
VL: `P(LongInt(I))`, a variable typecast to a larger type.
VA: `L: LongInt absolute I; ... P(L)`.
VB: the same alias over an untyped byte array (`F: array[0..3] of Byte`).
VR: a value record passed through `Y: R absolute F` over a larger byte array.
VT: `P(R(F))`, a variable typecast between sizes 12 and 11.
VI: the reference: an Integer variable passed to `var A: Integer`.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/varargs_probe.py
Prints the main code segment of each case, or the compiler error.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

WORD = "procedure P(var A: Word); begin A := A + 1 end;\n"
LONG = "procedure P(var A: LongInt); begin A := 131073 end;\n"
REC = ("type R = record F0: Integer; F2: array[0..8] of Byte end;\n"
       "procedure P(X: R); begin WriteLn(X.F0) end;\n")

CASES = {
    "VI": "program VI; procedure P(var A: Integer); begin A := A + 1 end;\n"
          "var I: Integer; begin P(I); WriteLn(I) end.\n",
    "VW": "program VW; " + WORD + "var I: Integer; begin P(I); WriteLn(I) end.\n",
    "VC": "program VC; " + WORD + "var I: Integer; begin P(Word(I)); WriteLn(I) end.\n",
    "VL": "program VL; " + LONG + "var I, J: Integer; begin P(LongInt(I)); WriteLn(I) end.\n",
    "VA": "program VA; " + LONG + "var I, J: Integer; L: LongInt absolute I;\n"
          "begin P(L); WriteLn(I) end.\n",
    "VB": "program VB; " + LONG + "var F: array[0..3] of Byte; L: LongInt absolute F;\n"
          "begin P(L) end.\n",
    "VR": "program VR; " + REC + "var F: array[0..11] of Byte; Y: R absolute F; begin P(Y) end.\n",
    "VT": "program VT; " + REC + "var F: array[0..11] of Byte; begin P(R(F)) end.\n",
}


def main():
    outputs = emu.compile_all("7.0", CASES, timeout=100)
    for name in CASES:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        if len(sys.argv) > 1:
            (Path(sys.argv[1]) / (name + ".EXE")).write_bytes(outputs[name + ".EXE"])
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        print(name, "ip", mz.ip, bytes(mz.image[lo:hi]).hex(" "))


if __name__ == "__main__":
    main()
