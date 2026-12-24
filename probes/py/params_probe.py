"""Parameter spellings that compile to the code of the synthetic programs.

Hypothesis: a decompiled program may use other declarations than the
original source if TPC 7.0 emits the same bytes for them.

WINC: `A := A + 1` on `var A: Word` uses `inc ax`, as on Integer (M08).
WADD: `A + 5` on a Word value parameter uses `add ax, 5`.
BSET: `C in [97..102]` on a Byte parameter compiles like `C in ['a'..'f']`
on a Char parameter (M15).
OPEN: `P(Y)` with `Y: array[0..2] of Integer` and `High(A)` of an open
array compile like M23's `array[1..3]` (N23).
REC: a value record of 11 bytes with an Integer first field compiles like
N22's `record A: Integer; B: string[8] end`.
INTV: an Integer variable passed to `var A: Integer` (N24).

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/params_probe.py [OUTDIR]
Prints each case's main code segment, to compare with corpus/synthetic/small.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "WINC": "program T; procedure P(var A: Word); begin A := A + 1 end; var X: Word; begin P(X); P(X) end.\n",
    "IINC": "program T; procedure P(var A: Integer); begin A := A + 1 end; var X: Integer; begin P(X); P(X) end.\n",
    "WADD": "program T; procedure P(A: Word); begin WriteLn(A + 5) end; begin P(1) end.\n",
    "BSET": "program T; function H(C: Byte): Boolean; begin H := C in [97..102] end;\n"
            "begin if H(97) then WriteLn('y') end.\n",
    "CSET": "program T; function H(C: Char): Boolean; begin H := C in ['a'..'f'] end;\n"
            "begin if H('a') then WriteLn('y') end.\n",
    "OPEN": "program T; procedure P(A: array of Integer); begin WriteLn(High(A)) end;\n"
            "var Y: array[0..2] of Integer; begin P(Y) end.\n",
    "REC": "program T; type R = record F0: Integer; F2: array[0..8] of Byte end;\n"
           "procedure P(X: R); begin WriteLn(X.F0) end; var Y: R; begin P(Y) end.\n",
    "INTV": "program T; procedure P(A: Word; var B: Integer); far; begin B := A end;\n"
            "var Y: Integer; begin P(2, Y); WriteLn(Y) end.\n",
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
