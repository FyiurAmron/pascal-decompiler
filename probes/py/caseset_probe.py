"""Case ranges and lists, and small sets, in TPC 7.0.

Hypothesis: a case arm `Lo..Hi` tests `cmp Lo; jl/jb next; cmp Hi;
jg/ja next` (signed for Integer, unsigned for Word, Byte and Char), and a
list `A, B` tests `cmp A; je body; cmp B; jne next`. A set of 0..7 is one
byte, and `X in S` does not depend on the signedness of X.

CI, CW, CB, CC: `case X of 1: ..; 2..5: ..; 7, 9: .. else .. end` with an
Integer, Word, Byte and Char ('a', 'b'..'e', 'g', 'i') selector.
CL: an arm `2..5, 8`. CR: a range as the last arm, without else.
CE: a range of one value `3..3`.
SS: N35 with `X: ShortInt; S: set of 0..7`.
SN: `S := []` and `S := [0..7]` on a set of 0..7.
SW: a set of 0..15 (two bytes): `S := [1, 9]` and `X in S`.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/caseset_probe.py [OUTDIR]
Prints the main code segment of each case.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz


def case(name, kind, arms="1: W := 1; 2..5: W := 2; 7, 9: W := 3 else W := 4"):
    return f"program {name}; var X: {kind}; W: Integer; begin case X of {arms} end end.\n"


CASES = {
    "CI": case("CI", "Integer"),
    "CW": case("CW", "Word"),
    "CB": case("CB", "Byte"),
    "CC": case("CC", "Char", "'a': W := 1; 'b'..'e': W := 2; 'g', 'i': W := 3 else W := 4"),
    "CL": case("CL", "Integer", "1: W := 1; 2..5, 8: W := 2 else W := 4"),
    "CR": case("CR", "Integer", "1: W := 1; 2..5: W := 2"),
    "CE": case("CE", "Integer", "1: W := 1; 3..3: W := 2 else W := 4"),
    "SS": "program SS; var X: ShortInt; S: set of 0..7; begin X := 1; S := [0, 2];\n"
          "if X in S then WriteLn(X) end.\n",
    "SN": "program SN; var X: Byte; S: set of 0..7; begin S := []; S := [0..7]; if X in S then WriteLn end.\n",
    "SW": "program SW; var X: Byte; S: set of 0..15; begin S := [1, 9]; if X in S then WriteLn end.\n",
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
