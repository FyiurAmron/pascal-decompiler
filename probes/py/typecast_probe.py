"""Variable typecasts to set and pointer types in TPC 7.0.

Hypothesis: a variable typecast to a type of the same size compiles to
the code of a variable of that type, so a cell declared as a scalar can
stand for a set or a pointer.

TS: N35 with `S: ShortInt` and `if X in T8(S)`, `type T8 = set of 0..7`.
TC: the same with a set constant stored through the cast, `T8(S) := [0, 2]`.
TW: a set of 0..15 over a Word: `if X in T16(W)`.
PL: `L: LongInt; type PW = ^Word`: `New(PW(L)); PW(L)^ := 5; Dispose(PW(L))`.
PP: the same over `X: Pointer`.
PN: `PW(L) := nil` and `if PW(L) = nil`.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/typecast_probe.py [OUTDIR]
Prints the main code segment of each case, or the compiler error.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "TS": "program TS; type T8 = set of 0..7; var X: ShortInt; S: ShortInt; begin X := 1; S := 5;\n"
          "if X in T8(S) then WriteLn(X) end.\n",
    "TC": "program TC; type T8 = set of 0..7; var X: ShortInt; S: ShortInt; begin X := 1; T8(S) := [0, 2];\n"
          "if X in T8(S) then WriteLn(X) end.\n",
    "TW": "program TW; type T16 = set of 0..15; var X: Byte; W: Word; begin W := $202;\n"
          "if X in T16(W) then WriteLn end.\n",
    "PL": "program PL; type PW = ^Word; var L: LongInt; begin New(PW(L)); PW(L)^ := 5; Dispose(PW(L)) end.\n",
    "PP": "program PP; type PW = ^Word; var X: Pointer; begin New(PW(X)); PW(X)^ := 5; Dispose(PW(X)) end.\n",
    "PN": "program PN; type PW = ^Word; var L: LongInt; begin PW(L) := nil; if PW(L) = nil then PW(L) := nil end.\n",
}


def main():
    outputs = emu.compile_all("7.0", CASES, timeout=100)
    for name in CASES:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-200:].strip())
            continue
        if len(sys.argv) > 1:
            (Path(sys.argv[1]) / (name + ".EXE")).write_bytes(outputs[name + ".EXE"])
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        print(name, "ip", mz.ip, bytes(mz.image[lo:hi]).hex(" "))


if __name__ == "__main__":
    main()
