"""Pointer and set forms of TPC 7.0, for the statements of M27, N35, A1, A3.

Hypothesis: the spelling of a pointer type does not change the code that
New, Dispose, `X^` and `nil` compile to, only the size that New pushes.

PI, PW: `type P = ^Integer` (M27) and `^Word`.
PG: `GetMem(X, 2)` / `FreeMem(X, 2)` on a `^Integer`.
PR: a pointer record `PN = ^TN; TN = record V: Integer; Nx: PN end` with
New on a local and the field stores of A3's `Add`.
PP: the same record with `Nx: Pointer`.
PL: A3's `Sum` loop over the list, with an Integer accumulator.
PZ: `H := nil`, `if H = nil`, `Dispose(H)` on a global.
SB, SE: N35 with `set of 0..7` and a Byte variable, and with the enum.
SC: A1's `Z := ['a'..'z', '0']; F := 'q' in Z` on `set of Char`.
SV: `F := C in Z` with a Char variable.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/pointers_probe.py [OUTDIR]
Prints the main code segment of each case.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

REC = "type PN = ^TN; TN = record V: Integer; Nx: PN end;\n"

CASES = {
    "PI": "program PI; type P = ^Integer; var X: P; begin New(X); X^ := 5; Dispose(X) end.\n",
    "PW": "program PW; var X: ^Word; begin New(X); X^ := 5; Dispose(X) end.\n",
    "PG": "program PG; var X: ^Integer; begin GetMem(X, 2); X^ := 5; FreeMem(X, 2) end.\n",
    "PR": "program PR; " + REC + "var H: PN;\n"
          "procedure Add(V: Integer); var N: PN; begin New(N); N^.V := V; N^.Nx := H; H := N end;\n"
          "begin Add(1) end.\n",
    "PP": "program PP; type PN = ^TN; TN = record V: Integer; Nx: Pointer end; var H: PN;\n"
          "procedure Add(V: Integer); var N: PN; begin New(N); N^.V := V; N^.Nx := H; H := N end;\n"
          "begin Add(1) end.\n",
    "PL": "program PL; " + REC + "var H: PN;\n"
          "function Sum: Integer; var S: Integer; P: PN; begin S := 0; P := H;\n"
          "while P <> nil do begin S := S + P^.V; P := P^.Nx end; Sum := S end;\n"
          "begin H := nil; WriteLn(Sum) end.\n",
    "PZ": "program PZ; " + REC + "var H: PN; begin H := nil; if H = nil then H := nil; Dispose(H) end.\n",
    "SB": "program SB; var X: Byte; S: set of 0..7; begin X := 1; S := [0, 2];\n"
          "if X in S then WriteLn(X) end.\n",
    "SE": "program SE; type T = (A, B, C); var X: T; S: set of T; begin X := B; S := [A, C];\n"
          "if X in S then WriteLn(Ord(X)) end.\n",
    "SC": "program SC; var Z: set of Char; F: Boolean; begin Z := ['a'..'z', '0']; F := 'q' in Z;\n"
          "if F then WriteLn end.\n",
    "SV": "program SV; var C: Char; Z: set of Char; F: Boolean; begin Z := ['a'..'z', '0']; F := C in Z;\n"
          "if F then WriteLn end.\n",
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
