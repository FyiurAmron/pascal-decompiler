"""Where TPC 7.0 places the first variable of a program.

Hypothesis: the data of a program starts at ds:0050h, or at ds:0052h when
the program links the text I/O of System. A store after a far call, such
as the result of GetMem or Random, says nothing about the base.

Each case declares `var X: Word` and stores `X := $1234` last, after:
D0 nothing; D1 New on a ^Integer; D2 Random(10); D3 Write('a');
D4 Eof(Input); D5 IOResult; D6 ParamCount; D7 Halt(1); D8 an untyped
file Assign and Reset; D9 GetMem and FreeMem; DA Crt ReadKey; DB UpCase.
Print the operand of the final `mov word ptr [X], 1234h`.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/helper_database_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

BODIES = {
    "D0": ("", ""),
    "D1": ("P: ^Integer;", "New(P);"),
    "D2": ("W: Word;", "W := Random(10);"),
    "D3": ("", "Write('a');"),
    "D4": ("B: Boolean;", "B := Eof(Input);"),
    "D5": ("W: Word;", "W := IOResult;"),
    "D6": ("W: Word;", "W := ParamCount;"),
    "D7": ("", "if X = 1 then Halt(1);"),
    "D8": ("F: file;", "Assign(F, 'a'); Reset(F);"),
    "D9": ("P: Pointer;", "GetMem(P, 4); FreeMem(P, 4);"),
    "DA": ("C: Char;", "C := ReadKey;"),
    "DB": ("C: Char;", "C := UpCase(C);"),
}


def source(name, declarations, statements):
    uses = "uses Crt; " if name == "DA" else ""
    return f"program {name}; {uses}var X: Word; {declarations}\nbegin {statements} X := $1234 end.\n"


def main():
    cases = {name: source(name, *body) for name, body in BODIES.items()}
    outputs = emu.compile_all("7.0", cases, timeout=100)
    for name in cases:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        code = bytes(mz.image[lo:hi])
        at = code.rfind(b"\xc7\x06")
        while at >= 0 and code[at + 4:at + 6] != b"\x34\x12":
            at = code.rfind(b"\xc7\x06", 0, at)
        print(name, "X at", hex(int.from_bytes(code[at + 2:at + 4], "little")) if at >= 0 else "?")


if __name__ == "__main__":
    main()
