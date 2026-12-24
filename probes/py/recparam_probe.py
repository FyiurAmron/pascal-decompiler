"""How TPC 7.0 passes value records and arrays to a procedure.

Hypothesis: a value parameter of a structured type is passed as a far
pointer unless it has 1, 2 or 4 bytes. The callee copies it into its
frame below the locals' base with `lea di; lds si; mov cx, size;
rep movsb` (or movsw for an even size), so the copy is a property of the
declaration and the body reads the fields at fixed frame depths.

Cases: R2, R3, R4, R6, R11, R12 (record sizes), RS (a record and a string
parameter), RL (a record and an Integer local), AR (a value array of five
Integers), RV (the same record passed by var), RW (a record written in
the body).

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/recparam_probe.py
Prints the main code segment of each case.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz


def record(name, fields, body="WriteLn(X.F0)", params="X: R", call="P(Y)", extra=""):
    return (f"program {name}; type R = record {fields} end;\n"
            f"procedure P({params}); {extra}begin {body} end;\n"
            f"var Y: R; S: string; begin {call} end.\n")


CASES = {
    "R2": record("R2", "F0: Integer;"),
    "R3": record("R3", "F0: Integer; F2: Byte;"),
    "R4": record("R4", "F0: Integer; F2: Integer;"),
    "R6": record("R6", "F0: Integer; F2: Integer; F4: Integer;"),
    "R11": record("R11", "F0: Integer; F2: array[0..8] of Byte;"),
    "R12": record("R12", "F0: Integer; F2: array[0..9] of Byte;"),
    "RS": record("RS", "F0: Integer; F2: array[0..8] of Byte;", "WriteLn(X.F0, T)",
                 "X: R; T: string", "P(Y, S)"),
    "RL": record("RL", "F0: Integer; F2: array[0..8] of Byte;", "I := X.F0; WriteLn(I)",
                 extra="var I: Integer; "),
    "AR": "program AR; type A = array[1..5] of Integer; procedure P(X: A); begin WriteLn(X[2]) end;\n"
          "var Y: A; begin P(Y) end.\n",
    "RV": record("RV", "F0: Integer; F2: array[0..8] of Byte;", params="var X: R"),
    "RW": record("RW", "F0: Integer; F2: array[0..8] of Byte;", "X.F0 := 5; WriteLn(X.F0)"),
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
