"""Which constants does TPC keep for a statement that it folds away?

A string literal in a dead branch still lands in the code segment before
the procedure (deadlit_probe.py). Check range-check bounds and set
constants the same way, with no named storage, and their order between
strings. Prints the pool in front of the marker procedure.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

HEAD = "type TR=1..5; TN=-3..300; TS=set of Byte; PS=^TS;\n"
DEAD = {
    "RI": "{$R+} if False then Integer(MemW[0:0]) := MemL[0:0];",
    "RS": "{$R+} if False then TR(Mem[0:0]) := MemW[0:0];",
    "RN": "{$R+} if False then TN(MemW[0:0]) := MemL[0:0];",
    "RW": "{$R+} if False then MemW[0:0] := MemL[0:0];",
    "RB": "{$R+} if False then Mem[0:0] := MemW[0:0];",
    "ST": "if False then string(Ptr(0,0)^) := 'x';",
    "SI": "if False then if Mem[0:0] in [1,5,9..20] then;",
    "SC": "if False then if PS(nil)^ = [1,5,9..20] then;",
    "SM": "if False then if PS(nil)^ = [1] then; if False then Write('ab');",
    "MX": "if False then Write('ab'); {$R+} if False then TR(Mem[0:0]) := MemW[0:0]; {$R-} "
          "if False then Write('cd'); if False then if PS(nil)^ = [2,9] then;",
    "DU": "{$R+} if False then TR(Mem[0:0]) := MemW[0:0]; if False then TR(Mem[0:0]) := MemW[0:0];",
}


def main():
    cases = {name: f"program Test;\n{HEAD}procedure P;\nbegin {line} asm db 90h,91h,92h end end;\nbegin P end.\n"
             for name, line in DEAD.items()}
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, cases, timeout=60)
        for name in cases:
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:])
                continue
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            print(version, name, bytes(mz.image[lo:hi])[:mz.ip].hex(" "))


if __name__ == "__main__":
    main()
