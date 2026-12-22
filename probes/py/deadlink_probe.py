"""Does a statement that TPC folds away still link what it names?

`Hn` names a heap routine and `Dn` a global in a dead statement. Print the
main block and the image size to see whether the System blocks and the
data block stay in the program.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

CASES = {
    "H0": "program Test;\nbegin end.\n",
    "H1": "program Test;\nvar P: ^Integer;\nbegin New(P) end.\n",
    "H2": "program Test;\nvar P: ^Integer;\nbegin if False then New(P) end.\n",
    "H3": "program Test;\nvar P: Pointer;\nbegin if False then GetMem(P, 2) end.\n",
    "H4": "program Test;\nvar P: ^Integer;\nbegin New(P); Dispose(P) end.\n",
    "R1": "program Test;\nvar R: Real;\nbegin R := Sin(R) end.\n",
    "R2": "program Test;\nvar R: Real;\nbegin if False then R := Sin(R) end.\n",
    "D0": "program Test;\nvar S: string;\nbegin WriteLn end.\n",
    "D1": "program Test;\nvar S: string;\nbegin WriteLn; S := '' end.\n",
    "D2": "program Test;\nvar S: string;\nbegin WriteLn; if False then S := '' end.\n",
    "D3": "program Test;\nvar S: string;\nbegin WriteLn; if False then asm mov ax, word ptr S end end.\n",
    "D4": "program Test;\nvar S: string;\nbegin WriteLn; if SizeOf(S) = 0 then end.\n",
}


def main():
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, CASES, timeout=60)
        for name in CASES:
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:])
                continue
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            print(version, name, len(mz.image), hex(mz.ss), bytes(mz.image[lo:hi])[mz.ip:].hex(" "))


if __name__ == "__main__":
    main()
