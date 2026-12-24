"""Sums and differences of two function results (A8: `X1 := Mx(A,B) + Mx(B,3)`).

In A8 the call Mx(B,3) comes first, then `push ax`, Mx(A,B), `pop dx` and
`add ax, dx`. Which operand does TPC evaluate first, and how does it
combine them for `+` and `-`?

SUM: X := F(A) + F(B)
DIF: X := F(A) - F(B)
SUMG: X := F(A) + G, a variable on the right
MAX: the Mx of CU with Integer parameters and result, called as in A8.
Print the code of the main block of each case.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

HEAD = ("{$S-}program T; var X, A, B, G: Integer;\n"
        "function F(N: Integer): Integer; far; begin F := N + 1 end;\n")
CASES = {
    "SUM": HEAD + "begin X := F(A) + F(B) end.\n",
    "DIF": HEAD + "begin X := F(A) - F(B) end.\n",
    "SUMG": HEAD + "begin X := F(A) + G end.\n",
    "MAX": ("{$S-}program T; var X, A, B: Integer;\n"
            "function Mx(A, B: Integer): Integer; far; begin if A > B then Mx := A else Mx := B end;\n"
            "begin X := Mx(A, B) + Mx(B, 3) end.\n"),
}


def main():
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, CASES, timeout=100)
        for name in CASES:
            if name + ".EXE" not in outputs:
                print(version, name, outputs[name + ".LOG"].decode("latin1")[-200:].strip())
                continue
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            lines = [f"{insn.addr:04X} {insn.mnemonic} {insn.op_str}".strip()
                     for insn in disassemble(bytes(mz.image[lo:hi]), 0, set())]
            print(version, name, " | ".join(lines))


if __name__ == "__main__":
    main()
