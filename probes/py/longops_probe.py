"""LongInt statements as TPC 7.0 compiles them in a program.

Hypothesis: a LongInt lives in dx:ax and a second operand in cx:bx.
Loads, stores, sums and compares take two instructions, low word first,
and the runtime core multiplies. A compare tests the high words with two
jumps (signed) and then the low words with one (unsigned).

RV1..RV6: `if L op K then` for >, >=, <, <=, =, <> (dx:ax against a LongInt).
RC1..RC6: the same against the constant 70000.
RP1..RP6: `if A op 5 then` for a LongInt value parameter A (memory form).
RE: `if L > K then X := 1 else X := 2` (a jump over the else part).
AS: `L := K * 3; L := L + K; L := L - 5; L := L + 70000; L := LongInt(I) * J`.
FR: `function F(A: LongInt): LongInt; begin F := A + 1 end` and `F := 70000`.
WR: `WriteLn(L - K)`, `P(70000)` and `WriteLn(F(3))`.

Each case prints the disassembly of the code before the entry and of
the main block, one instruction per line.
Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/longops_probe.py [CASE...]
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.disasm import disassemble

RELATIONS = [">", ">=", "<", "<=", "=", "<>"]
HEAD = "var L, K: LongInt; X: Integer; I, J: Integer;\n"
CASES = {}
for index, rel in enumerate(RELATIONS, 1):
    CASES[f"RV{index}"] = f"program RV{index};\n{HEAD}begin if L {rel} K then X := 1; X := 3 end.\n"
    CASES[f"RC{index}"] = f"program RC{index};\n{HEAD}begin if L + K {rel} 70000 then X := 1; X := 3 end.\n"
    CASES[f"RP{index}"] = (f"program RP{index};\n{HEAD}procedure P(A: LongInt); begin if A {rel} 5 then X := 1; X := 3 end;\n"
                           "begin P(L) end.\n")
CASES["RE"] = f"program RE;\n{HEAD}begin if L > K then X := 1 else X := 2; X := 3 end.\n"
CASES["AS"] = (f"program AS;\n{HEAD}begin L := K * 3; L := L + K; L := L - 5; L := L + 70000;\n"
               "L := LongInt(I) * J; L := I end.\n")
CASES["FR"] = (f"program FR;\n{HEAD}function F(A: LongInt): LongInt; begin F := A + 1 end;\n"
               "function G: LongInt; begin G := 70000 end;\nbegin L := F(L) + G end.\n")
CASES["WR"] = (f"program WR;\n{HEAD}procedure P(A: LongInt); begin WriteLn(A) end;\n"
               "function F(A: LongInt): LongInt; begin F := A * 2 end;\n"
               "begin WriteLn(L - K); P(70000); WriteLn(F(3)) end.\n")


def main():
    names = sys.argv[1:] or list(CASES)
    outputs = emu.compile_all("7.0", {name: CASES[name] for name in names}, timeout=100)
    for name in names:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        code = bytes(mz.image[lo:hi])
        print("==", name)
        for insn in disassemble(code, 0, set()):
            if insn.addr >= mz.ip and insn.mnemonic == "lcall" and insn.op_str.endswith("0x116"):
                break
            print(f"  {insn.addr:04x} {insn.raw.hex():14} {insn.mnemonic} {insn.op_str}")


if __name__ == "__main__":
    main()
