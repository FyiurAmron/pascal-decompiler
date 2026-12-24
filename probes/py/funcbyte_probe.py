"""Frames of Byte, Char and LongInt function results (TPC 7.0).

Hypothesis: a one-byte result that is not Boolean (Byte, Char) sits at
[bp-1] exactly like a Boolean one, above the value-string copies, and the
body ends with `mov al, [bp-1]`. A LongInt result takes [bp-4] and [bp-2]
above the copies and ends with `mov ax, [bp-4]; mov dx, [bp-2]`.

B0: `function F: Byte` without parameters (1 byte, frame rounded to 2).
B1: Byte result with an open value string (2 bytes above the copy).
B2: Char result with a string[8] value parameter (no bytes: the result
    hides in the slack of the 10-byte copy).
L0: LongInt result without parameters (4 bytes).
L1: LongInt result with a string[8] value parameter (4 bytes above it).

Each case prints the `sub sp` size, the copy depth and the reload.
Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/funcbyte_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.disasm import disassemble

CASES = {
    "B0": "program B0; function F: Byte; begin F := 99 end; var C: ShortInt; begin C := F end.\n",
    "B1": "program B1; function F(S: string): Byte; begin F := Length(S) end; begin WriteLn(F('ab')) end.\n",
    "B2": "program B2; type S8 = string[8]; function F(S: S8): Char; begin F := S[1] end;\n"
          "begin WriteLn(F('ab')) end.\n",
    "L0": "program L0; function F: LongInt; begin F := 70000 end; var L: LongInt; begin L := F end.\n",
    "L1": "program L1; type S8 = string[8]; function F(S: S8): LongInt; begin F := Length(S) end;\n"
          "begin WriteLn(F('ab')) end.\n",
}


def main():
    outputs = emu.compile_all("7.0", CASES, timeout=100)
    for name in CASES:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        code = bytes(mz.image[lo:lo + mz.ip])
        lines = [f"{insn.mnemonic} {insn.op_str}".strip() for insn in disassemble(code, 0, set())]
        frame = next((line for line in lines if line.startswith("sub sp")), "no frame")
        copy = next((line for line in lines if line.startswith("lea di")), "no copy")
        end = next(index for index, line in enumerate(lines) if line == "mov sp, bp")
        reload = "; ".join(line for line in lines[end - 2:end] if line.startswith("mov"))
        print(name, frame, "|", copy, "|", reload)


if __name__ == "__main__":
    main()
