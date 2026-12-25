"""`{$R+}` range checks of TPC 7.0 stores and array indexes.

Hypothesis: a checked value is widened to dx:ax, then `mov di, B; call
RangeCheck` compares it with the LongInt bounds at cs:B (low, high), which
TPC writes in the pool before the procedure. The store that follows takes
ax (or al). An array index is checked against the index range and then
scaled into di. An index whose type fits the range is not checked.

RB1/RB2: `B := I` and `B := W` for a Byte B (bounds 0..255).
RI1/RI2: `I := W` and `I := L` for an Integer I (bounds -32768..32767).
RW:      `W := I` for a Word W (bounds 0..65535).
RS:      `S := I` for a subrange S: 1..10.
RA1:     `A[I] := 1` for a global `array[1..5] of Integer`.
RA2:     `A[J] := 1` for a Word J; RA3: `A[B] := 1` for a Byte B.
RA4:     `X := A[I]`; RA5: `A[I + 1] := 2`.
RL:      `X[I] := 1` for a local `array[1..5] of Integer`.
RC:      `C[I] := 1` for an `array[1..5] of Byte`; RD: `D[I] := 7`
         for an `array[0..9] of LongInt`.
RN:      `N := N + K` for `var N: Integer; K: Word`.
RP:      `P(B)` passing an Integer to a Byte value parameter.

Each case prints the pool bytes before the entry and the main block.
Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/rangecheck_probe.py [CASE...]
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.disasm import disassemble

HEAD = ("{$R+}\nvar B: Byte; I, X: Integer; W, J: Word; L: LongInt; S: 1..10;\n"
        "A: array[1..5] of Integer; C: array[1..5] of Byte; D: array[0..9] of LongInt;\n")
BODIES = {
    "RB1": "B := I", "RB2": "B := W", "RI1": "I := W", "RI2": "I := L", "RW": "W := I",
    "RS": "S := I", "RA1": "A[I] := 1", "RA2": "A[J] := 1", "RA3": "A[B] := 1",
    "RA4": "X := A[I]", "RA5": "A[I + 1] := 2", "RC": "C[I] := 1", "RD": "D[I] := 7",
}
CASES = {name: f"program {name};\n{HEAD}begin {body} end.\n" for name, body in BODIES.items()}
CASES["RL"] = (f"program RL;\n{HEAD}procedure Q(K: Integer); var X: array[1..5] of Integer;\n"
               "begin X[K] := 1; WriteLn(X[1]) end;\nbegin Q(I) end.\n")
CASES["RN"] = (f"program RN;\n{HEAD}procedure Q(var N: Integer; K: Word); begin N := N + K end;\n"
               "begin Q(I, 3) end.\n")
CASES["RP"] = (f"program RP;\n{HEAD}procedure Q(V: Byte); begin B := V end;\nbegin Q(I) end.\n")
# Spellings that a decompiler can write. Each should match the case named
# after it: a cast of the target to the checked type, and a cast of a
# placeholder of the same size to an array type.
CAST = ("{$R-}\ntype TR = 1..10; TA = array[1..5] of Integer; TC = array[1..5] of Byte;\n"
        "var B: ShortInt; I, X: Integer; W, J: Word; L: LongInt; S: ShortInt;\n"
        "A: Extended; C: array[0..4] of Byte;\n")
CASES["XB1"] = f"program XB1;\n{CAST}begin {{$R+}} Byte(B) := I; {{$R-}} end.\n"
CASES["XS"] = f"program XS;\n{CAST}begin {{$R+}} TR(S) := I; {{$R-}} end.\n"
CASES["XI2"] = f"program XI2;\n{CAST}begin {{$R+}} I := L; {{$R-}} end.\n"
CASES["XA1"] = f"program XA1;\n{CAST}begin {{$R+}} TA(A)[I] := 1; {{$R-}} end.\n"
CASES["XA4"] = f"program XA4;\n{CAST}begin {{$R+}} X := TA(A)[I]; {{$R-}} end.\n"
CASES["XC"] = f"program XC;\n{CAST}begin {{$R+}} TC(C)[I] := 1; {{$R-}} end.\n"
CASES["XL"] = (f"program XL;\n{CAST}procedure Q(K: Integer); var P: array[0..9] of Byte;\n"
               "begin {$R+} TA(P)[K] := 1; {$R-} WriteLn(TA(P)[1]) end;\nbegin Q(I) end.\n")
CASES["AL"] = (f"program AL;\n{CAST}procedure Q(K: Integer); var P: array[0..7] of Byte; Y: Integer;\n"
               "Z: array[1..5] of Integer absolute Y;\n"
               "begin {$R+} Z[K] := 1; {$R-} WriteLn(Y) end;\nbegin Q(I) end.\n")
CASES["ST"] = ("program ST; procedure Q(K: Byte); var S: string;\n"
               "begin S[K] := 'a'; WriteLn(S) end;\nbegin Q(3) end.\n")


def main(version="7.0"):
    names = sys.argv[1:] or list(CASES)
    outputs = emu.compile_all(version, {name: CASES[name] for name in names}, timeout=100)
    for name in names:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        code = bytes(mz.image[lo:hi])
        start = code.index(b"\x55\x89\xe5") if "procedure" in CASES[name] else mz.ip
        print("==", name, "pool", code[:start].hex())
        for insn in disassemble(code[start:], start, set()):
            if insn.mnemonic == "lcall" and insn.op_str.endswith("0x116"):
                break
            print(f"  {insn.addr:04x} {insn.raw.hex():14} {insn.mnemonic} {insn.op_str}")


if __name__ == "__main__":
    main()
