"""TPC 7.0 and 7.01 register choices for ordinal expressions.

Compare low-word products (MW, MI), a three-term sum (SUM), checked
arithmetic (QC), conversions and bit operations (BITS), Boolean values
(BOOL) and the direction of register copies in Sqr and multiply (SQ).
Run with TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/ordinal_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rangecheck_probe as probe


HEAD = ("var A,B: Integer; C,U: Word; V: Integer; X,Y,S,T: ShortInt;\n"
        "L: LongInt; P,Q: ShortInt;\n")
SUM = "A := B * Integer(C) + A div 7 - B mod 5"
BITS = ("U := Word(V) shr 3 or $F0; Word(V) := not U and $FF xor A;\n"
        "Byte(X) := Byte(Y) + 1; S := T - 1")
CASES = {
    "MW": "C := Word(B) * C; Inc(C, 2)",
    "MI": "C := B * Integer(C); Inc(C, 2)",
    "SUM": SUM,
    "BITS": BITS,
    "BOOL": ("Boolean(P) := A < B; Boolean(Q) := not Boolean(P);\n"
             "Boolean(P) := (A = 1) or (B <> 2) and Boolean(Q)"),
    "SQ": "L := Sqr(LongInt(A)); L := LongInt(A) * A; L := L shl 4; A := L",
    "QC": "{$Q+,R+} " + SUM + ";\n" + BITS + ";\nL := LongInt(A) * B; A := L; A := Abs(B); A := -B",
    "MOV": "asm mov cx,ax; mov bx,dx end",
    "PARTS": "if Odd(A) then U := Hi(V) else U := Lo(V); U := Swap(Word(V))",
    "LOOP": ("for A := 2 to 7 do for B := A downto 0 do begin\n"
             "if Integer(C) = A then Continue; if Integer(C) = B then Break; Inc(C, 4) end"),
}

if __name__ == "__main__":
    probe.CASES = {name: f"program {name};\n{HEAD}begin {body} end.\n" for name, body in CASES.items()}
    probe.main(sys.argv.pop(1) if sys.argv[1:2] == ["7.01"] else "7.0")
