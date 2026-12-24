"""Shapes that the program decoder depends on.

GOTO/LOCAL: a LongInt test that only guards a goto, forward and backward.
STRV: value strings that the body may not use.
OPENS: open array parameters by value, by reference and constant.
ODDn: the allocation for n bytes of locals.
ENDJ: assembly that jumps to the end of a procedure and of the main block.
GRDn/DEADn: a body with n guards around one-byte assembly blocks, and n
dead strings, to find where TPC refuses the size of a statement part.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz

GOTO = """program T;
var L: LongInt; W: Integer;
procedure P; label A, B;
begin A: Inc(W); if L = 0 then goto B; Inc(W); if L <> 0 then goto A; if L > 70000 then goto B; W := 2; B: Dec(W) end;
begin P end.
"""

LOCAL = """program T;
var W: Integer;
procedure P(N: LongInt; var M: LongInt); label A, B; var L: LongInt;
begin L := N; A: Inc(W); if L = 0 then goto B; Dec(L); if N <> 0 then goto A;
if L < -70000 then goto B; if M = 0 then goto B; if M > 5 then goto A; W := 2; B: Dec(W) end;
var X: LongInt; begin X := 3; P(5, X) end.
"""
OPENS = """program T;
var Y: array[1..3] of Integer; S: string;
procedure P(A: array of Integer); var I: Integer; begin for I := 0 to High(A) do WriteLn(A[I]) end;
procedure Q(var A: array of Integer); begin A[0] := High(A) end;
procedure R(const A: array of Char); begin Write(A[1]) end;
begin P(Y); Q(Y); R('abc') end.
"""

STRV = """program T; type S20 = string[20]; var W: Word; X: S20;
procedure A(S: S20); begin end;
procedure B(S: S20); begin W := Length(S) end;
procedure C(S: string); begin end;
procedure D(const S: S20); begin W := Length(S) end;
procedure E(N: Word; S: S20; T: string); begin asm nop end; W := N end;
begin A(X); B(X); C(X); D(X); E(1, X, X) end.
"""


ENDJ = """{$S-}program T; var A, B, C: Integer;
procedure P; begin asm cmp A, 0; je @1; cmp B, 0; @1: jne @2; inc C; @2: end end;
begin P; asm cmp A, 1; jne @3; inc C; @3: end end.
"""


def main():
    cases = {"GOTO": GOTO, "LOCAL": LOCAL, "OPENS": OPENS, "STRV": STRV, "ENDJ": ENDJ}
    for size in (1, 2, 3, 5):
        cases[f"ODD{size}"] = (f"{{$S-}}program T; var W: Integer;\nprocedure P; var F: array[1..{size}] of Byte;"
                               "\nbegin F[1] := 1 end;\nbegin P end.\n")
    for count in (1000,):
        cases[f"GRD{count}"] = ("{$S-}program T; var W: Integer;\nprocedure P;\nbegin\n"
                                + "if W = 0 then asm nop end;\n" * count + "end;\nbegin P end.\n")
    for count in (700, 900):
        cases[f"DEAD{count}"] = ("program T;\nbegin\n" + "".join(
            f"if False then Write('{index:04}');\n" for index in range(count)) + "end.\n")
    outputs = emu.compile_all("7.0", cases, timeout=100)
    for name in cases:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        if len(sys.argv) > 1:
            (Path(sys.argv[1]) / (name + ".EXE")).write_bytes(outputs[name + ".EXE"])
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        print(name, hi - lo, "ip", mz.ip, bytes(mz.image[lo:hi])[:24].hex(" "))


if __name__ == "__main__":
    main()
