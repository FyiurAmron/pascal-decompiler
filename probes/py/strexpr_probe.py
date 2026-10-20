"""String-expression battery round 2 (OTCHLAN accumulator family).

Round 1 fixes: Strings.TPU ships nowhere (drop StrCopy),
program/variable name clash, Append is file-only (the
0xAE9/0x518 cores are internal concat-append entries).
Battery: Copy-fn, `+` chains, Delete, ReadLn(S), and
live-accumulator forms (Q4/Q6/Q7). The live forms all
copy the left operand to a temp before the first append;
none reproduces 5DCF's append-first shape. EXPR9 pins the
17C6:1AD0 multi-arm chain: scaled string tables open with
copy, later arms append, and the scaled record string is
the destination.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "Q2": "program Q2;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  S2 := Copy(S1, 2, 3);\nend;\nbegin\n  S1 := 'hello';\n  F;\nend.\n",
    "Q3": "program Q3;\nvar S1: string;\nprocedure F; far;\nbegin\n  S1 := S1 + 'xy';\nend;\nbegin\n  S1 := 'a';\n  F;\nend.\n",
    "Q4": "program Q4;\nprocedure F; far;\nvar S: string;\nbegin\n  S := 'a';\n  S := S + 'xy';\nend;\nbegin\n  F;\nend.\n",
    "Q5": "program Q5;\nvar S: string;\nprocedure F; far;\nbegin\n  ReadLn(S);\n  Delete(S, 1, 2);\nend;\nbegin\n  F;\nend.\n",
    "Q6": "program Q6;\nvar A, B: string;\nprocedure F(D: string; var E: string); far;\nbegin\n  E := D + 'xy';\nend;\nbegin\n  A := 'a';\n  F(A, B);\nend.\n",
    "Q7": "program Q7;\nvar A, B, C: string;\nprocedure F(D, S: string; var E: string); far;\nbegin\n  E := D + S + 'xy';\nend;\nbegin\n  A := 'a';\n  B := 'b';\n  F(A, B, C);\nend.\n",
    "EXPR9": "program EXPR9;\ntype R = record A, B, C: Word; S: string[8]; end;\nvar KA: array[0..97] of string[1];\n    KB: array[0..74] of string[1];\n    KC: array[0..34] of string[2];\n    T: array[1..210] of R;\n    I, J, K: Word;\n    M: string;\nprocedure F; far;\nvar L: string;\nbegin\n  L := KA[I] + KB[J] + M + KC[K] + ';';\n  T[I].S := L;\nend;\nbegin\n  I := 1;\n  J := 1;\n  K := 1;\n  F;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
