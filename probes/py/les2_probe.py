"""LES codegen battery round 2 (OTCHLAN 0D57:015F row family).

Round 1: `PByte` is unknown in TP 7 (later dialect), and
passing `T[I]` as a value Pointer param scales (`shl;shl`
= x4) with no LES. Round 2 uses typed-pointer `^`
dereference, the remaining LES suspect.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "M1": "program M1;\ntype PB = ^Byte;\nvar P: PB;\nvar B: Byte;\nprocedure F; far;\nbegin\n  B := P^;\nend;\nbegin\n  New(P);\n  F;\nend.\n",
    "M2": "program M2;\ntype PB = ^Byte;\nvar T: array[0..7] of PB;\nvar B: Byte;\nvar I: Byte;\nprocedure F; far;\nbegin\n  B := T[I]^;\nend;\nbegin\n  I := 3;\n  F;\nend.\n",
    "M3": "program M3;\ntype PB = ^Byte;\nvar T: array[0..7] of PB;\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I]^[9] := 0;\nend;\nbegin\n  I := 3;\n  F;\nend.\n",
    "M4": "program M4;\ntype PB = ^Byte;\nvar P: PB;\nprocedure G(var V: Byte); far;\nbegin\nend;\nprocedure F; far;\nbegin\n  G(P^);\nend;\nbegin\n  New(P);\n  F;\nend.\n",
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
            if ins.mnemonic in ("les", "lds", "shl"):
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
