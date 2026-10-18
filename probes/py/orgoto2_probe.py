"""Or-into-goto and or-with-far-body threadings (129D battery).

ORGOTO: `if (W=40) or (W=41) or (W=42) then goto L` with a near
label - does TPC emit a bare taken-chain with no terminal and
no transfer (game 1750/1938/84 threading), or transfers?
ORINEQ: same with `<=` rungs on two vars (game 84/1413).
ORFARBODY: `if (W=1) or (W=2) or (W=3) then <~200B body>` with
a far join - all-taken rungs plus one E9 transfer (game 1938
threading), or per-rung transfers, or a terminal skip?
ORMIX: `if (X < -1) or ((X = -1) and (Y <= -10)) then <big>`
(game 1610 threading)?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(24))

CANDS = {
    "ORGOTO": "program ORGOTO;\nlabel L1;\nvar W: Word;\nbegin\n  if (W = 40) or (W = 41) or (W = 42) then goto L1;\n  W := W + 1;\nL1:\n  W := W + 2;\nend.\n",
    "ORINEQ": "program ORINEQ;\nlabel L1;\nvar A, B: Word;\nbegin\n  if (A <= 32) or (B <= 32) then goto L1;\n  A := A + 1;\nL1:\n  A := A + 2;\nend.\n",
    "ORFARBODY": "program ORFARBODY;\nvar W, G: Word;\nbegin\n  if (W = 1) or (W = 2) or (W = 3) then begin\n%s\n  end;\n  G := 0;\nend.\n" % BIG,
    "ORMIX": "program ORMIX;\nvar W, X, Y: Word;\nbegin\n  if (X < -1) or ((X = -1) and (Y <= -10)) then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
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
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        cmps = [n for n, i in enumerate(allins)
                if i.mnemonic == "cmp" and not i.reloc]
        for n in cmps[:1]:
            for c in allins[n:n + 14]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
