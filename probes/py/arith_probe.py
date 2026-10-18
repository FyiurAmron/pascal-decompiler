"""Arithmetic-statement threadings (129D sites 1290-1370 battery).

MULIF: `if 10 * V < W then G := 1` - mul-compare if threading?
MULREP: `repeat B := B + 1 until 10 * V > W` - mul repeat exit?
SUBFAR: `if (A - 10) >= B then <~360B body>` - sub-compare
far-then threading (game 1325 pre-test)?
RNDADD: `G := Random(B) + Random(10)` with B Byte - byte-fed
Random plus add (game 1325 main)?
RNDSUB: `G := G - Random(3) - 3` - long subtract with word
store (game 1347/1367)?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))

CANDS = {
    "MULIF": "program MULIF;\nvar V, W, G: Word;\nbegin\n  if 10 * V < W then G := 1;\n  W := W + 1;\nend.\n",
    "MULREP": "program MULREP;\nvar V, W, B: Word;\nbegin\n  repeat\n    B := B + 1;\n  until 10 * V > W;\nend.\n",
    "SUBFAR": "program SUBFAR;\nvar A, B, W: Word;\nbegin\n  if (A - 10) >= B then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "RNDADD": "program RNDADD;\nvar G: Word;\nvar B: Byte;\nbegin\n  G := Random(B) + Random(10);\nend.\n",
    "RNDSUB": "program RNDSUB;\nvar G: Word;\nbegin\n  G := G - Random(3) - 3;\nend.\n",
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
        movs = [n for n, i in enumerate(allins)
                if i.mnemonic in ("mov", "mul", "sub") and not i.reloc]
        for n in movs[:1]:
            for c in allins[n:n + 10]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
