"""Arithmetic-statement threadings (129D sites 1290-1370 battery).

MULIF: `if 10 * V < W then G := 1` - mul-compare if threading?
MULREP: `repeat B := B + 1 until 10 * V > W` - mul repeat exit?
SUBFAR: `if (A - 10) >= B then <~360B body>` - sub-compare
far-then threading (game 1325 pre-test)?
RNDADD: `G := Random(B) + Random(10)` with B Byte - byte-fed
Random plus add (game 1325 main)?
RNDSUB: `G := G - Random(3) - 3` - long subtract with word
store (game 1347/1367)?
ADDAND: `if (A > B) and ((C + 30) > D) then G := 1` - fused
(reg + computed) and-chain (game portal site 1)?
ADDSKIP: `if (C + 29) < D then G := 1` - standalone computed
add-compare skip (game portal site 2)?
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
    "ADDAND": "program ADDAND;\nvar A, B, C, D, G: Integer;\nbegin\n  A := 1;\n  if (A > B) and ((C + 30) > D) then G := 1;\n  G := G + 1;\nend.\n",
    "ADDSKIP": "program ADDSKIP;\nvar C, D, G: Integer;\nbegin\n  C := 1;\n  if (C + 29) < D then G := 1;\n  G := G + 1;\nend.\n",
}

def _body(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    return list(disassemble(bytes(mz.image[lo:hi]), 0, set()))


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
            continue
        allins = _body(out[name + ".EXE"])
        movs = [n for n, i in enumerate(allins)
                if i.mnemonic in ("mov", "mul", "sub") and not i.reloc]
        for n in movs[:1]:
            for c in allins[n:n + 10]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
    for version in ("7.01", "7.0"):
        both = dosbox.compile_all(version, {k: CANDS[k] for k in ("ADDAND", "ADDSKIP")})
        andins = _body(both["ADDAND.EXE"])
        k = next(n for n, i in enumerate(andins)
                 if i.mnemonic == "cmp" and i.raw[:1] == b"\x3b"
                 and not i.reloc and andins[n - 1].raw[:1] == b"\xa1")
        run = andins[k - 1:k + 6]
        assert [i.mnemonic for i in run] == ["mov", "cmp", "jle", "mov", "add", "cmp", "jle"], \
            (version, [(i.mnemonic, i.raw.hex()) for i in run])
        assert run[4].raw == b"\x05\x1e\x00", (version, run[4].raw.hex())
        assert run[2].branch_target == run[6].branch_target, \
            (version, run[2].branch_target, run[6].branch_target)
        print(version, "ADDAND: concatenated jle skips to %04X" % run[2].branch_target)
        skipins = _body(both["ADDSKIP.EXE"])
        k = next(n for n, i in enumerate(skipins)
                 if i.mnemonic == "add" and i.raw[:1] == b"\x05" and not i.reloc)
        run = skipins[k - 1:k + 3]
        assert [i.mnemonic for i in run] == ["mov", "add", "cmp", "jge"], \
            (version, [(i.mnemonic, i.raw.hex()) for i in run])
        assert run[0].raw[:1] == b"\xa1" and run[1].raw == b"\x05\x1d\x00" \
            and run[2].raw[:2] == b"\x3b\x06", (version, [i.raw.hex() for i in run])
        print(version, "ADDSKIP:", " ".join(i.raw.hex() for i in run))
