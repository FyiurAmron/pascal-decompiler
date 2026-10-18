"""Far-body threadings round 2 (129D battery).

ORFARBODY2: `if (W=1) or (W=2) or (W=3) then <~360B body>`
with a far join - all-taken rungs plus one E9 transfer
(game 1938 threading), per-rung transfers, or terminal?
ORMIX2: `if (X < -1) or ((X = -1) and (Y <= -10)) then <big>`
with Integer vars so TPC keeps word compares (game 1610).
BFLIP: far-then with byte test, `if B <> 0 then <~360B body>`
(game 1453 threading: taken-to-body plus E9 transfer)?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))

CANDS = {
    "ORFARBODY2": "program ORFARBODY2;\nvar W, G: Word;\nbegin\n  if (W = 1) or (W = 2) or (W = 3) then begin\n%s\n  end;\n  G := 0;\nend.\n" % BIG,
    "ORMIX2": "program ORMIX2;\nvar W: Word;\nvar X, Y: Integer;\nbegin\n  if (X < -1) or ((X = -1) and (Y <= -10)) then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "BFLIP": "program BFLIP;\nvar W: Word;\nvar B: Byte;\nbegin\n  if B <> 0 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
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
            for c in allins[n:n + 12]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
