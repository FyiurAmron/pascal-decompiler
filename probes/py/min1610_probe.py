"""1610 Y-type minimal pairs plus RNDADD tail (129D battery).

YPLAIN: `if Y <= -10 then <~360B body>` with Y Word - plain
jbe (game 1610) or long-threading (ORMIX3)?
YAND: `if (X <= -1) and (Y <= -10) then <~360B body>` with X
Integer, Y Word - does the and-context widen Y?
RNDFULL: `G := Random(ShortInt(B)) + Random(10)` with B Byte -
full tail threading (game 1325 main)?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))

CANDS = {
    "YPLAIN": "program YPLAIN;\nvar W: Word;\nvar Y: Word;\nbegin\n  if Y <= -10 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "YAND": "program YAND;\nvar W: Word;\nvar X: Integer;\nvar Y: Word;\nbegin\n  if (X <= -1) and (Y <= -10) then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "RNDFULL": "program RNDFULL;\nvar G: Word;\nvar B: Byte;\nbegin\n  G := Random(ShortInt(B)) + Random(10);\nend.\n",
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
        if name == "RNDFULL":
            for i in allins:
                if not i.reloc and i.mnemonic in ("mov", "cbw", "xor", "push", "pop", "add"):
                    print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
            print("---")
        else:
            cmps = [n for n, i in enumerate(allins)
                    if i.mnemonic == "cmp" and not i.reloc]
            for n in cmps[-1:]:
                for c in allins[n:n + 8]:
                    print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
                print("---")
