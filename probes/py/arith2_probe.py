"""Arithmetic round 2 (129D 1347/1453 battery).

LONGWIDE: `G := LongInt(G) - Random(3) - 3` - does the cast
force cwd/sub/sbb with a word store (game 1347)?
DEC1: `Dec(G, Random(3) + 3)` - same question.
SIFAR: `if S > 0 then <~360B body>` with S ShortInt - plain
or widened compare (game 1453 has raw `cmp byte;jg`)?
BIFAR: `if B > 0 then <~360B body>` with B Byte - unsigned
jump expected; control for SIFAR.
BOOLFAR: `if Bo then <~360B body>` with Bo Boolean - jg?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))

CANDS = {
    "LONGWIDE": "program LONGWIDE;\nvar G: Word;\nbegin\n  G := LongInt(G) - Random(3) - 3;\nend.\n",
    "DEC1": "program DEC1;\nvar G: Word;\nbegin\n  Dec(G, Random(3) + 3);\nend.\n",
    "SIFAR": "program SIFAR;\nvar W: Word;\nvar S: ShortInt;\nbegin\n  if S > 0 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "BIFAR": "program BIFAR;\nvar W: Word;\nvar B: Byte;\nbegin\n  if B > 0 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "BOOLFAR": "program BOOLFAR;\nvar W: Word;\nvar Bo: Boolean;\nbegin\n  if Bo then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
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
        if name in ("LONGWIDE", "DEC1"):
            for i in allins:
                if not i.reloc and i.mnemonic in ("mov", "cwd", "sub", "sbb", "push", "pop"):
                    print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
            print("---")
        else:
            cmps = [n for n, i in enumerate(allins)
                    if i.mnemonic == "cmp" and not i.reloc]
            for n in cmps[:1]:
                for c in allins[n:n + 6]:
                    print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
                print("---")
