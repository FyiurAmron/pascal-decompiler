"""Arithmetic round 3 (129D 1347/1453 battery).

LONGWIDE2: `G := G - LongInt(Random(3)) - 3` with G Integer -
cwd plus xor-dx-dx plus sub/sbb with word store (game 1347)?
CASTFAR: `if ShortInt(B) > 0 then <~360B body>` with B Byte -
direct `cmp byte;jg` (game 1453) or widened load?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))

CANDS = {
    "LONGWIDE2": "program LONGWIDE2;\nvar G: Integer;\nbegin\n  G := G - LongInt(Random(3)) - 3;\nend.\n",
    "CASTFAR": "program CASTFAR;\nvar W: Word;\nvar B: Byte;\nbegin\n  if ShortInt(B) > 0 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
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
        if name == "LONGWIDE2":
            for i in allins:
                if not i.reloc and i.mnemonic in ("mov", "cwd", "cbw", "xor", "sub", "sbb", "push", "pop"):
                    print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
            print("---")
        else:
            cmps = [n for n, i in enumerate(allins)
                    if i.mnemonic == "cmp" and not i.reloc]
            for n in cmps[:1]:
                for c in allins[n:n + 6]:
                    print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
                print("---")
