"""Y246 (129D 1610 battery).

Y246: `if Y <= 246 then <~360B body>` with Y Word - mem-direct
`83 3E ... F6` plus jbe (game 1610 threading), or ax-loaded?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CANDS = {
    "Y246": "program Y246;\nvar W: Word;\nvar Y: Word;\nbegin\n  if Y <= 246 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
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
            for c in allins[n:n + 6]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
