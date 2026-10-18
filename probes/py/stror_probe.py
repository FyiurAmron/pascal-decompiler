"""String or with far body (129D SLON battery).

STROR: `if (S='A') or ... or (S='N') then <~300B body>` (14
disjuncts) - far rungs as skip plus transfer to the body,
near rungs bare taken, far terminal taken plus transfer
(game SLON threading), or some other threading?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

NAMES = ["AAA", "BBB", "CCC", "DDD", "EEE", "FFF", "GGG", "HHH",
         "III", "JJJ", "KKK", "LLL", "MMM", "NNN"]
ORS = "\n   or ".join("(S = '%s')" % v for v in NAMES)
BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(36))
CANDS = {
    "STROR": "program STROR;\nvar S: string;\nvar W, G: Word;\nbegin\n  if %s then begin\n%s\n  end;\n  G := 0;\nend.\n" % (ORS, BIG),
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
        for n, i in enumerate(allins):
            if i.mnemonic == "lcall" and not i.reloc:
                pass
        # print lcall runs plus following jumps
        for n, i in enumerate(allins):
            if i.mnemonic == "lcall":
                for c in allins[n:n + 4]:
                    print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
                print("---")
