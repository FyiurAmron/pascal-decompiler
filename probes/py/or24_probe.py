"""Long or-chain straddling the 127 boundary (129D 1750 battery)."""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

ORS = "\n   or ".join("(W = %d)" % v for v in range(33, 57))
CANDS = {
    "OR24": "program OR24;\nvar W, G: Word;\nbegin\n  if %s then G := W;\n  W := W + 1;\nend.\n" % ORS,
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
        n = cmps[0]
        for c in allins[n:n + 12]:
            print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
        print("--- ... ---")
        m = cmps[-1]
        for c in allins[m:m + 8]:
            print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
        print("---")
