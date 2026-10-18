"""246-const in chains (129D 1610 battery).

AND246: `if (X <= -1) and (Y <= 246) then G := 1` (X Integer,
Y Word, near join) - Y-cmp 83-imm8 (game) or 81-imm16?
OR246: `if (X < -1) or (Y <= 246) then G := 1` - same?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "AND246": "program AND246;\nvar X: Integer;\nvar Y, G: Word;\nbegin\n  if (X <= -1) and (Y <= 246) then G := 1;\n  G := G + 1;\nend.\n",
    "OR246": "program OR246;\nvar X: Integer;\nvar Y: Word;\nvar G: Word;\nbegin\n  if (X < -1) or (Y <= 246) then G := 1;\n  G := G + 1;\nend.\n",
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
        for n in cmps:
            for c in allins[n:n + 3]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
