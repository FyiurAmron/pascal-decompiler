"""Y operand-type fuzz (129D 1610 battery).

Which (kind, const) lowers to mem-direct `83 3E ...` plus jbe
like game site 1610 (`cmp word [21E],F6; jbe BODY`)?
YN* (near body) pinpoints the operand lowering; YF* (far body)
controls for distance effects.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CANDS = {
    "YN_WN": "program YN_WN;\nvar Y: Word;\nvar G: Word;\nbegin\n  if Y <= -10 then G := 1;\n  G := G + 1;\nend.\n",
    "YN_WP": "program YN_WP;\nvar Y: Word;\nvar G: Word;\nbegin\n  if Y <= 246 then G := 1;\n  G := G + 1;\nend.\n",
    "YN_IN": "program YN_IN;\nvar Y: Integer;\nvar G: Word;\nbegin\n  if Y <= -10 then G := 1;\n  G := G + 1;\nend.\n",
    "YN_SN": "program YN_SN;\nvar Y: ShortInt;\nvar G: Word;\nbegin\n  if Y <= -10 then G := 1;\n  G := G + 1;\nend.\n",
    "YN_BN": "program YN_BN;\nvar Y: Byte;\nvar G: Word;\nbegin\n  if Y <= -10 then G := 1;\n  G := G + 1;\nend.\n",
    "YF_WN": "program YF_WN;\nvar Y: Word;\nvar G: Word;\nbegin\n  if Y <= -10 then begin\n%s\n  end;\n  G := 0;\nend.\n" % BIG,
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
            for c in allins[n:n + 7]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
