import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "PI": "program PI;\nvar G: Integer;\nbegin\n  G := G - Random(3) - 3;\nend.\n",
    "F1": "program F1;\nvar G: Integer;\nbegin\n  G := LongInt(G) - LongInt(Random(3)) - 3;\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
for name in CANDS:
    print("=" * 20, name)
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    for i in allins:
        if not i.reloc and (i.mnemonic in ("mov", "xor", "sub", "sbb", "push") or i.raw == b"\x99"):
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("---")
