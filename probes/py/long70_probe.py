import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "F1": "program F1;\nvar G: Integer;\nbegin\n  G := LongInt(G) - LongInt(Random(3)) - 3;\nend.\n",
    "F4": "program F4;\nvar G: Integer;\nvar L: LongInt;\nbegin\n  L := LongInt(G) - LongInt(Random(3)) - 3;\n  G := L;\nend.\n",
}
def dump(tag, out, name):
    print("=" * 20, tag, name)
    if name + ".EXE" not in out:
        print("NOFILE")
        return
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    for i in allins:
        if not i.reloc and i.mnemonic in ("mov", "cwd", "xor", "sub", "sbb", "push"):
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("---")
if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        out = dosbox.compile_all(ver, CANDS)
        for name in CANDS:
            dump(ver, out, name)
