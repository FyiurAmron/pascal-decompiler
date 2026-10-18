import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "PI": "program PI;\nvar G: Integer;\nbegin\n  G := G - Random(3) - 3;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            print("NOFILE")
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for i in allins:
            if not i.reloc and i.mnemonic in ("mov", "cwd", "xor", "sub", "sbb", "push", "div", "cwd"):
                print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("---")
