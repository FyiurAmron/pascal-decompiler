import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "RNDFULL": "program RNDFULL;\nvar G: Word;\nvar B: Byte;\nbegin\n  G := Random(10) + Random(ShortInt(B));\nend.\n",
}
if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        out = dosbox.compile_all(ver, CANDS)
        print("=" * 20, ver)
        if "RNDFULL.EXE" not in out:
            print("NOFILE")
            continue
        mz = parse_mz(out["RNDFULL.EXE"])
        lo, hi = main_segment(mz)
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for i in allins:
            if 0x0F <= i.addr <= 0x30 and not i.reloc:
                print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
