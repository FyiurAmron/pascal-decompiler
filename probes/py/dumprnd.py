import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "RNDFULL": "program RNDFULL;\nvar G: Word;\nvar B: Byte;\nbegin\n  G := Random(ShortInt(B)) + Random(10);\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
mz = parse_mz(out["RNDFULL.EXE"])
lo, hi = main_segment(mz)
allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
for i in allins:
    if 0xE <= i.addr <= 0x30:
        print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
