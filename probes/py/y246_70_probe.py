import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "Y246": "program Y246;\nvar W: Word;\nvar Y: Word;\nbegin\n  if Y <= 246 then begin\n%s\n  end;\n  W := 0;\nend.\n" % "\n".join("  W := W + %d;" % (100 + i) for i in range(40)),
}
def dump(tag, out):
    print("=" * 20, tag)
    if "Y246.EXE" not in out:
        print("NOFILE")
        return
    mz = parse_mz(out["Y246.EXE"])
    lo, hi = main_segment(mz)
    allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    cmps = [n for n, i in enumerate(allins) if i.mnemonic == "cmp" and not i.reloc]
    for n in cmps[:1]:
        for c in allins[n:n + 5]:
            print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
        print("---")
if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        out = dosbox.compile_all(ver, CANDS)
        dump(ver, out)
