import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CANDS = {
    "OAND246": "program OAND246;\nvar W: Word;\nvar X: Integer;\nvar Y: Word;\nbegin\n  if (X < -1) or ((X <= -1) and (Y <= 246)) then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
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
        for n, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc and i.raw[:2] in (b"\x83\x3e", b"\x81\x3e"):
                for c in allins[n:n + 4]:
                    print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
                print("---")
