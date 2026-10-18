"""Join-transfer gray zone 117-131 (129D @573D battery).

TPC emits no transfer for near joins (skip-only) and E9 past
short range. Game site 1453 carries E9 at disp +126, inside
the unprobed gap. G117/G122/G126/G131 compile
`if W = 0 then begin <BODY> end; G := 0;` with BODY sized so
the join lands at the named disp from the transfer (or with
no transfer at all): which sizes thread skip-only, EB, E9?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

STMT = "  W := W + %d;"
ZERO = "  G := 0;"
CANDS = {}
for tag, nstmt, zero in (("G117", 13, False), ("G122", 13, True),
                         ("G126", 14, False), ("G131", 14, True)):
    big = "\n".join([STMT % (100 + i) for i in range(nstmt)]
                    + ([ZERO] if zero else []))
    CANDS[tag] = "program %s;\nvar W, G: Word;\nbegin\n  if W = 0 then begin\n%s\n  end;\n  G := 0;\nend.\n" % (tag, big)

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
            for c in allins[n:n + 6]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
