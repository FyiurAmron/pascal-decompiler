"""Repeat-until-AND threadings (129D 84 battery).

RAND: `repeat <body> until (A > 32) and (B > 32)` with a
small body (top near): retry rungs bare backward, terminal
taken-to-exit plus nothing (near exit)?
RANDFAR: same with a big body (top far from the terminal):
terminal taken-to-exit plus E9 back to top (game 84)?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(24))

CANDS = {
    "RAND": "program RAND;\nvar A, B: Word;\nbegin\n  repeat\n    A := A + 1;\n    B := B + 1;\n  until (A > 32) and (B > 32);\nend.\n",
    "RANDFAR": "program RANDFAR;\nvar A, B, W: Word;\nbegin\n  repeat\n%s\n    A := A + 1;\n    B := B + 1;\n  until (A > 32) and (B > 32);\nend.\n" % BIG,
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
        for n in cmps[-2:]:
            for c in allins[n:n + 6]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
