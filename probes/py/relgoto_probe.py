"""Relational goto threadings (129D 1610 battery).

RGREL: `if X < -1 then goto L` (X Integer, near) - bare
taken jl, or skip plus transfer (G1 tested equality only)?
RGLE: `if Y <= 246 then goto L` (Y Word, near)?
ORGREL: `if (X < -1) or (Y <= 246) then goto L`?
ANDGOTO: `if (X <= -1) and (Y <= 246) then goto L` (near join)?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "RGREL": "program RGREL;\nlabel L1;\nvar X: Integer;\nbegin\n  if X < -1 then goto L1;\n  X := X + 1;\nL1:\n  X := X + 2;\nend.\n",
    "RGLE": "program RGLE;\nlabel L1;\nvar Y: Word;\nbegin\n  if Y <= 246 then goto L1;\n  Y := Y + 1;\nL1:\n  Y := Y + 2;\nend.\n",
    "ORGREL": "program ORGREL;\nlabel L1;\nvar X: Integer;\nvar Y: Word;\nbegin\n  if (X < -1) or (Y <= 246) then goto L1;\n  X := X + 1;\nL1:\n  X := X + 2;\nend.\n",
    "ANDGOTO": "program ANDGOTO;\nlabel L1;\nvar X: Integer;\nvar Y: Word;\nbegin\n  if (X <= -1) and (Y <= 246) then goto L1;\n  X := X + 1;\nL1:\n  X := X + 2;\nend.\n",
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
            for c in allins[n:n + 10]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
