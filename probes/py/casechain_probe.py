"""Bare taken-chain provenance (129D 1750/1938 battery).

G1: single near `if W = 40 then goto L` - WG says skip plus
EB transfer; re-verified here as the control.
C1: `case W of 40: goto L1; 41: goto L1; 42: goto L1; end`
with a near label - sparse-arm case threading?
C2: `case W of 40..42: goto L1; end` - range-arm threading?
OE: tiny or-with-body control `if (W=1) or (W=2) then G:=1`.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "G1": "program G1;\nlabel L1;\nvar W: Word;\nbegin\n  if W = 40 then goto L1;\n  W := W + 1;\nL1:\n  W := W + 2;\nend.\n",
    "C1": "program C1;\nlabel L1;\nvar W: Word;\nbegin\n  case W of\n    40: goto L1;\n    41: goto L1;\n    42: goto L1;\n  end;\n  W := W + 1;\nL1:\n  W := W + 2;\nend.\n",
    "C2": "program C2;\nlabel L1;\nvar W: Word;\nbegin\n  case W of\n    40..42: goto L1;\n  end;\n  W := W + 1;\nL1:\n  W := W + 2;\nend.\n",
    "OE": "program OE;\nvar W, G: Word;\nbegin\n  if (W = 1) or (W = 2) then G := 1;\n  W := W + 1;\nend.\n",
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
            for c in allins[n:n + 12]:
                print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
            print("---")
