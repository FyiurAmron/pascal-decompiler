"""Nested then-only at end of far then-block (vision fuzz)."""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))

CANDS = {
    "NEST1": "program NEST1;\nvar W, G, H: Word;\nbegin\n  if G = 0 then begin\n%s\n    if H = 0 then begin\n      W := W + 1;\n    end;\n  end else begin\n    G := 0;\n  end;\n  W := W + 1;\nend.\n" % BIG,
    "NEST2": "program NEST2;\nvar W, G, H: Word;\nbegin\n  if G = 0 then begin\n%s\n    if H = 0 then begin\n      W := W + 1;\n    end;\n  end else\n    G := 0;\n  W := W + 1;\nend.\n" % BIG,
    "NEST3": "program NEST3;\nvar W, G, H: Word;\nbegin\n  if G = 0 then begin\n%s\n    if H = 0 then\n      W := W + 1;\n  end else begin\n    G := 0;\n  end;\n  W := W + 1;\nend.\n" % BIG,
    "NEST4": "program NEST4;\nvar W, G, H: Word;\nbegin\n  if G = 0 then begin\n%s\n    if H = 0 then begin\n      W := W + 1;\n      W := W + 2;\n    end;\n  end else begin\n    G := 0;\n  end;\n  W := W + 1;\nend.\n" % BIG,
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
        n = cmps[-1]
        for c in allins[n:n + 14]:
            print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
        print("---")
