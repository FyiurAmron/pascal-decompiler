import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "N1": "program N1;\ntype Rec = record\n  X: Byte;\n  S: string[28];\nend;\ntype PR = ^Rec;\nvar P: PR;\nprocedure F; far;\nbegin\n  P^.S := 'literal-text-here';\nend;\nbegin\n  New(P);\n  F;\nend.\n",
    "Q1": "program Q1;\ntype PS = ^string[8];\nvar P: PS;\nvar S: string;\nprocedure F; far;\nbegin\n  P^ := 'lit';\n  S := P^;\nend;\nbegin\n  New(P);\n  F;\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
for name in CANDS:
    print("=" * 20, name)
    if name + ".EXE" not in out:
        log = out.get(name + ".LOG", b"").decode("latin1")
        print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
        continue
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    for i in disassemble(seg, 0, set()):
        if 0x10 <= i.addr <= 0x60:
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
