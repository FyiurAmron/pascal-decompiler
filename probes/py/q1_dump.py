import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "Q1": "program Q1;\ntype Str8 = string[8];\ntype PS = ^Str8;\nvar P: PS;\nvar S: string;\nprocedure F; far;\nbegin\n  P^ := 'lit';\n  S := P^;\nend;\nbegin\n  New(P);\n  F;\nend.\n",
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
