import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "E1": "program E1;\nvar S: string;\nbegin\n  S := '';\n  WriteLn(S);\nend.\n",
    "E5": "program E5;\nvar S: string;\nbegin\n  S := 'first';\n  S := '';\n  S := 'last';\n  WriteLn(S);\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
for name in CANDS:
    print("=" * 20, name)
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    for ins in disassemble(seg, 0, set()):
        print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))
