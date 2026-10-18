import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "N1": "program N1;\ntype Rec = record\n  X: Byte;\n  S: string[28];\nend;\ntype PR = ^Rec;\nvar P: PR;\nprocedure F; far;\nbegin\n  P^.S := 'literal-text-here';\nend;\nbegin\n  New(P);\n  F;\nend.\n",
    "N3": "program N3;\ntype Rec = record\n  X: Byte;\n  S: string[28];\nend;\ntype PR = ^Rec;\nvar T: array[0..3] of PR;\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I]^.S := 'lit';\nend;\nbegin\n  I := 1;\n  F;\nend.\n",
}
out = dosbox.compile_all("7.01", CANDS)
for name in CANDS:
    print("=" * 20, name)
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    started = False
    for n, i in enumerate(ins):
        if i.mnemonic == "les":
            started = True
        if started:
            print("  %04X %-14s %s" % (i.addr, i.raw.hex(" "), i.text))
            if i.mnemonic in ("lcall",) and n > 0:
                # print a couple past the call to delimit
                for c in ins[n+1:n+3]:
                    print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
                break
