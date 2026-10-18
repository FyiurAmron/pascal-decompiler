"""Threaded concat lowering by operand kind (chain leftovers).

Game 13ED:3694 threads one destination across copy and
append cores with no concat helper and no temp. C1/C2
showed lit+var and var+lit self-appends lower through
the concat helper instead. Battery: var+var, lit+var,
and var+lit concat-assigns, a Write expression argument,
and the Append procedure form as control - which lower
to the bare copy/append threading the game sites show.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "E1": ("program E1;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "var S1: string;\n"
           "var S2: string;\n"
           "begin\n"
           "  S1 := 'ab';\n"
           "  S2 := 'cd';\n"
           "  D := S1 + S2;\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "E2": ("program E2;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'ab';\n"
           "  D := S + '*';\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "E3": ("program E3;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "begin\n"
           "  D := 'abc';\n"
           "  Append(D, '*');\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        for n, insn in enumerate(ins):
            if insn.mnemonic == "lcall":
                for ctx in ins[max(0, n - 7):n + 2]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
