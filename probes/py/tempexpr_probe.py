"""Probe: temp-carried call-argument expressions (held-back 0D57:63F9 shape B).

The frontend inlines `V := S + C` into a call argument: the
expression evaluates into a scratch temp whose far pointer
stays on the stack for the callee. Q2 pins the arm order of
a call-carried concat (`T := G(1) + 'x'` then `F(T)`): the
head copy reads a sibling scratch temp (`lea` depth 0x208),
and the result assignback lands through a named local.
Held back: converting it rewrites the frame temps (see
docs/analysis-log.md 2026-10-28), so the rows stay out
until the placement rule lands.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "Q2": ("program Q2;\n"
           "function G(X: Word): string; far;\n"
           "begin\n"
           "  G := 'g';\n"
           "end;\n"
           "function F(A: string): Word; far;\n"
           "begin\n"
           "  F := Length(A);\n"
           "end;\n"
           "procedure P; far;\n"
           "var T: string;\n"
           "var D: string[4];\n"
           "var W: Word;\n"
           "begin\n"
           "  T := G(1) + 'x';\n"
           "  W := F(T);\n"
           "  D := T;\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.0", CANDS)
    for name in CANDS:
        print("=" * 25, name, [k for k in out if k.startswith(name)])
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("LOG:", log[:500])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        for n, insn in enumerate(ins):
            print("  %04X %-14s %s" % (
                insn.addr, insn.raw.hex(" "), insn.text))
