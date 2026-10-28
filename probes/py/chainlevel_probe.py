"""Probe: banked workspace levels for composite string shapes.

L1 pins single-level reuse: two `D := S[k]` char assigns
share one frame temp level. L2 pins the two-level case the
game 0D57:63F9 span needs: a char assign plus `E := E + S[2]`
(a head-copy-plus-char chain) takes two levels, so the
chain-level rule banks `S + c` at two and lone `c` at one.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    # L1: two separate char-assign statements (P63F9 shape A x2)
    "L1": ("program L1;\n"
           "procedure P(S: string); far;\n"
           "var D: string[8];\n"
           "var E: string[8];\n"
           "begin\n"
           "  D := S[1];\n"
           "  E := S[2];\n"
           "end;\n"
           "begin\n"
           "  P('abcdef');\n"
           "end.\n"),
    # L2: char-assign then copy (P63F9 shape A then part of C)
    "L2": ("program L2;\n"
           "procedure P(S: string); far;\n"
           "var D: string[8];\n"
           "var E: string;\n"
           "begin\n"
           "  D := S[1];\n"
           "  E := S;\n"
           "  E := E + S[2];\n"
           "end;\n"
           "begin\n"
           "  P('abcdef');\n"
           "end.\n"),
}
def show(name, out):
    print("=" * 25, name)
    if name + ".EXE" not in out:
        log = out.get(name + ".LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        return
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        print("  %04X %-14s %s" % (
            insn.addr, insn.raw.hex(" "), insn.text))
        if n > 80:
            print("  ... (truncated)")
            break
    # frame size: find 'mov ax, N ; lcall 2cd' then 'sub sp, N'
    for n, insn in enumerate(ins):
        if insn.text.startswith("sub sp"):
            print("  FRAME:", ins[n-2].text, "/", insn.text)
            break
if __name__ == "__main__":
    out = dosbox.compile_all("7.0", CANDS)
    for name in CANDS:
        show(name, out)
