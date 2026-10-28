"""Probe: banked levels for head call-family chains.

O1 pins the frm_probe CHAIN rule for a head function
result: `V := F(1) + S` takes one level (the result buffer
is the accumulator's own). O2 pins the same rule for a
head Char: `V := S[1] + S` into a sized local takes one
level too, so the chain-level rule only adds the extra
buffer past the first operand.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    # O1: V := F + S (head call + named operand)
    "O1": ("program O1;\n"
           "function F(X: Word): string; far;\n"
           "begin\n"
           "  F := 'f';\n"
           "end;\n"
           "procedure P; far;\n"
           "var V: string;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'ab';\n"
           "  V := F(1) + S;\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    # O2: V := C + S (head char + named operand)
    "O2": ("program O2;\n"
           "procedure P(S: string); far;\n"
           "var V: string[8];\n"
           "begin\n"
           "  V := S[1] + S;\n"
           "end;\n"
           "begin\n"
           "  P('abcdef');\n"
           "end.\n"),
}
def show(name, out):
    print("=" * 25, name, [k for k in out if k.startswith(name)], flush=True)
    if name + ".EXE" not in out:
        log = out.get(name + ".LOG", b"").decode("latin1")
        print("LOG:", log[:300], flush=True)
        return
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    n = 0
    for insn in ins:
        if insn.text == "push bp":
            n += 1
        if n == 3:
            print("  %04X %-14s %s" % (insn.addr, insn.raw.hex(" "), insn.text), flush=True)
        if n == 3 and insn.mnemonic == "retf" and insn.addr > 4:
            break
if __name__ == "__main__":
    out = dosbox.compile_all("7.0", CANDS)
    for name in CANDS:
        show(name, out)
