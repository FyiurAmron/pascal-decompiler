"""Probe: pushed caller parameter word as a call argument.

P1 pins the shape the game 0D57:3E2F site uses: the caller
pushes its own parameter (`push word [bp+N]`) straight as
the callee's Word argument. P2 is the control: a copied
local pushes the frame-local form instead. Both lower
through the same self-contained push-mem arm.
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    # P1: the callee's own frame pushing its own param word
    "P1": ("program P1;\n"
           "function F(X: Word): Word; far;\n"
           "begin\n"
           "  F := X;\n"
           "end;\n"
           "procedure P(X: Word); far;\n"
           "var W: Word;\n"
           "begin\n"
           "  W := F(X);\n"
           "end;\n"
           "begin\n"
           "  P(1);\n"
           "end.\n"),
    # P2: value param copied to a local, then the local pushed
    "P2": ("program P2;\n"
           "function F(X: Word): Word; far;\n"
           "begin\n"
           "  F := X;\n"
           "end;\n"
           "procedure P(X: Word); far;\n"
           "var W: Word;\n"
           "var L: Word;\n"
           "begin\n"
           "  L := X;\n"
           "  W := F(L);\n"
           "end;\n"
           "begin\n"
           "  P(1);\n"
           "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.0", CANDS)
    for name in CANDS:
        print("=" * 25, name, [k for k in out if k.startswith(name)], flush=True)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("LOG:", log[:300], flush=True)
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        ins = disassemble(seg, 0, set())
        count = 0
        for n, insn in enumerate(ins):
            if insn.text == "push bp":
                count += 1
            if count == 2:
                print("  %04X %-14s %s" % (
                    insn.addr, insn.raw.hex(" "), insn.text), flush=True)
            if count == 2 and insn.mnemonic == "retf" and n > 10:
                break
