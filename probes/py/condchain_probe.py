"""Conditional string chains (OTCHLAN 0D57:4FD0 chain).

Game 4FB0 opens a concat-assign chain at a conditional
entry (`cmp ; jne CHAIN ; jmp OVER` - the chain is the
then-block body). Battery: an `if` around a concat
assign in a far procedure - TPC must keep the
conditional jump into the chain start (not sink or
restructure it), with the chain bytes unchanged.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "H1": ("program H1;\n"
           "procedure P(B: Boolean); far;\n"
           "var D: string;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'ab';\n"
           "  if B then D := S + '*';\n"
           "end;\n"
           "begin\n"
           "  P(True);\n"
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
            if insn.mnemonic in ("lcall", "jmp", "jne", "je", "cmp"):
                for ctx in ins[max(0, n - 3):n + 3]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
