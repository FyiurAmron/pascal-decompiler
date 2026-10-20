"""String-function result threading (OTCHLAN 0D57:5A35 chain).

Game 0D57:5A1A threads one destination across a string
function call, appends, and an insert core: the call
leaves its result pointer on the stack (only the
explicit args pop - the hidden result reclaims at frame
teardown) exactly like copy/append threading. Battery: a
far string function called inside a concat-assign (`D :=
F(X) + ';'`) and standalone - the result-pointer arm,
the arg pushes, and the append shapes must match the
game sites. R2 adds the copied-left-operand form
(`D := S + F(X) + ';'`, game 0D57:5A1A): the copy
definer's destination survives the call result and both
appends, matching the game's stack threading.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "R1": ("program R1;\n"
           "function F(X: Word): string; far;\n"
           "begin\n"
           "  F := 'q';\n"
           "end;\n"
           "procedure P(X: Word); far;\n"
           "var D: string;\n"
           "begin\n"
           "  D := F(X) + ';';\n"
           "end;\n"
           "begin\n"
           "  P(3);\n"
           "end.\n"),
    "R2": ("program R2;\n"
           "function F(X: Word): string; far;\n"
           "begin\n"
           "  F := 'q';\n"
           "end;\n"
           "var S, D: string;\n"
           "begin\n"
           "  S := 's';\n"
           "  D := S + F(3) + ';';\n"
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
            if insn.mnemonic in ("lcall", "call"):
                for ctx in ins[max(0, n - 8):n + 3]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
