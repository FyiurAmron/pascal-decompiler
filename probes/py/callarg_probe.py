"""Call argument arms (OTCHLAN 0D57:5CAA caller model).

Game 5C66 calls a three-parameter procedure with a
Boolean immediate, a constant string, and a caller frame
local (`mov al,1 ; push ax | mov di,lit ; push cs ;
push di | lea di,[bp-N] ; push ss ; push di | push cs ;
call`). Battery: a far callee taking (Boolean, string,
string) called with (True, 'x', local) from a far caller
- the argument setup order and the manual-far `push cs`
must match the game site.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "F1": ("program F1;\n"
           "procedure Callee(B: Boolean; S1: string; S2: string); far;\n"
           "begin\n"
           "end;\n"
           "procedure Caller; far;\n"
           "var L: string;\n"
           "begin\n"
           "  L := 'y';\n"
           "  Callee(True, 'x', L);\n"
           "end;\n"
           "begin\n"
           "  Caller;\n"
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
            if insn.mnemonic in ("call", "push", "lea") \
                    or insn.text.startswith("mov al"):
                for ctx in ins[max(0, n - 2):n + 4]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
