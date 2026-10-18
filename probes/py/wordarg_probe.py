"""Frame-word call arguments (OTCHLAN 0D57:3E44 caller model).

Game 3E3E passes a caller frame word (`push word ptr
[bp+8]`) with a frame-local string to a two-parameter
callee. Battery: a far callee taking (string, Word)
called with (local-string, param-word) from a far caller
- the word must ride a self-contained frame push (not a
register setup), matching the game site.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "A1": ("program A1;\n"
           "procedure Callee(S: string; W: Word); far;\n"
           "begin\n"
           "end;\n"
           "procedure Caller(P: Word); far;\n"
           "var L: string;\n"
           "begin\n"
           "  L := 'y';\n"
           "  Callee(L, P);\n"
           "end;\n"
           "begin\n"
           "  Caller(7);\n"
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
            if insn.mnemonic in ("call", "push", "lea"):
                for ctx in ins[max(0, n - 2):n + 4]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
