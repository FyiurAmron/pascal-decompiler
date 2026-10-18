"""Threaded string-chain codegen (OTCHLAN chain leftovers).

Game 13ED:3694 threads one destination across copy,
append, and insert cores (each pops only its own arms -
str_copy/str_append are retf 4, str_insert retf 10 in the
game System): `push D; push S; copy; push T; append; ...`.
Battery: concat-assign (`D := '*' + S`), append-assign
(`D := D + ';'`), and Insert through frame strings in a
far procedure - the arm order and helper sequence must
match the game sites (13ED:3694, 0D57:1FA4, 0D57:24D5).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "C1": ("program C1;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'ab';\n"
           "  D := '*' + S;\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "C2": ("program C2;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "begin\n"
           "  D := 'abc';\n"
           "  D := D + ';';\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "C3": ("program C3;\n"
           "procedure P; far;\n"
           "var D: string;\n"
           "var S: string;\n"
           "begin\n"
           "  S := 'ab';\n"
           "  D := '*' + S;\n"
           "  Insert(S, D, 5);\n"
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
