"""LongInt Write value lowering (BOMBKI demand 0789 x2).

Game BOMBKI pushes a LongInt global as two bare words
(`push word [hi] ; push word [lo]`, no `cdq`) for
text_write_long. Battery: `Write(F, L)` with a global
LongInt - the value must push high word first, then low
word, with a default zero width, matching the game
sites.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "W1": ("program W1;\n"
           "var F: Text;\n"
           "var L: LongInt;\n"
           "begin\n"
           "  Assign(F, 'x');\n"
           "  Rewrite(F);\n"
           "  L := 100000;\n"
           "  Write(F, L);\n"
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
                for ctx in ins[max(0, n - 8):n + 2]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
