"""Computed table-pointer Write values (OTCHLAN 13ED:33C4).

Game 329D/3475 write table elements through a computed
pointer (`mov ax, K ; mul mem ; mov di, ax ; add di,
base` and `mov al, mem8 ; xor ah,ah ; mov dx, K ; mul
dx ; ...` into text_write_str). Battery: `Write(F,
Tbl[B])` with a byte index and `Write(F, Tbl[W])` with a
word index over `array[0..40] of string[33]` in a far
procedure - the index-times-stride-plus-base lowering
must match the game sites.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "T1": ("program T1;\n"
           "type Tbl = array[0..40] of string[33];\n"
           "var F: Text;\n"
           "var T: Tbl;\n"
           "procedure P(B: Byte); far;\n"
           "begin\n"
           "  Write(F, T[B]);\n"
           "end;\n"
           "begin\n"
           "  Assign(F, 'x');\n"
           "  Rewrite(F);\n"
           "  P(3);\n"
           "end.\n"),
    "T2": ("program T2;\n"
           "type Tbl = array[0..40] of string[33];\n"
           "var F: Text;\n"
           "var T: Tbl;\n"
           "procedure P(W: Word); far;\n"
           "begin\n"
           "  Write(F, T[W]);\n"
           "end;\n"
           "begin\n"
           "  Assign(F, 'x');\n"
           "  Rewrite(F);\n"
           "  P(3);\n"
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
            if insn.mnemonic in ("lcall", "mul", "add", "mov"):
                for ctx in ins[max(0, n - 3):n + 3]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
