"""String-condition repeat codegen (OTCHLAN row family 3 loop form).

Game 0D57 closes read-compare loops with a frame-local
`str_eq` plus a backward `jne` (1B23 -> 1ACC, 1C93 ->
1C3C, 52B3:5431 -> 0x5402). Battery: `repeat ... until L
= '@'` and `until L <> '@'` over a frame-local string in
a far procedure - the until must lower to the same
lea/push/mov/push far-equality-helper shape the if-form
uses (probe EQB), closed by a backward conditional jump
(`jne` for `=`, `je` for `<>`).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "R1": ("program R1;\n"
           "procedure P; far;\n"
           "var L: string;\n"
           "begin\n"
           "  L := '';\n"
           "  repeat\n"
           "    L := 'abc';\n"
           "  until L = '@';\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "R2": ("program R2;\n"
           "procedure P; far;\n"
           "var L: string;\n"
           "begin\n"
           "  L := '';\n"
           "  repeat\n"
           "    L := 'abc';\n"
           "  until L <> '@';\n"
           "end;\n"
           "begin\n"
           "  P;\n"
           "end.\n"),
    "R3": ("program R3;\n"
           "var G: string;\n"
           "begin\n"
           "  G := '';\n"
           "  repeat\n"
           "    G := 'abc';\n"
           "  until G = '@';\n"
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
