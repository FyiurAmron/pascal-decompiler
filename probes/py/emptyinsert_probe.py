"""Empty-source Insert core (OTCHLAN 0D57:0179 shape).

Game 016E calls the bounded-copy core with an empty
source, a near destination, and maxlen/index 100
(`mov di,0 ; push cs ; push di | mov di,D ; push ds ;
push di | maxlen 100 | str_insert`). Battery: sized
`S := ''` (does a sized assign avoid the zeroing and
take the bounded copy?) versus `Insert('', S, 100)`
(an empty insert) - which lowers to the game bytes.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "J1": ("program J1;\n"
           "type S100 = string[100];\n"
           "var S: S100;\n"
           "begin\n"
           "  S := '';\n"
           "end.\n"),
    "J2": ("program J2;\n"
           "type S100 = string[100];\n"
           "var S: S100;\n"
           "begin\n"
           "  S := 'abc';\n"
           "  Insert('', S, 100);\n"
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
