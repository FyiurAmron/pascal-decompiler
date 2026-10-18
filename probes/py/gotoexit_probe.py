"""Goto-out-of-repeat codegen (OTCHLAN 0D57:1B92 loop).

Game 1B92 closes a read-compare loop whose body exits
forward past the until (`cmp byte [L], 0 ; jne ; jmp
0x1CC1`). Battery: a repeat loop with an `if L = '' then
goto` exit before the until in a far procedure - TPC
must keep the exit jump (not restructure the loop), the
compare stays a length-byte test, and the until stays a
backward conditional jump.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "G1": ("program G1;\n"
           "procedure P; far;\n"
           "var L: string;\n"
           "var F: Text;\n"
           "label Done;\n"
           "begin\n"
           "  Assign(F, 'x');\n"
           "  Reset(F);\n"
           "  repeat\n"
           "    ReadLn(F, L);\n"
           "    if L = '' then goto Done;\n"
           "    WriteLn(F, L);\n"
           "  until L = '@';\n"
           "Done:\n"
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
            if insn.mnemonic in ("lcall", "jmp", "jne", "je") \
                    or "length" in insn.text.lower() \
                    or insn.text.startswith("cmp byte"):
                for ctx in ins[max(0, n - 4):n + 3]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
