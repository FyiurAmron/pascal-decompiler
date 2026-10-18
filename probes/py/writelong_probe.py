"""Frame-Integer Write lowering (OTCHLAN 0D57:12CA value).

Game 0FD6 writes a frame value through `mov ax,
[bp-N] ; cdq ; push dx ; push ax ; ... ; text_write_long`
- probe W5 banks `cdq` promoting only an Integer
(globally). Battery: `Write(F, I)` with a frame-local
Integer in a far procedure - the load must spell
`mov ax, [bp-N]` with the same `cdq` tail (not a dword
load, which serves LongInts).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "W9": ("program W9;\n"
           "var F: Text;\n"
           "procedure P(I: Integer); far;\n"
           "var L: Integer;\n"
           "begin\n"
           "  L := I;\n"
           "  Write(F, L);\n"
           "end;\n"
           "begin\n"
           "  Assign(F, 'x');\n"
           "  Rewrite(F);\n"
           "  P(-3);\n"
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
            if insn.mnemonic in ("lcall", "cdq") \
                    or insn.text.startswith("mov ax"):
                for ctx in ins[max(0, n - 3):n + 3]:
                    print("  %04X %-14s %s" % (
                        ctx.addr, ctx.raw.hex(" "), ctx.text))
                print("  --")
