"""LongInt-first-operand arithmetic codegen (BOMBKI residue).

Game carries `mov ax,[7C] ; cwd ; mov cx,000A ;
imul cx` and `... ; idiv cx ; cwd` - an Integer
widened BEFORE operating. Battery: LongInt() casts
on the first operand of products and quotients -
does TPC keep the redundant-looking cwd, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program LONGFST;",
    "var F: Text;",
    "var G: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 70;",
    "  Write(F, LongInt(G) * 10);",
    "  Write(F, LongInt(G) div 10);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LONGFST": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "LONGFST.EXE" not in out:
        log = out.get("LONGFST.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["LONGFST.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 9):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
