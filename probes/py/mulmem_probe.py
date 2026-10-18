"""Mem-first narrowed product codegen (BOMBKI imul-cx).

Game: `mov ax,[7Ch] ; cwd ; mov cx,000Ah ;
imul cx` - MULNAR covered const-first narrowing only.
Battery: mem-first narrowed and ShortInt-const
products - does order/typing select imul-cx with a
kept cwd, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MULMEM;",
    "var F: Text;",
    "var G: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 70;",
    "  Write(F, Integer(G * 10));",
    "  Write(F, G * ShortInt(10));",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"MULMEM": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MULMEM.EXE" not in out:
        log = out.get("MULMEM.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MULMEM.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 7):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
