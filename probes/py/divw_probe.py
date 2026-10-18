"""Div and imul-cx value codegen (BOMBKI 0789 residue).

Game carries `mov ax,[7C] ; cwd ; mov cx,000A ;
imul cx` and `mov ax,[7C] ; cwd ; mov cx,000A ;
idiv cx ; cwd`. Battery: mem-const div-1 folding,
plain and mem mem division - which lowerings TPC
picks, byte-exact.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program DIVW;",
    "var F: Text;",
    "var G, H: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 70;",
    "  H := 3;",
    "  Write(F, (G * 10) div 1);",
    "  Write(F, G div 10);",
    "  Write(F, G div H);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"DIVW": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "DIVW.EXE" not in out:
        log = out.get("DIVW.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["DIVW.EXE"])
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
