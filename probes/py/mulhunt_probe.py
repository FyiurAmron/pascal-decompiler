"""Mul-plus-cwd source hunt, round 2 (BOMBKI 0xEF76).

Game: `mov ax,000Ah ; mul [0070h] ; cwd` - unsigned mul
followed by sign-extend. Plain and narrowed products
ruled out on both toolchains (MULW/MULNAR). Battery:
negations, Abs, div-1, and a Word operand.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MULHUNT;",
    "var F: Text;",
    "var G: Integer;",
    "var W: Word;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 7;",
    "  W := 7;",
    "  Write(F, -10 * G);",
    "  Write(F, 10 * -G);",
    "  Write(F, Abs(10 * G));",
    "  Write(F, (10 * G) div 1);",
    "  Write(F, 10 * W);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"MULHUNT": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MULHUNT.EXE" not in out:
        log = out.get("MULHUNT.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MULHUNT.EXE"])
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
