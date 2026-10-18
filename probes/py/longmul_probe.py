"""LongInt multiply Write value codegen (BOMBKI 07BD).

Game carries file setup plus `mov ax,[I] ; cwd ;
mov cx,[L] ; mov bx,[L+2] ; call long_mul ; push dx ;
push ax` for WriteLong. Battery: Integer times LongInt
in both orders - exact helper shape, byte-exact.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program LONGMUL;",
    "var F: Text;",
    "var I: Integer;",
    "var L: LongInt;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  I := 3;",
    "  L := 100000;",
    "  Write(F, I * L);",
    "  Write(F, L * I);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LONGMUL": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "LONGMUL.EXE" not in out:
        log = out.get("LONGMUL.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["LONGMUL.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 12):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
