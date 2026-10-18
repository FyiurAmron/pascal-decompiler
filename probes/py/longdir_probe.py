"""Long minus long direction bits (BOMBKI monster value).

Game: `mov cx,ax(8BC8) ; mov bx,dx(8BDA) ;
mov ax,0014 ; mul [70] ; cwd ; sub ax,cx(2BC1) ;
sbb dx,bx(1BD3)` for `20*G - X`. Battery: long
mem operands in both orders plus const-long mixes -
which arrangements pick the set-bit sub/sbb forms.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program LONGDIR;",
    "var F: Text;",
    "var G: Integer;",
    "var L, M: LongInt;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 70;",
    "  L := 100000;",
    "  M := 200000;",
    "  Write(F, 20 * G - L);",
    "  Write(F, L - M);",
    "  Write(F, L - 20 * G);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LONGDIR": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "LONGDIR.EXE" not in out:
        log = out.get("LONGDIR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["LONGDIR.EXE"])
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
