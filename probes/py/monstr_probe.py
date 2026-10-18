"""Call-interior long subtraction (BOMBKI monster value).

Game: `mov ax,[70] ; shl ax,1 ; push ax ; call Random ;
xor dx,dx ; mov cx,ax(8BC8) ; mov bx,dx(8BDA) ;
mov ax,0014 ; mul [70] ; cwd ; sub ax,cx(2BC1) ;
sbb dx,bx(1BD3)` - the putative source
`20 * G - Random(G * 2)`. Battery: that form alone -
exact helper shape and direction bits, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MONSTR;",
    "var F: Text;",
    "var G: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 70;",
    "  Randomize;",
    "  Write(F, 20 * G - Random(G * 2));",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"MONSTR": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MONSTR.EXE" not in out:
        log = out.get("MONSTR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MONSTR.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 14):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
