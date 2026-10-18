"""Long-plus-Random assignment codegen (BOMBKI long store).

Game: `mov ax,[G] ; shl ax,1 ; push ax ; call Random ;
xor dx,dx ; mov cx,ax(8BC8) ; mov bx,dx(8BDA) ;
mov ax,[I] ; cwd ; add ax,cx(03C1) ; adc dx,bx(13D3) ;
mov [I],ax` - a long add stored low-only. Battery:
LongInt/Word-wrapped combinations - which selects
xor-zero extension with set-bit add/adc, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program LONGASG;",
    "var G, I: Integer;",
    "begin",
    "  G := 70;",
    "  I := 100;",
    "  Randomize;",
    "  I := LongInt(I) + Random(G * 2);",
    "  I := I + Word(Random(G * 2));",
    "  I := LongInt(I) + Word(Random(G * 2));",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"LONGASG": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "LONGASG.EXE" not in out:
        log = out.get("LONGASG.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["LONGASG.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("mov", "adc") and n + 3 < len(ins):
            ctx = ins[max(0, n - 12):n + 4]
            txt = " | ".join(c.text for c in ctx)
            if "lcall" in txt and ("adc" in txt or "sbb" in txt):
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
