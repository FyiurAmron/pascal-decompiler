"""Doubled-byte dx-shape value (BOMBKI 0789 x6).

Game: `mov al,[B] ; cbw ; shl ax,1 ; mov dx,ax(8BD0) ;
mov ax,IMM ; sub ax,[M] ; add ax,dx(03C2)` - the shl twin
of the DXDIR shape. Battery: `(IMM - G) + ShortInt(B) * 2`
and parenthesized variants - exact bytes or not.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program DXSHL;",
    "var F: Text;",
    "var G: Integer;",
    "var BA: array[0..30] of Byte;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 100;",
    "  BA[22] := 3;",
    "  Write(F, 735 - G + ShortInt(BA[22]) * 2);",
    "  Write(F, (735 - G) + ShortInt(BA[22]) * 2);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"DXSHL": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "DXSHL.EXE" not in out:
        log = out.get("DXSHL.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["DXSHL.EXE"])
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
