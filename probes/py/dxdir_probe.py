"""Direction-bit variants for dx-shape values (BOMBKI 0789 x11).

Game: `mov al,[B]; cbw; mov dx,ax(8BD0); mov ax,735;
sub ax,[G]; add ax,dx(03C2)` - our TPC emits the
direction-clear forms (89D2/01D0) for the obvious
spelling. Battery: association/operand orders with the
same value - does any make our TPC pick the set-bit
forms, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program DXDIR;",
    "var F: Text;",
    "var G: Integer;",
    "var BA: array[0..30] of Byte;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 100;",
    "  BA[22] := 3;",
    "  Write(F, 735 - G + ShortInt(BA[22]));",
    "  Write(F, ShortInt(BA[22]) + 735 - G);",
    "  Write(F, 735 - (G - ShortInt(BA[22])));",
    "  Write(F, (735 - G) + ShortInt(BA[22]));",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"DXDIR": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "DXDIR.EXE" not in out:
        log = out.get("DXDIR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["DXDIR.EXE"])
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
