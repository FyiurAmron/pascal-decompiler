"""Word subtraction with a widened ShortInt term (reverse-ModRM `sub`).

Hypothesis: the level-up body's two asm blocks are natural Pascal
assignments whose codegen keeps the dx-saved shortint term:

  A: mov al,[B] ; cbw ; mov dx,ax ; mov ax,[G] ; sub ax,735 ; sub ax,dx
  B: mov al,[B] ; cbw ; shl ax,1 ; mov dx,ax ; mov ax,[G] ;
     sub ax,dx ; sub ax,735

i.e. `G := G - 735 - B` and `G := G - 2 * B - 735`. Sweep the
spellings and compare opcode sequences.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var B: ShortInt;", "var G: Integer;",
        "begin", "  G := 1;", "  B := 1;"]
TAIL = ["end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    "SB1": build("SB1", ["  G := G - 735 - B;"]),
    "SB2": build("SB2", ["  G := G - B - 735;"]),
    "SB3": build("SB3", ["  G := G - (735 + B);"]),
    "SB4": build("SB4", ["  G := G - (B + 735);"]),
    "SB5": build("SB5", ["  G := G - 2 * B - 735;"]),
    "SB6": build("SB6", ["  G := G - B * 2 - 735;"]),
    "SB7": build("SB7", ["  G := G - B - B - 735;"]),
    "SB8": build("SB8", ["  G := G - 735 - 2 * B;"]),
}

if __name__ == "__main__":
    versions = sys.argv[1:] or ["7.01", "7.0"]
    for ver in versions:
        out = dosbox.compile_all(ver, CASES, timeout=300)
        for name in sorted(CASES):
            exe = out.get(name + ".EXE")
            if exe is None:
                log = out.get(name + ".LOG", b"").decode("latin1")
                err = [l for l in log.splitlines() if "rror" in l]
                print(ver, name, "COMPILE-FAIL", err[:1])
                continue
            mz = parse_mz(exe)
            lo, hi = main_segment(mz)
            seg = bytes(mz.image[lo:hi])
            print("== %s %s:" % (ver, name))
            for i in disassemble(seg, 0, set()):
                if 0x28 <= i.addr <= 0x60 and i.mnemonic not in (
                        "push", "pop"):
                    print("   %04X %s" % (i.addr, i.raw.hex(" ")))
