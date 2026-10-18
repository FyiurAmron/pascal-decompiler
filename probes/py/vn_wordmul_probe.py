"""Word minus a mul-scaled difference (the last reverse-ModRM site).

The artifact's block: mov ax,[A] ; sub ax,[B] ; mov dx,10 ; mul dx ;
mov dx,ax ; mov ax,[G] ; sub ax,dx ; mov [G],ax - i.e. the natural
`G := G - (A - B) * 10`. Sweep the spellings (the WriteLn in the
same block already renders `(A - B) * 10`).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BASE = ["program %s;", "var A, B, G, H: Integer;",
        "begin", "  A := 1;", "  B := 1;", "  G := 1;", "  H := 1;"]
TAIL = ["end."]


def build(name, body):
    return "\r\n".join([BASE[0] % name] + BASE[1:] + body + TAIL)


CASES = {
    "WT1": build("WT1", ["  G := G - (A - B) * 10;"]),
    "WT2": build("WT2", ["  G := G - 10 * (A - B);"]),
    "WT3": build("WT3", ["  H := (A - B) * 10;", "  G := G - H;"]),
    "WT4": build("WT4", ["  G := G - (A - B) * -10;"]),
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
                if 0x10 <= i.addr <= 0x40:
                    print("   %04X %s" % (i.addr, i.raw.hex(" ")))
