"""Long-sub-minus-long assignment (BOMBKI 0BE4 monster).

Game pre-entry 0x37E2: `mov al,[B] ; cbw ; mov si,ax ;
shl ax,1 ; shl ax,1 ; add ax,si ; cwd ; push dx ; push ax ;
mov ax,32h ; push ax ; call Random ; xor dx,dx ;
mov cx,ax ; mov bx,dx ; mov ax,[I] ; sub ax,0FA ; cwd ;
add ax,cx ; adc dx,bx ; pop cx ; pop bx ; sub ax,cx ;
sbb dx,bx ; mov [I],ax` - right-first evaluation reads
`(M + R) - LongA` with word-built sides widened late
(sub-then-cwd, shift-add-then-cwd), all-long combine,
low-only store. Putative source (only natural cast
placement; LongInt(R) twin is byte-identical):

  I := LongInt(I - 250) + Random(50)
       - LongInt(5 * ShortInt(B));

Battery: that form alone - exact helper shape and
set-bit direction bits, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MONSUB;",
    "var I: Integer;",
    "var B: Byte;",
    "begin",
    "  I := 1000;",
    "  B := 7;",
    "  Randomize;",
    "  I := LongInt(I - 250) + Random(50)",
    "       - LongInt(5 * ShortInt(B));",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"MONSUB": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MONSUB.EXE" not in out:
        log = out.get("MONSUB.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MONSUB.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 16):n + 6]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
