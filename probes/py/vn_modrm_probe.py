"""Reverse-ModRM arith probe: TPC 7.01 encodings for `B + G*3`.

The parked B025D block (BOMBKI 2A76h) compiles
`mov ax,[G] ; mov si,ax ; shl ax,1 ; add ax,si ; mov dx,ax ;
mov al,[B] ; cbw ; add ax,dx ; sub ax,9 ; mov [B],al`
with the REVERSED register moves (8B F0 / 8B D0 / 03 C2);
TPC's canonical forms are 89 C6 / 89 C2 / 01 D0. Battery:
the natural Pascal expressions (signed and unsigned source
kinds, both multiplication orders) and an explicit asm run -
which encodings does 7.01 emit?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "AR1": "\r\n".join([
        "program AR1;", "var B: ShortInt;", "var G: Integer;", "begin",
        "  G := 1;", "  B := 1;", "  B := B + G * 3 - 9;", "  G := G + 1;",
        "end."]),
    "AR2": "\r\n".join([
        "program AR2;", "var B: ShortInt;", "var G: Word;", "begin",
        "  G := 1;", "  B := 1;", "  B := B + G * 3 - 9;", "  G := G + 1;",
        "end."]),
    "AR3": "\r\n".join([
        "program AR3;", "var B: ShortInt;", "var G: Integer;", "begin",
        "  G := 1;", "  B := 1;", "  B := B + 3 * G - 9;", "  G := G + 1;",
        "end."]),
    "AR4": "\r\n".join([
        "program AR4;", "var B: Byte;", "var G: Word;", "begin",
        "  G := 1;", "  B := 1;", "  B := B + G * 3 - 9;", "  G := G + 1;",
        "end."]),
    "AR6": "\r\n".join([
        "program AR6;", "var B: ShortInt;", "var G: Word;", "begin",
        "  G := 1;", "  B := 1;", "  B := B + G + 1;", "  G := G + 1;",
        "end."]),
    "AR7": "\r\n".join([
        "program AR7;", "var B: ShortInt;", "var G: Integer;", "begin",
        "  G := 1;", "  B := 1;", "  B := B + G + 1;", "  G := G + 1;",
        "end."]),
    "AR5": "\r\n".join([
        "program AR5;", "var B: ShortInt;", "var G: Integer;", "begin",
        "  G := 1;", "  B := 1;",
        "  asm", "    mov ax, G", "    mov si, ax", "    shl ax, 1",
        "    add ax, si", "    mov dx, ax", "    mov al, B", "    cbw",
        "    add ax, dx", "    mov B, al", "  end;", "end."]),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=300)
    for name in sorted(CASES):
        exe = out.get(name + ".EXE")
        if exe is None:
            log = out.get(name + ".LOG", b"").decode("latin1")
            err = [l for l in log.splitlines() if "rror" in l]
            print(name, "COMPILE-FAIL", err[:1])
            continue
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        print("==", name)
        for i in disassemble(seg, 0, set()):
            if i.addr < 0x80 and i.mnemonic not in ("push", "pop"):
                if any(t in i.text for t in (
                        "mov si", "mov dx", "add ax", "mov ax", "shl",
                        "mov al", "cbw", "sub ax", "mov byte")):
                    print("   %04X %-14s %s" % (i.addr, i.raw.hex(" "),
                                                i.text))
