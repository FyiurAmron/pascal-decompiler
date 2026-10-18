import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
DECDD = ("program DECDD;\nfunction GetDD46: Longint; assembler;\nasm\n"
         "  JMP @Skip\n@Val:\n  DD 666777\n@Skip:\n"
         "  MOV AX, WORD PTR @Val\n  MOV DX, WORD PTR @Val+2\nend;\n"
         "var L: LongInt;\nbegin\n  L := GetDD46;\nend.\n")
for ver in ("7.0", "7.01"):
    out = dosbox.compile_all(ver, {"DECDD": DECDD}, timeout=600)
    exe = out.get("DECDD.EXE")
    mz = parse_mz(exe)
    print(f"== {ver}:")
    for i in disassemble(mz.image, 0, set()):
        if i.mnemonic in ("jmp",) and i.raw[0] == 0xEB:
            print(f"   {i.addr:04x} {i.raw.hex():10s} {i.text}")
    # raw hunt for the constant bytes
    for pat in (b"\x09\x2c\x0a\x00", b"\x99\x2c\x00\x00", b"\x09\x2c", b"\x99\x2c"):
        print(f"   {pat.hex()}: {[hex(x) for x in range(len(exe)) if exe[x:x+len(pat)] == pat][:4]}")
