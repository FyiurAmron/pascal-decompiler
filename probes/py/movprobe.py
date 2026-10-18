import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
src = {"MOVF": ("program MOVF;\n"
                "procedure P;\n"
                "begin\n"
                "  asm\n"
                "    mov dx, ax\n"
                "    mov al, byte ptr ds:[1234h]\n"
                "    cbw\n"
                "    mov dx, ax\n"
                "    mov ax, dx\n"
                "    add ax, dx\n"
                "  end;\n"
                "end;\n"
                "begin\n"
                "  P;\n"
                "end.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
exe = out.get("MOVF.EXE")
if exe is None:
    print("FAILED:", out.get("MOVF.LOG", b"")[:400]); sys.exit()
mz = parse_mz(exe)
for ins in disassemble(mz.image, 0, set()):
    if ins.addr < mz.ip and ins.mnemonic in ("mov", "add", "cbw", "cwde"):
        print(f"  {ins.addr:04x} {ins.raw.hex():10s} {ins.text}")
