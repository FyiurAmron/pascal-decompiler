import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
src = {"MOVG": ("program MOVG;\n"
                "var B: ShortInt; W1, W2, W: Word;\n"
                "begin\n"
                "  W := B + ($2DF - W2);\n"
                "  W1 := W;\n"
                "end.\n")}
out = dosbox.compile_all("7.0", src, timeout=300)
exe = out.get("MOVG.EXE")
if exe is None:
    print("FAILED:", out.get("MOVG.LOG", b"")[:400]); sys.exit()
mz = parse_mz(exe)
for ins in disassemble(mz.image, 0, set()):
    if mz.ip <= ins.addr < mz.ip + 40 and ins.mnemonic in ("mov", "add", "sub", "cbw", "cwde", "cwd"):
        print(f"  {ins.addr:04x} {ins.raw.hex():10s} {ins.text}")
