import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
data = Path("build/tmp/CHSTR.EXE").read_bytes()
mz = parse_mz(data)
print("cs:", hex(mz.cs))
# find lcall sites and their targets, then dump frameless cores
code = mz.image[mz.cs * 16:mz.cs * 16 + 0x1000]
ins = disassemble(code, 0, set())
for i in ins:
    if i.mnemonic == "lcall" and i.far_call is not None:
        print(f"lcall @{i.addr:04X} -> {i.far_call}")
