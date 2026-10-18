import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
mz = parse_mz(Path("build/tmp/PARAM.EXE").read_bytes())
img = mz.image
lo = mz.cs * 16
code = img[lo:]
insns = disassemble(code, 0, set())
# prologues: 55 89 e5
import re
pros = [m.start() for m in re.finditer(b"\x55\x89\xe5", code)]
print(f"{len(pros)} prologues; code len {len(code)}")
for p in pros:
    print(f"--- cs+{p:04X}: {code[p:p+12].hex(' ')}")
