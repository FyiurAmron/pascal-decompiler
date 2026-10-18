import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble
data = Path("build/tmp/CHSTR.EXE").read_bytes()
mz = parse_mz(data)
bounds = dict(mz.relocation_segment_ranges())
seg = mz.image[7 * 16:bounds[7] * 16]
for off in (717, 1461, 1203, 278):
    print(f"--- 7:{off} ---")
    for i in disassemble(seg[off:off + 30], off, set())[:8]:
        print(f"    {i.addr:04X}: {i.raw.hex():<12} {i.text}")
