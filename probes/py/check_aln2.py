import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble
tpu = parse_tpu(Path("build/tmp/ALNU2.TPU").read_bytes())
b = tpu.blocks[0]
for i in disassemble(bytes(b.code), 0, set()):
    print(f"    {i.addr:04X}: {i.raw.hex():<12} {i.text}")
