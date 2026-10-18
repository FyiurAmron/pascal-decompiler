import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.tpu import parse_tpu
from tpdecomp.disasm import disassemble
tpu_path = Path("build/tmp/TMPU.TPU")
if not tpu_path.is_file():
    import tmp_probe  # producer: compiles and saves build/tmp/TMPU.TPU
tpu = parse_tpu(tpu_path.read_bytes())
b = tpu.blocks[0]
ins = disassemble(bytes(b.code), 0, set())
for i in ins:
    print(f"    {i.addr:04X}: {i.raw.hex():<12} {i.text}")
