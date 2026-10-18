import sys
sys.path.insert(0, ".")
from pathlib import Path
from tpdecomp.tpu import parse_tpu
tpu = parse_tpu(Path("build/tmp/ASMFB.TPU").read_bytes())
for b in tpu.blocks:
    print(f"block {b.index} size={b.size} code={b.code.hex()}")
print("procs:", [(p.name, p.entry) for p in tpu.procs])
want = bytes.fromhex("5589e58b46065dca0200")
print("want:", want.hex())
